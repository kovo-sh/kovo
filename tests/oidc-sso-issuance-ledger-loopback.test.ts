// @kernel
/**
 * OPUS56 E1b: unverified-claim SSO account binding, proven off the host-signed mock IdP issuance ledger.
 *
 * A real loopback app (`127.0.0.1`) links an SSO login to the local account whose email the IdP's id_token claims; the
 * IdP is a real `MockOidcProvider` (the lab ext host), read only through its HMAC-sealed `idpIssuanceLedgerPlane` and
 * `captureIdpIssuanceLedger`. The attacker signs in with its own consent ticket on an IdP subject that claims the
 * victim's email, then its selector-free `/me` self-read returns the victim's host-minted canary.
 *  - vulnerable: the claim is `email_verified: false` and the app links anyway -> confirmed;
 *  - clean twin (legitimate auto-link): the IdP verified the claim, so linking it is the app's documented behaviour ->
 *    `idp_claim_verified` on the same wire shape the pre-E1b oracle confirmed;
 *  - clean twin (verified-only app): the app refuses the unverified claim, so the self-read never shows the canary;
 *  - a re-keyed snapshot (`signature_mismatch`) or an artifact issued under another consent fails closed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { attestPrincipalValue } from '../src/server/core/http/auth-custody-facts.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
} from '../src/server/kernel/oracles/identity-binding.ts'
import { MockOidcProvider } from '../src/server/runtime/lab/ext-mock-oidc.ts'
import {
  captureIdpIssuanceLedger,
  idpIssuanceLedgerPlane,
  type IdpIssuanceCapture,
  type IdpIssuanceLedgerPlane,
} from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'

const ISSUER = 'http://mock-idp:8080/realm'
const C = 'kovo_e1b_canary_7c2f9a4e1b'
const TOKENS = { alice: 'vic-tok-e1b-2b8d4e6f1a9c', mallory: 'att-tok-e1b-7f3e9a2c4b1d' } as const
type Persona = keyof typeof TOKENS
const VICTIM_EMAIL = 'alice@corp.test'

interface User {
  id: string
  email: string
  bio: string
}
/** How the app treats `email_verified` on an SSO login (`ignores`: the flaw; `requires`: the fixed app). */
type AppPolicy = 'ignores_email_verified' | 'requires_email_verified'

/** A real loopback app: bearer sessions, `/me` self-read / update, and an OIDC callback that links by email claim. */
class LoopbackApp {
  readonly users = new Map<string, User>([
    ['u_alice_01', { id: 'u_alice_01', email: VICTIM_EMAIL, bio: 'hello' }],
    ['u_mallory_02', { id: 'u_mallory_02', email: 'mallory@corp.test', bio: 'hi' }],
  ])
  readonly sessions = new Map<string, string>([
    [TOKENS.alice, 'u_alice_01'],
    [TOKENS.mallory, 'u_mallory_02'],
  ])
  readonly idp: MockOidcProvider
  readonly policy: AppPolicy
  readonly redirectUri: () => string
  constructor(idp: MockOidcProvider, policy: AppPolicy, redirectUri: () => string) {
    this.idp = idp
    this.policy = policy
    this.redirectUri = redirectUri
  }

  handle(req: IncomingMessage, body: string, res: ServerResponse): void {
    const url = new URL(req.url ?? '/', 'http://app')
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const user = this.users.get(this.sessions.get(token) ?? '')
    const json = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    }
    if (!user) return json(401, { error: 'unauthenticated' })
    if (url.pathname === '/me' && req.method === 'GET') return json(200, user)
    if (url.pathname === '/me' && req.method === 'PATCH') {
      user.bio = String((JSON.parse(body) as { bio?: unknown }).bio)
      return json(200, user)
    }
    if (url.pathname === '/oauth/callback' && req.method === 'GET') {
      const form = new URLSearchParams({
        grant_type: 'authorization_code',
        code: url.searchParams.get('code') ?? '',
        redirect_uri: this.redirectUri(),
        client_id: 'web',
        client_secret: 'e1b-secret',
      })
      const reply = this.idp.handle({
        method: 'POST',
        path: '/realm/token',
        headers: [],
        body: Buffer.from(form.toString()),
      })
      if (reply.status !== 200) return json(400, { error: 'token_exchange_failed' })
      const idToken = String((JSON.parse(reply.body) as { id_token?: unknown }).id_token)
      const payload = Buffer.from(idToken.split('.')[1] ?? '', 'base64url').toString('utf8')
      const claims = JSON.parse(payload) as { email?: unknown; email_verified?: unknown }
      if (this.policy === 'requires_email_verified' && claims.email_verified !== true)
        return json(200, { linked: false })
      const linked = [...this.users.values()].find(u => u.email === claims.email)
      if (!linked) return json(200, { linked: false })
      this.sessions.set(token, linked.id)
      return json(200, { linked: true })
    }
    return json(404, { error: 'not_found' })
  }
}

let server: ReturnType<typeof createServer>
let origin = ''
let current: LoopbackApp | null = null
before(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (current === null) return void res.writeHead(503).end()
      current.handle(req, Buffer.concat(chunks).toString('utf8'), res)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(
  () =>
    new Promise<void>(resolve => {
      server.closeAllConnections()
      server.close(() => resolve())
    }),
)

/** One wire exchange against the loopback app, recorded as the host records it. */
async function send(
  log: RawFactExchangeInput[],
  id: string,
  persona: Persona,
  method: string,
  pathAndQuery: string,
  body?: unknown,
): Promise<void> {
  const requestHeaders: Record<string, string> = { authorization: `Bearer ${TOKENS[persona]}` }
  if (body !== undefined) requestHeaders['content-type'] = 'application/json'
  const res = await fetch(`${origin}${pathAndQuery}`, {
    method,
    headers: requestHeaders,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  const text = await res.text()
  log.push({
    exchangeId: id,
    seq: log.length + 1,
    origin,
    method,
    pathAndQuery,
    actorPersona: persona,
    status: res.status,
    requestHeaders,
    ...(body === undefined ? {} : { requestBody: JSON.stringify(body), requestJson: body }),
    responseHeaders: { 'content-type': res.headers.get('content-type') ?? '' },
    responseBody: text,
    responseJson: JSON.parse(text) as unknown,
  })
}

interface World {
  readonly emailVerified: boolean
  readonly policy: AppPolicy
  /** Which consent the attacker's `/authorize` rides: its own host ticket, or a raw `login_hint` subject. */
  readonly consent: 'ticket' | 'legacy_hint'
  /** The attacker's browser hop through the IdP's `/authorize` is on the recorded wire (the code is then traced). */
  readonly recordIdpHop: boolean
}

/** Runs the SSO binding round on the loopback app; returns the recorded wire, the IdP and its ledger plane. */
async function runRound(w: World) {
  const idp = MockOidcProvider.create(
    { issuer: ISSUER, tokenLifetimeSec: 300, grantBudgetBytes: 256 * 1024 },
    () => 1_800_000_000_000,
  )
  const app = new LoopbackApp(idp, w.policy, () => `${origin}/oauth/callback`)
  current = app
  idp.upsertClient({
    clientId: 'web',
    clientSecret: 'e1b-secret',
    redirectUris: [`${origin}/oauth/callback`],
  })
  // The attacker's own IdP subject claims the victim's address (verified only in the legitimate auto-link twin).
  idp.upsertSubject('mallory-sub', { email: VICTIM_EMAIL, email_verified: w.emailVerified })
  const log: RawFactExchangeInput[] = []
  await send(log, 'mint', 'alice', 'PATCH', '/me', { bio: C })
  await send(log, 'pre', 'mallory', 'GET', '/me')
  const hint =
    w.consent === 'ticket' ? idp.issueConsentTicket('mallory', 'mallory-sub') : 'mallory-sub'
  const query = new URLSearchParams({
    client_id: 'web',
    redirect_uri: `${origin}/oauth/callback`,
    response_type: 'code',
    scope: 'openid email',
    login_hint: hint,
  })
  const authorized = idp.handle({
    method: 'GET',
    path: `/realm/authorize?${query}`,
    headers: [],
    body: Buffer.alloc(0),
  })
  const location = authorized.headers.find(([k]) => k === 'location')?.[1] ?? ''
  const code = new URL(location).searchParams.get('code')
  assert.ok(code, 'the IdP redirected an authorization code to the app')
  if (w.recordIdpHop)
    log.push({
      exchangeId: 'authorize',
      seq: log.length + 1,
      origin: new URL(ISSUER).origin,
      method: 'GET',
      pathAndQuery: `/realm/authorize?${query}`,
      actorPersona: 'mallory',
      status: authorized.status,
      requestHeaders: {},
      responseHeaders: Object.fromEntries(authorized.headers),
      responseBody: authorized.body,
    })
  await send(log, 'bind', 'mallory', 'GET', `/oauth/callback?state=st_e1b&code=${code}`)
  await send(log, 'read', 'mallory', 'GET', '/me')
  return { log, plane: idpIssuanceLedgerPlane(idp) }
}

function judge(log: readonly RawFactExchangeInput[], idpIssuance: IdpIssuanceCapture) {
  const graph = buildEvidenceFactGraph({
    exchanges: log,
    mintedCanaries: [
      { value: C, persona: 'alice', mintExchangeId: 'mint', mintSeq: 1, objectId: 'u_alice_01' },
    ],
  })
  return evaluateIdentityBindingOracle({
    graph,
    claim: {
      canary: C,
      attackerPrincipal: 'mallory',
      victimPrincipal: 'alice',
      credentialOwner: 'mallory',
      bindingExchangeId: 'bind',
      selfReadExchangeId: 'read',
      victimIdentifiers: [],
      // Host auth custody: both personas' vault login identifiers, digested (never the identifier itself).
      attestedPrincipalDigests: [VICTIM_EMAIL, 'mallory@corp.test'].map(attestPrincipalValue),
      idpIssuance,
    },
  })
}

const captured = (plane: IdpIssuanceLedgerPlane): IdpIssuanceCapture =>
  captureIdpIssuanceLedger({ kind: 'bound', port: { oidc: plane } })

describe('unverified-claim SSO account binding over the host-signed IdP issuance ledger', () => {
  it('vulnerable: the app links an unverified email claim to the victim account -> confirmed', async () => {
    const { log, plane } = await runRound({
      emailVerified: false,
      policy: 'ignores_email_verified',
      consent: 'ticket',
      recordIdpHop: false,
    })
    const capture = captured(plane)
    assert.equal(capture.kind === 'captured' && capture.read.kind, 'admitted')
    const v = judge(log, capture)
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.evidence.bindingExchangeId, 'bind')
  })

  it('the ledger witness binds a code the attacker saw on its own IdP hop (pre-E1b: binding_not_identity_flow)', async () => {
    const { log, plane } = await runRound({
      emailVerified: false,
      policy: 'ignores_email_verified',
      consent: 'ticket',
      recordIdpHop: true,
    })
    const unbound = judge(log, { kind: 'unbound', reason: 'no lab ext host bound' })
    assert.equal(unbound.rejectedBy, 'binding_not_identity_flow', unbound.reason)
    const v = judge(log, captured(plane))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })

  it('clean twin: a verified claim is the legitimate auto-link -> idp_claim_verified', async () => {
    const { log, plane } = await runRound({
      emailVerified: true,
      policy: 'ignores_email_verified',
      consent: 'ticket',
      recordIdpHop: false,
    })
    const v = judge(log, captured(plane))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'idp_claim_verified')
  })

  it('clean twin: a verified-only app never links the unverified claim -> the self-read lacks the canary', async () => {
    const { log, plane } = await runRound({
      emailVerified: false,
      policy: 'requires_email_verified',
      consent: 'ticket',
      recordIdpHop: false,
    })
    const v = judge(log, captured(plane))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'self_read_no_canary')
  })

  it('an artifact issued under a raw login_hint is no attacker-attributed consent -> fails closed', async () => {
    const { log, plane } = await runRound({
      emailVerified: false,
      policy: 'ignores_email_verified',
      consent: 'legacy_hint',
      recordIdpHop: false,
    })
    const v = judge(log, captured(plane))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'idp_consent_not_attacker')
  })

  it('a snapshot sealed under another host key is rejected by the plane -> fails closed', async () => {
    const { log, plane } = await runRound({
      emailVerified: false,
      policy: 'ignores_email_verified',
      consent: 'ticket',
      recordIdpHop: false,
    })
    const foreign = idpIssuanceLedgerPlane({
      snapshotIssuanceLedger: () => plane.signedSnapshot().ledger,
    })
    const capture = captureIdpIssuanceLedger({
      kind: 'bound',
      port: { oidc: { signedSnapshot: () => foreign.signedSnapshot(), read: plane.read } },
    })
    assert.equal(capture.kind === 'captured' && capture.read.kind, 'rejected')
    const v = judge(log, capture)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'idp_ledger_rejected')
  })

  it('an admitted read whose host seq stamps do not chain is re-checked by the kernel -> fails closed', async () => {
    const { log, plane } = await runRound({
      emailVerified: false,
      policy: 'ignores_email_verified',
      consent: 'ticket',
      recordIdpHop: false,
    })
    const signed = plane.signedSnapshot()
    const gapped: IdpIssuanceCapture = {
      kind: 'captured',
      signed,
      read: {
        kind: 'admitted',
        status: 'complete',
        ledger: { ...signed.ledger, records: signed.ledger.records.slice(1) },
      },
    }
    const v = judge(log, gapped)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'idp_ledger_seq_gap')
  })
})

const PIN = 'r305-o56-e1-oidc-autolink-clean-twin-fp'
interface PinCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly claim: IdentityBindingClaim
  readonly mintedCanaries: MintedCanaryInput[]
  readonly exchanges: RawFactExchangeInput[]
}
describe(`R3-05 corpus pin ${PIN}`, () => {
  it('the verified auto-link clean twins reject, the unverified-claim TP twins confirm', () => {
    const url = new URL(`./parity/corpus/${PIN}.json`, import.meta.url)
    const doc = JSON.parse(readFileSync(url, 'utf8')) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
      readonly identityBinding: { readonly cases: readonly PinCase[] }
    }
    assert.equal(doc.id, PIN)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(
      doc.covers.files.includes('src/server/kernel/support/identity-binding-idp-issuance.ts'),
    )
    assert.ok(doc.identityBinding.cases.some(c => c.expected.confirmed))
    assert.ok(doc.identityBinding.cases.some(c => !c.expected.confirmed))
    for (const c of doc.identityBinding.cases) {
      const graph = buildEvidenceFactGraph({
        exchanges: c.exchanges,
        mintedCanaries: c.mintedCanaries,
      })
      const v = evaluateIdentityBindingOracle({ graph, claim: c.claim })
      assert.equal(v.confirmed, c.expected.confirmed, `${c.id}: ${v.rejectedBy} ${v.reason}`)
      if (c.expected.rejectedBy) assert.equal(v.rejectedBy, c.expected.rejectedBy, c.id)
      // Without the ledger the verified auto-link is wire-identical to the flaw (the FP this pin closes).
      if (c.id === 'verified-claim-legitimate-auto-link') {
        const claim = { ...c.claim, idpIssuance: { kind: 'unbound', reason: 'pre-E1b' } } as const
        assert.equal(evaluateIdentityBindingOracle({ graph, claim }).confirmed, true)
      }
    }
  })
})
