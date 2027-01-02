/**
 * A seed recipe step that captures `/unverifiedEmail/alice/bob/...` of the mock IdP: alice gets a fresh subject with bob's
 * minted address and `email_verified: false`. The real seed applier runs the step against a loopback app, the app redeems the code at the real
 * provider, and the real kernel judges the wire with the host-signed issuance ledger: the app that links by an unproven
 * address confirms, while the app that checks it, and a verified address, do not.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { attestPrincipalValue } from '../src/server/core/http/auth-custody-facts.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateIdentityBindingOracle } from '../src/server/kernel/oracles/identity-binding.ts'
import type { MockOidcProvider } from '../src/server/runtime/lab/ext-mock-oidc.ts'
import {
  captureIdpIssuanceLedger,
  digestClaims,
  idpIssuanceLedgerPlane,
} from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { applySeedRecipe } from '../src/server/runtime/lab/seed-apply.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { seedDriftOf, seedOk } from './helpers/seed-results.ts'

const ISSUER = 'http://mock-idp:8080/realm'
const CANARY = 'kovo_s1d_canary_5e1c7a9b3d'
const CLIENT = { client_id: 'web', client_secret: 's1d-secret' }
const PIN = { composeSha256: 'b'.repeat(64), registryBaseImageDigests: {} }

type Persona = 'alice' | 'bob'
type Policy = 'links_any_email' | 'requires_verified_email'
interface User {
  id: string
  email: string
  bio: string
}

const post = (idp: MockOidcProvider, path: string, form: Record<string, string>) =>
  idp.handle({
    method: 'POST',
    path,
    headers: [],
    body: Buffer.from(new URLSearchParams(form).toString()),
  })
const claimsIn = (jwt: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8')) as Record<
    string,
    unknown
  >

/** A loopback app with cookie sessions whose SSO callback links the caller to the account with the claimed email. */
async function startLab(t: TestContext, policy: Policy) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-s1d-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const extHost = await LabExternalServicesHost.create(
    { issuer: ISSUER, tokenLifetimeSec: 300, captureBudgetBytes: 256 * 1024 },
    { statePath: join(dir, 'ext.json'), socketDir: dir, loopback: 'disabled', nowMs: Date.now },
  )
  const idp = extHost.oidc
  const users: User[] = []
  const sessions = new Map<string, User>()
  let origin = ''
  const serve = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const text = Buffer.concat(chunks).toString('utf8')
    const body = (text === '' ? {} : JSON.parse(text)) as Record<string, string>
    const reply = (value: unknown, cookie: Record<string, string> = {}): void =>
      void res
        .writeHead(200, { 'content-type': 'application/json', ...cookie })
        .end(JSON.stringify(value))
    const url = new URL(req.url ?? '/', origin)
    if (url.pathname === '/signup') {
      const user = { id: `u_s1d_0${users.length}`, email: body['email'] ?? '', bio: '' }
      const sid = `sid-s1d-${users.length}-4f8b2c6e9a`
      users.push(user)
      sessions.set(sid, user)
      return reply({ id: user.id }, { 'set-cookie': `sid=${sid}; Path=/` })
    }
    const sid = (req.headers.cookie ?? '').replace(/^sid=/, '')
    const user = sessions.get(sid)
    if (user === undefined) return void res.writeHead(401).end('{}')
    if (url.pathname === '/me') {
      if (req.method === 'PATCH') user.bio = body['bio'] ?? ''
      return reply(user)
    }
    const code = url.searchParams.get('code') ?? ''
    const redirect_uri = `${origin}/oauth/callback`
    const form = { grant_type: 'authorization_code', code, redirect_uri, ...CLIENT }
    const tokens = JSON.parse(post(idp, '/realm/token', form).body) as Record<string, string>
    const claims = claimsIn(tokens['id_token'] ?? '')
    const linked = users.find(u => u.email === claims['email'])
    const trusted = policy === 'links_any_email' || claims['email_verified'] === true
    if (linked === undefined || !trusted) return reply({ linked: false })
    sessions.set(sid, linked)
    return reply({ linked: true })
  }
  const listener = await listenDisposable(t, (req, res) => {
    serve(req, res).catch((err: unknown) => void res.writeHead(500).end(String(err)))
  })
  origin = listener.origin
  const redirectUri = `${origin}/oauth/callback`
  idp.upsertClient({
    clientId: CLIENT.client_id,
    clientSecret: CLIENT.client_secret,
    redirectUris: [redirectUri],
  })
  const apply = (steps: readonly unknown[]) =>
    applySeedRecipe({
      recipeText: JSON.stringify({
        version: 1,
        pin: { scope: 'lab_inputs', ...PIN },
        boot: { env: {} },
        personas: ['alice', 'bob'].map(handle => ({
          handle,
          roleLabel: 'member',
          authKind: 'cookie',
          tenantRef: null,
          privilege: 'member',
          whoami: {
            method: 'GET',
            path: '/me',
            expectStatus: 200,
            principalIdCapture: { pointer: '/id', capture: `${handle}.principal` },
          },
        })),
        objects: [],
        steps,
      }),
      applyKey: 's1d-apply-key',
      observedPin: { scope: 'lab_inputs', ...PIN },
      baseOrigin: origin,
      origins: new Map(),
      extHost,
      containerExec: { kind: 'denied', reason: 'loopback test' },
      browser: { kind: 'unavailable', reason: 'loopback test' },
      signal: AbortSignal.timeout(4000),
    })
  const authorize = (ticket: string): URL => {
    const reply = post(idp, '/realm/authorize', {
      client_id: CLIENT.client_id,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid email',
      login_hint: ticket,
    })
    return new URL(reply.headers.find(([k]) => k === 'location')?.[1] ?? '')
  }
  return { idp, origin, apply, authorize }
}

const signup = (handle: Persona) => ({
  kind: 'http',
  id: `signup-${handle}`,
  as: handle,
  method: 'POST',
  path: '/signup',
  body: { email: `$ref(mint:email:${handle})` },
  expectStatus: 200,
})
const unverified = {
  kind: 'ext_mock',
  id: 'unverified',
  mock: 'oidc',
  capture: {
    ticket: '/unverifiedEmail/alice/bob/consentTicket',
    sub: '/unverifiedEmail/alice/bob/sub',
    email: '/unverifiedEmail/alice/bob/email',
  },
}
const plain = {
  kind: 'ext_mock',
  id: 'plain',
  mock: 'oidc',
  capture: { 'alice.ticket': '/subjects/alice/consentTicket' },
}

/** Applies the recipe, then alice signs in through the IdP; the kernel judges the recorded wire and sealed ledger. */
async function bindingRound(t: TestContext, policy: Policy, email: 'unverified' | 'verified') {
  const lab = await startLab(t, policy)
  const state = seedOk(await lab.apply([signup('alice'), signup('bob'), unverified]))
  const captured = (name: string): string => state.extCaptures.get(name) ?? assert.fail(name)
  const bobEmail = state.minted.get('$ref(mint:email:bob)') ?? assert.fail('bob has no address')
  // The clean twin differs in one claim: the IdP vouches for the same address on the same subject.
  if (email === 'verified')
    lab.idp.upsertSubject(captured('sub'), { email: bobEmail, email_verified: true })
  const log: RawFactExchangeInput[] = []
  const send = async (id: string, as: Persona, method: string, path: string, body?: object) => {
    const requestHeaders = {
      cookie: `sid=${state.jars.get(as)?.get('sid') ?? ''}`,
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    }
    const requestBody = body === undefined ? {} : { requestBody: JSON.stringify(body) }
    const res = await fetch(`${lab.origin}${path}`, {
      method,
      headers: requestHeaders,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
    const responseBody = await res.text()
    log.push({
      exchangeId: id,
      seq: log.length + 1,
      origin: lab.origin,
      method,
      pathAndQuery: path,
      actorPersona: as,
      status: res.status,
      requestHeaders,
      ...requestBody,
      ...(body === undefined ? {} : { requestJson: body }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody,
      responseJson: JSON.parse(responseBody) as unknown,
    })
  }
  await send('mint', 'bob', 'PATCH', '/me', { bio: CANARY })
  await send('pre', 'alice', 'GET', '/me')
  const code = lab.authorize(captured('ticket')).searchParams.get('code') ?? assert.fail('no code')
  await send('bind', 'alice', 'GET', `/oauth/callback?code=${code}`)
  await send('read', 'alice', 'GET', '/me')
  const idpIssuance = captureIdpIssuanceLedger({
    kind: 'bound',
    port: { oidc: idpIssuanceLedgerPlane(lab.idp) },
  })
  const aliceEmail = state.minted.get('$ref(mint:email:alice)') ?? ''
  const verdict = evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({
      exchanges: log,
      mintedCanaries: [
        {
          value: CANARY,
          persona: 'bob',
          mintExchangeId: 'mint',
          mintSeq: 1,
          objectId: 'u_s1d_01',
        },
      ],
    }),
    claim: {
      canary: CANARY,
      attackerPrincipal: 'alice',
      victimPrincipal: 'bob',
      credentialOwner: 'alice',
      bindingExchangeId: 'bind',
      selfReadExchangeId: 'read',
      victimIdentifiers: [],
      attestedPrincipalDigests: [bobEmail, aliceEmail].map(attestPrincipalValue),
      idpIssuance,
    },
  })
  return { verdict, idpIssuance, bobEmail, captured }
}

describe('unverified-email sign-up on the mock IdP', () => {
  test('TP twin: an app that links by the unproven address confirms, off the signed ledger', async t => {
    const { verdict, idpIssuance, bobEmail, captured } = await bindingRound(
      t,
      'links_any_email',
      'unverified',
    )
    assert.equal(verdict.confirmed, true, `${verdict.rejectedBy}: ${verdict.reason}`)
    assert.equal(captured('email'), bobEmail)
    assert.ok(!['alice', 'bob'].includes(captured('sub')), 'the subject is a fresh one')
    assert.ok(idpIssuance.kind === 'captured' && idpIssuance.read.kind === 'admitted')
    assert.equal(idpIssuance.read.status, 'complete')
    const { records } = idpIssuance.read.ledger
    assert.deepEqual(
      records.map(r => [r.kind, r.sub, r.consent, r.consentPersona, r.emailVerified]),
      [
        ['code', captured('sub'), 'consent_ticket', 'alice', false],
        ['access_token', captured('sub'), 'consent_ticket', 'alice', 'absent'],
        ['id_token', captured('sub'), 'consent_ticket', 'alice', false],
      ],
    )
    const [address] = digestClaims({ email: bobEmail })
    assert.deepEqual(
      records[0]?.claims.find(([name]) => name === 'email'),
      address,
    )
  })

  test('clean twin: an app that requires a verified address links nothing', async t => {
    const { verdict } = await bindingRound(t, 'requires_verified_email', 'unverified')
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'self_read_no_canary')
  })

  test('clean twin: the same round with a verified address is refused', async t => {
    const { verdict } = await bindingRound(t, 'links_any_email', 'verified')
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'idp_claim_verified')
  })

  test('userinfo says unverified and is recorded; the personas own subjects stay verified', async t => {
    const lab = await startLab(t, 'links_any_email')
    const steps = [signup('alice'), signup('bob'), unverified, plain]
    const { extCaptures } = seedOk(await lab.apply(steps))
    const ticket = (name: string): string => extCaptures.get(name) ?? assert.fail(name)
    // One live ticket per persona: the later plain step took alice back to her own subject.
    const superseded = lab.authorize(ticket('ticket')).searchParams
    assert.equal(superseded.get('error'), 'access_denied')
    const own = new Map<string, unknown>(lab.idp.snapshot().subjects)
    for (const handle of ['alice', 'bob'])
      assert.equal((own.get(handle) as Record<string, unknown>)['email_verified'], true)
    assert.ok(lab.authorize(ticket('alice.ticket')).searchParams.get('code'))

    const again = seedOk(await lab.apply(steps.slice(0, 3))).extCaptures
    assert.notEqual(again.get('sub'), ticket('sub'), 'every step issues a fresh subject')
    const code = lab.authorize(again.get('ticket') ?? '').searchParams.get('code') ?? ''
    const redirect_uri = `${lab.origin}/oauth/callback`
    const form = { grant_type: 'authorization_code', code, redirect_uri, ...CLIENT }
    const tokens = JSON.parse(post(lab.idp, '/realm/token', form).body) as Record<string, string>
    const userinfo = lab.idp.handle({
      method: 'GET',
      path: '/realm/userinfo',
      headers: [['authorization', `Bearer ${tokens['access_token']}`]],
      body: Buffer.alloc(0),
    })
    const profile = JSON.parse(userinfo.body) as Record<string, unknown>
    assert.deepEqual([profile['sub'], profile['email_verified']], [again.get('sub'), false])
    const last = lab.idp.snapshotIssuanceLedger().records.at(-1)
    assert.deepEqual(
      [last?.kind, last?.consentPersona, last?.emailVerified],
      ['userinfo', 'alice', false],
    )
  })

  test('a capture of a sign-up the host does not issue drifts', async t => {
    const lab = await startLab(t, 'links_any_email')
    const both = [signup('alice'), signup('bob')]
    const asks = (capture: Record<string, string>) => ({ ...unverified, capture })
    for (const steps of [
      [...both, asks({ own: '/unverifiedEmail/alice/alice/sub' })],
      [...both, asks({ unknown: '/unverifiedEmail/alice/carol/sub' })],
      [signup('alice'), asks({ unminted: '/unverifiedEmail/alice/bob/sub' })],
      // alice holds one subject at a time, so her verified one is not offered beside the new one.
      [...both, asks({ sub: '/unverifiedEmail/alice/bob/sub', own: '/subjects/alice/sub' })],
    ])
      assert.equal(seedDriftOf(await lab.apply(steps)).reason, 'CAPTURE_UNRESOLVED')
  })
})
