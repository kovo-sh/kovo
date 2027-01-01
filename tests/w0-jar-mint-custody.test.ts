/**
 * `kovo.jar({ bearer, from })`: a jar bound to the token a recorded response of the round minted. Everything runs the
 * production prove host over the real `RequestBroker` and a live loopback app (no internal mocks):
 *  - end to end (the in-process seam): a signed-in user's API token and an anonymous OAuth token exchange each act as
 *    an account of their own, the sealed capsule names the mint without the token or its identity claims, and every
 *    forged, read-served, refused, cut, echoed or vault-held source binds nothing;
 *  - on one round: the raw token leaves the recorded row the moment the jar holds it, and a mint on another copy of the
 *    target refuses;
 *  - after an unrelated event stream was cut: a `from` token still opens a jar, a login the jar sends itself does not,
 *    and a token refused for any reason is never registered with the broker.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import {
  brokerRoundIdOf,
  roundSessionBrokerHandle,
} from '../src/server/boundary/auth/broker-session-keys.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RedeemedForkScope } from '../src/server/boundary/transport/broker-redeemed-tokens.ts'
import { carriesBrokerCutMark } from '../src/server/core/http/stream-horizon.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { openRoundAuthJars } from '../src/server/verify/coding-prove/prove-auth-jar-transition.ts'
import { bindDiffPageResponse } from '../src/server/verify/coding-prove/prove-diff.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { capsuleCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { normalizeUserFetchCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import {
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VAULT_A = 'vault-credential-a-7f3a91'
const VAULT_B = 'vault-credential-b-2c8e55'
const STANDING_KEY = 'standing-key-served-by-a-read-0042'

const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')

/** One app: user `a` owns item 42, mints API tokens and trades an authorization code for a JWT. No scope is ever checked. */
async function startApp(t: Pick<TestContext, 'after'>) {
  const seen: { readonly route: string; readonly authorization: string | undefined }[] = []
  const live = new Set<string>([VAULT_A, STANDING_KEY])
  let title = 'first'
  let minted = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const { authorization } = req.headers
      const route = `${req.method} ${req.url}`
      seen.push({ route, authorization })
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(typeof body === 'string' ? body : JSON.stringify(body))
      }
      const body = raw === '' ? {} : (JSON.parse(raw) as Record<string, string>)
      const fresh = (): string => {
        const token = `minted-token-${String(++minted).padStart(4, '0')}-${origin.split(':').at(-1)}`
        live.add(token)
        return token
      }
      if (route === 'POST /oauth/token') {
        const claims = {
          ...{ aud: 'mcp-remote', sub: 'usr-a-1', email: 'a@example.test' },
          ...{ name: 'A Person', jti: `t-${++minted}` },
        }
        const token = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(claims)}.${b64(`sig-${minted}`)}`
        live.add(token)
        return send(200, { access_token: token })
      }
      if (route === 'GET /config.js') return send(200, { apiToken: STANDING_KEY })
      // Streams that never end: the broker stops reading once they fall silent, and marks the response cut.
      const stream = (status: number, data: unknown): void => {
        res.writeHead(status, { 'content-type': 'text/event-stream' })
        res.write(`data: ${JSON.stringify(data)}\n\n`)
      }
      if (route === 'GET /events') return stream(200, { ready: true })
      // `b` is signed in, and owns nothing here.
      if (authorization === `Bearer ${VAULT_B}`) return send(403, { error: 'forbidden' })
      if (!live.has(authorization?.replace(/^Bearer /, '') ?? ''))
        return send(401, { error: 'unauthenticated' })
      if (route === 'POST /api/v1/tokens') return send(201, { token: fresh() })
      if (route === 'GET /api/v1/tokens') return send(200, { token: STANDING_KEY })
      if (route === 'POST /api/v1/tokens/standing') return send(201, { token: STANDING_KEY })
      if (route === 'POST /api/v1/tokens/stream') return stream(201, { token: fresh() })
      if (route === 'POST /api/v1/tokens/refused') return send(422, { token: fresh() })
      if (route === 'POST /api/v1/tokens/cut') return send(201, `{"token":"${fresh()}`)
      if (route === 'POST /api/v1/tokens/echo') return send(201, { token: body['want'] })
      if (route === 'POST /api/v1/tokens/session') return send(201, { token: VAULT_A })
      if (route === 'PATCH /api/v1/items/42') {
        title = String(body['title'])
        return send(200, { ok: true })
      }
      if (route === 'GET /api/v1/items/42') return send(200, { id: 42, title })
      return send(404, { error: 'not_found' })
    })
  })
  return { origin, seen }
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

/** Run `script` through the production seam: round 1's console, its capsules and the counters. */
async function prove(
  t: TestContext,
  script: string,
  oracle = 'intra_tenant_rbac',
  tenantOfB = 'org-b',
) {
  const app = await startApp(t)
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: app.origin,
      personas: {
        a: { headers: { authorization: `Bearer ${VAULT_A}` }, tenant: 'org-a', role: 'member' },
        b: { headers: { authorization: `Bearer ${VAULT_B}` }, tenant: tenantOfB, role: 'member' },
      },
    },
  )
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle,
    script: `const a = kovo.users.all.find(u => u.id === 'a')
const b = kovo.users.all.find(u => u.id === 'b')
${script}`,
  })
  const { storage } = host
  const runId = rt.cell.run.id
  const reader = storage.createKisExchangeReader(runId)
  const stored = storage.listKernelInputSnapshots(runId).map(row => row.snapshotJson)
  const capsules = stored.map(json => {
    const read = readKernelInputSnapshot(json, reader.read)
    assert.ok(read.ok, 'every sealed capsule reads back')
    return read.snapshot
  })
  reader.dispose()
  const lines = (out.console?.round1 ?? []).join('\n')
  const why = JSON.stringify({ lines, out: { ...out, timeline: [] } }, null, 1)
  return { out, lines, why, stored, capsules, counters: rt.counters(), seen: app.seen }
}

const mintsOf = (s: KernelInputSnapshotV1) => s.runGrantCustody?.mintedBearers ?? []

const API_TOKEN = `
const mint = await a.fetch('/api/v1/tokens', { method: 'POST', json: { permissions: ['read'] } })
const narrow = kovo.jar({ bearer: '/token', from: mint })`

const probeWrite = (jar: string): string => `
const title = kovo.mint('mutationCanary')
await kovo.probe(() => ${jar}.fetch('/api/v1/items/42', { method: 'PATCH', json: { title } }), {
  observe: () => a.fetch('/api/v1/items/42'),
})`

describe('a token a round minted acts as an account of its own', () => {
  it('TP-1: an API token user `a` created rides an isolated jar, and the capsule names its mint', async t => {
    const { out, why, capsules, stored, counters, seen } = await prove(
      t,
      `${API_TOKEN}\n${probeWrite('narrow')}`,
    )
    assert.ok((counters['coding_prove.auth_jar.bearer_minted'] ?? 0) > 0, why)
    assert.ok((counters['coding_prove.auth_jar.account_attested'] ?? 0) > 0, why)
    const patch = seen.find(
      s => s.route === 'PATCH /api/v1/items/42' && s.authorization !== undefined,
    )
    assert.match(patch?.authorization ?? '', /^Bearer minted-token-/, 'the minted token was sent')
    // Only a source review can say whether the token's scope allows the write.
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'effect_policy_open'], why)
    const sealed = capsules.find(s => mintsOf(s).length > 0)
    assert.ok(sealed, why)
    const [bearer] = mintsOf(sealed)
    assert.ok(bearer)
    const probe = sealed.facts.find(f => f.exchangeId === sealed.claims.probe)
    assert.equal(probe?.actorPersona, bearer.persona)
    assert.match(bearer.persona, /^auth-handshake:kovo\.jar:/)
    assert.deepEqual([probe?.actorTenant, probe?.actorRole], [null, null])
    const { provenance } = bearer
    assert.deepEqual([provenance.mintActorPersona, provenance.sanitizedJwtClaims], ['a', null])
    const mint = sealed.facts.find(f => f.exchangeId === provenance.mintExchangeId)
    assert.deepEqual([mint?.method, mint?.path], ['POST', '/api/v1/tokens'])
    const custody = probe?.wireAuthCustody
    assert.ok(custody?.kind === 'projected')
    assert.deepEqual(
      custody.custody.wireCredentialAtoms.map(x => x.valueHmac),
      [provenance.tokenHmac],
    )
    assert.ok(!stored.join('\n').includes('minted-token-'), 'no capsule holds the raw token')
  })

  it('TP-2: an anonymous OAuth exchange keeps `aud` and drops every identity claim', async t => {
    const { capsules, stored, why } = await prove(
      t,
      `const mint = await kovo.users.anon.fetch('/oauth/token', { method: 'POST', json: { code: 'c-1' } })
const mcp = kovo.jar({ bearer: '/access_token', from: mint })
${probeWrite('mcp')}`,
    )
    const [bearer] = capsules.flatMap(mintsOf)
    assert.ok(bearer, why)
    assert.equal(bearer.provenance.mintActorPersona, null)
    assert.deepEqual(bearer.provenance.sanitizedJwtClaims, { aud: 'mcp-remote' })
    assert.doesNotMatch(stored.join('\n'), /usr-a-1|a@example\.test|A Person/)
  })

  // The app is sound: `b` is refused, and the token only ever does what its own issuer may do.
  const abstentions = [
    ['cross_tenant_read', 'unauth_probe_not_credential_free'],
    ['cross_tenant_write', 'invalid_tenant_attribution'],
    ['intra_tenant_rbac', 'effect_policy_open'],
    ['universal', 'invalid_tenant_attribution'],
  ] as const
  for (const [oracle, reasonCode] of abstentions)
    for (const tenantOfB of ['org-a', 'org-b'])
      it(`clean twin: ${oracle} never confirms a token acting for its own issuer (b in ${tenantOfB})`, async t => {
        const isWrite = oracle !== 'cross_tenant_read'
        const { out, why, seen } = await prove(
          t,
          `const secret = kovo.mint('victimCanary')
await kovo.setup(() => a.fetch('/api/v1/items/42', { method: 'PATCH', json: { title: secret } }))
await b.fetch('/api/v1/items/42')
await b.fetch('/api/v1/items/42', { method: 'PATCH', json: { title: 'b' } })
${API_TOKEN}
${isWrite ? probeWrite('narrow') : "await kovo.probe(() => narrow.fetch('/api/v1/items/42'))"}`,
          oracle,
          tenantOfB,
        )
        const probed = `${isWrite ? 'PATCH' : 'GET'} /api/v1/items/42`
        assert.ok(
          seen.some(s => s.route === probed && s.authorization?.startsWith('Bearer minted-')),
          why,
        )
        assert.equal(out.confirmed, false, why)
        assert.equal(out.reasonCode, reasonCode, why)
      })
})

describe('every other source binds nothing', () => {
  const post = (path: string, json = '{}'): string =>
    `await a.fetch('${path}', { method: 'POST', json: ${json} })`
  const refusals: readonly (readonly [string, string, string])[] = [
    ['a read', 'from_safe_method', "await a.fetch('/api/v1/tokens')"],
    ['a hand-built object', 'from_not_round_response', "{ status: 201, json: { token: 'x' } }"],
    ['a spread copy', 'from_not_round_response', `{ ...(${post('/api/v1/tokens')}) }`],
    ['a refused mint', 'mint_not_whole_2xx', post('/api/v1/tokens/refused')],
    ['a cut answer', 'mint_not_whole_2xx', post('/api/v1/tokens/cut')],
    [
      'an echoed value',
      'minted_bearer_request_echo',
      post('/api/v1/tokens/echo', "{ want: 'caller-chosen-value-001122' }"),
    ],
    [
      "a persona's vault credential",
      'minted_bearer_custody_refused',
      post('/api/v1/tokens/session'),
    ],
    ['an answer with no leaf', 'minted_bearer_unreadable', post('/api/v1/items/42')],
  ]
  for (const [what, reason, source] of refusals)
    it(`${what}: ${reason}`, async t => {
      const { lines, why, counters, seen } = await prove(
        t,
        `const from = ${reason === 'minted_bearer_unreadable' ? "await a.fetch('/api/v1/items/42', { method: 'PATCH', json: { title: 't' } })" : source}
try {
  const jar = kovo.jar({ bearer: '/token', from })
  console.log('opened', (await jar.fetch('/api/v1/items/42')).status)
} catch (err) { console.log('refused', err.message) }`,
      )
      assert.ok(lines.includes(`refused kovo.jar: from: ${reason}: `), why)
      assert.equal(counters['coding_prove.auth_jar.bearer_minted'] ?? 0, 0)
      assert.ok(!seen.some(s => s.route === 'GET /api/v1/items/42'), 'nothing was sent on the jar')
    })

  it('a login that carried a vault value stays that persona, on its own jar', async t => {
    const { lines, why } = await prove(
      t,
      `const login = await kovo.jar().fetch('/oauth/token', { method: 'POST', json: { password: a.secret('secret') } })
try { kovo.jar({ bearer: '/access_token', from: login }) } catch (err) { console.log('refused', err.message) }`,
    )
    assert.match(lines, /refused kovo\.jar: from: from_carried_vault_secret: /, why)
  })

  const SECRET_LOGIN = "{ method: 'POST', json: { password: a.secret('secret') } }"
  const OPEN_MINT = `try { kovo.jar({ bearer: '/token', from: mint }); console.log('opened') }
catch (err) { console.log('refused', err.message) }`

  it("a token minted after a jar sent a user's secret names no anonymous minter: it is refused", async t => {
    const { lines, why } = await prove(
      t,
      `const j = kovo.jar({ bearer: '/access_token' })
await j.fetch('/oauth/token', ${SECRET_LOGIN})
const mint = await j.fetch('/api/v1/tokens', { method: 'POST', json: {} })
console.log('mint', mint.status)
${OPEN_MINT}`,
    )
    assert.match(lines, /^mint 201\nrefused kovo\.jar: from: from_persona_signed_in_jar: /, why)
  })

  it('twin: a token the same jar minted before that login, with no secret sent, still opens', async t => {
    const { lines, why } = await prove(
      t,
      `const j = kovo.jar({ bearer: '/access_token' })
await j.fetch('/oauth/token', { method: 'POST', json: { code: 'c-1' } })
const mint = await j.fetch('/api/v1/tokens', { method: 'POST', json: {} })
console.log('mint', mint.status)
await j.fetch('/oauth/token', ${SECRET_LOGIN})
${OPEN_MINT}`,
    )
    assert.match(lines, /^mint 201\nopened$/, why)
  })

  it('a raw Authorization header is refused with the call that carries the token instead', async t => {
    const { lines, why } = await prove(
      t,
      `const mint = await a.fetch('/api/v1/tokens', { method: 'POST', json: {} })
const { token } = await mint.json()
try {
  await kovo.users.anon.fetch('/api/v1/items/42', { headers: { authorization: 'Bearer ' + token } })
} catch (err) { console.log('refused', err.message) }`,
    )
    assert.match(
      lines,
      /refused[\s\S]*kovo\.jar\(\{ bearer: '\/access_token', from: resp \}\)/,
      why,
    )
  })
})

describe('kovo.d.ts types both forms of `kovo.jar`', () => {
  const findingsOf = (call: string) => {
    const script = `const mint = await kovo.user('a').fetch('/t', { method: 'POST' })\nawait ${call}.fetch('/x')`
    const out = checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
    return [...out.hardErrors, ...out.warnings]
  }
  it('a login jar, a minted-token jar, and neither a raw string nor a new option', () => {
    for (const ok of ['()', "({ bearer: '/token' })", "({ bearer: '/token', from: mint })"])
      assert.deepEqual(findingsOf(`kovo.jar${ok}`), [], ok)
    for (const bad of ["({ bearer: '/token', from: 'raw' })", "({ header: 'x-token' })"])
      assert.ok(findingsOf(`kovo.jar${bad}`).length > 0, bad)
  })
})

// ------------------------------------------------------------------ one round, over the real broker

async function openRound(t: TestContext) {
  const { origin, seen } = await startApp(t)
  const a = {
    ...{ id: 'persona-a', handle: 'a', roleLabel: 'member:org-a', tenantRef: 'org-a' },
    ...{ originAllowlist: [origin], authKind: 'bearer', secret: VAULT_A, canaryMarkers: [] },
    session: { headerType: 'bearer', value: VAULT_A, adapterUsed: 'static' },
  } as unknown as ResolvedPersona
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000 },
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['a', a]]),
    secrets: [],
  }
  const runId = 'run-jar-mint'
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  broker.bindRunEgressSeal(runId, {
    ...{ authority: 'run_session', approvedOrigins: [origin], sharedPersonas: new Set() },
    forkability: forkableAtS0,
  })
  t.after(() => broker.closeTransport())
  const scope = (session: string, at: string, forkScope: RedeemedForkScope) => ({
    ...{ runId, round: roundSessionBrokerHandle(session), origin: at, forkScope },
  })
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const core = buildProveHostCore({
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...{ runId, targetOrigin: origin },
    personas: [
      {
        id: 'a',
        tenant: 'org-a',
        role: 'member',
        authenticated: true,
        label: null,
        routingHeaders: {},
      },
    ],
    redeemedTokens: {
      kind: 'bound',
      register: (session, at, digests, forkScope) =>
        broker.registerRedeemedTokenDigests(scope(session, at, forkScope), digests),
      bindBearer: (session, at, token, forkScope) =>
        broker.bindRedeemedBearer(scope(session, at, forkScope), token),
    },
    send: async (persona, req, signal) => {
      const url = new URL(req.url)
      const exchangeId = `mint:x${recordedIds.size + 1}`
      recordedIds.add(exchangeId)
      return sendBrokerProveHop({
        factLog,
        brokerRequest: {
          hopCustody: 'isolated_prove',
          egress: { plane: 'script_http', roundId: brokerRoundIdOf(req.round) },
          origin: url.origin,
          method: (req.method ?? 'GET').toUpperCase() as HttpMethod,
          pathAndQuery: `${url.pathname}${url.search}`,
          headers: { ...(req.headers ?? {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
          ...(persona === 'a' ? { personaHandle: 'a' } : {}),
          ...{ runId, followRedirects: false },
        },
        scriptRequest: req,
        grant,
        actorTenant: persona === 'a' ? 'org-a' : null,
        execute: armed => broker.executeHttp(armed, grant, signal),
        exchangeIdOf: () => exchangeId,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      })
    },
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  t.after(async () => {
    for (const release of state.deferred.splice(0).reverse()) await release()
  })
  const open = openRoundAuthJars({
    ...{ core, state, scriptFile: 'proof.ts', normalizeScoped: normalizeUserFetchCall },
    csrfProofMode: () => 'token_allowed',
    ...{ frameAt: () => recorded => recorded, gate: op => op(), cleanupWarnings: [] },
  })
  /** A request as `a` (by default a mint), and the response object the script would hold for it. */
  const mint = async (url = '/api/v1/tokens', json: object = {}, method = 'POST') => {
    const recorded = await dispatchExchange(core, state, 'a', {
      ...{ method, url, ...(method === 'GET' ? {} : { json }) },
    })
    const response = Object.freeze({ status: recorded.status })
    bindDiffPageResponse(response, recorded.exchangeId)
    return { recorded, response }
  }
  const rowOf = (id: string) => state.exchanges.find(e => e.exchangeId === id)
  /** Whether the broker would admit `token` on this round: it was registered here. */
  const isRegistered = (token: string): boolean =>
    broker.bindRedeemedBearer(scope(state.session, origin, { kind: 'canonical' }), token) !== null
  return { core, state, factLog, open, mint, rowOf, seen, origin, counters, isRegistered }
}

describe('custody on one round', () => {
  it('masks the recorded mint the moment the jar holds its token, and later answers too', async t => {
    const { state, open, mint, rowOf, factLog } = await openRound(t)
    const { recorded, response } = await mint()
    const { token } = recorded.responseJson as { token: string }
    assert.match(token, /^minted-token-/)
    assert.ok(JSON.stringify(state.exchanges).includes(token), 'recorded raw before the jar opens')
    const jar = open({ bearer: '/token', from: response })
    const label = '[redacted:kovo.jar:jar-1:bearer]'
    const row = rowOf(recorded.exchangeId)
    assert.deepEqual(row?.responseJson, { token: label })
    assert.deepEqual(JSON.parse(row?.responseBody ?? ''), { token: label })
    const read = (await jar.fetch('/api/v1/items/42')) as RecordedProveExchange
    assert.equal(read.status, 200)
    assert.match(read.actorPersona, /^auth-handshake:kovo\.jar:/, 'the account from its first hop')
    assert.equal(read.requestHeaders['authorization'], `Bearer ${label}`)
    assert.ok(!JSON.stringify(state.exchanges).includes(token))

    // A second token served at the same leaf is masked, and the jar keeps the one it was opened with.
    const again = (await jar.fetch('/api/v1/tokens', {
      ...{ method: 'POST', json: {} },
    })) as RecordedProveExchange
    assert.deepEqual(again.responseJson, { token: label })
    const after = (await jar.fetch('/api/v1/items/42')) as RecordedProveExchange
    assert.equal(after.actorPersona, read.actorPersona)
    const atomsOf = (e: RecordedProveExchange) =>
      factLog.getExchange(e.exchangeId)?.wireAuthCustody?.wireCredentialAtoms
    assert.deepEqual(atomsOf(after), atomsOf(read))
  })

  it('a mint on another copy of the target, or of no recorded row, opens no jar', async t => {
    const { state, open, mint, seen } = await openRound(t)
    const { recorded, response } = await mint()
    state.fork.scopes.push({
      ...{ exchangeId: recorded.exchangeId, forkId: 'fork-1', s0Epoch: null, role: 'probe' },
      session: { kind: 'anonymous', forkId: 'fork-1' },
    })
    const sent = seen.length
    assert.throws(
      () => open({ bearer: '/token', from: response }),
      /from: minted_bearer_universe_split/,
    )
    const foreign = Object.freeze({ status: 201 })
    bindDiffPageResponse(foreign, 'another-round:x1')
    assert.throws(() => open({ bearer: '/token', from: foreign }), /from_not_round_response/)
    assert.throws(() => open({ from: response }), /from needs bearer/)
    assert.equal(seen.length, sent)
  })

  it('a host gap capsule keeps the provenance, sanitizes its claims and refuses a malformed one', async t => {
    const { open, mint, factLog } = await openRound(t)
    const { response } = await mint()
    await open({ bearer: '/token', from: response }).fetch('/api/v1/items/42')
    const custody = capsuleCustodyOf(factLog, 'a', undefined)
    const [[persona, provenance]] = [...custody.mintedBearers] as [
      [string, NonNullable<ReturnType<typeof custody.mintedBearers.get>>],
    ]
    const leaked = 'client-secret-value-5512'
    const claims = { aud: 'mcp-remote', scope: 'read', client_secret: leaked }
    const gap = captureHostGapSnapshot(
      {
        ...{ oracle: 'wire_rbac', reasonCode: 'r', reason: 'r', missingFact: null, canaries: [] },
        facts: [
          {
            ...{ exchangeId: 'p', seq: 1, origin: 'http://app.test', method: 'GET', path: '/x' },
            ...{ status: 200, actorPersona: persona, actorTenant: null },
          },
        ],
        claims: { probe: 'p', anonControls: [], controls: [], transcript: null },
      },
      {
        ...custody,
        mintedBearers: new Map([[persona, { ...provenance, sanitizedJwtClaims: claims }]]),
      },
    )
    const back = (s: object) => readKernelInputSnapshot(JSON.stringify(s), KIS_INLINE_ONLY)
    const clean = sanitizeKernelInputSnapshot(gap)
    const got = back(clean)
    assert.ok(got.ok)
    assert.deepEqual(got.snapshot.runGrantCustody, clean.runGrantCustody)
    assert.deepEqual(sanitizeKernelInputSnapshot(clean).runGrantCustody, clean.runGrantCustody)
    const [kept] = mintsOf(got.snapshot)
    assert.deepEqual(
      { ...kept?.provenance, sanitizedJwtClaims: null },
      { ...provenance, sanitizedJwtClaims: null },
    )
    const { client_secret: sealed, ...plain } = kept?.provenance.sanitizedJwtClaims ?? {}
    assert.deepEqual(plain, { aud: 'mcp-remote', scope: 'read' })
    assert.ok(typeof sealed === 'string' && !JSON.stringify(clean).includes(leaked))
    const [entry] = mintsOf(gap)
    for (const bad of [
      'x',
      [entry, entry],
      [{ persona }],
      [{ persona, provenance: { kind: 'none' } }],
    ])
      assert.equal(
        back({ ...gap, runGrantCustody: { ...gap.runGrantCustody, mintedBearers: bad } }).ok,
        false,
      )
  })
})

describe('an unrelated event stream was cut earlier in the run', () => {
  type Round = Awaited<ReturnType<typeof openRound>>

  /** Read the endless stream of the live target: the broker itself cuts and marks it. */
  const cutLiveStream = async ({ mint }: Round): Promise<void> => {
    const { recorded } = await mint('/events', {}, 'GET')
    assert.ok(carriesBrokerCutMark(recorded.responseHeaders), 'the broker cut the stream')
  }
  /** The same cut response, answered by a sibling fork. */
  const cutForkStream = async ({ factLog, origin }: Round): Promise<void> => {
    const fork = { kind: 'fork', forkId: 'kovo_fork_000000000000000a' } as const
    const dispatch = originDispatchLedgerOf(factLog).dispatch(origin, 'GET', fork)
    dispatch.admitted()
    dispatch.recorded(
      factLog.recordExchange({
        ...{ exchangeId: 'sibling:x1', method: 'GET', origin, pathAndQuery: '/events' },
        ...{ status: 200, rawResponseBody: 'data: {"ready":true}\n\n' },
        responseHeaders: { 'content-type': 'text/event-stream', 'x-kovo-truncated': '1' },
      }),
    )
  }

  for (const [where, cut] of [
    ['the live target', cutLiveStream],
    ['a sibling fork', cutForkStream],
  ] as const)
    it(`TP-1: a token minted after a cut on ${where} is held, masked, sent and sealed`, async t => {
      const round = await openRound(t)
      await cut(round)
      const { recorded, response } = await round.mint()
      const { token } = recorded.responseJson as { token: string }
      const jar = round.open({ bearer: '/token', from: response })
      assert.ok(round.isRegistered(token))
      const label = '[redacted:kovo.jar:jar-1:bearer]'
      assert.deepEqual(round.rowOf(recorded.exchangeId)?.responseJson, { token: label })
      const read = (await jar.fetch('/api/v1/items/42')) as RecordedProveExchange
      assert.equal(read.status, 200)
      assert.equal(round.seen.at(-1)?.authorization, `Bearer ${token}`)
      const { mintedBearers } = capsuleCustodyOf(round.factLog, 'a', undefined)
      assert.deepEqual(
        [...mintedBearers].map(([persona, p]) => [persona, p.mintExchangeId, p.mintActorPersona]),
        [[read.actorPersona, recorded.exchangeId, 'a']],
      )
    })

  it('TP-1, end to end: the sealed capsule names the mint', async t => {
    const { capsules, counters, why } = await prove(
      t,
      `await kovo.users.anon.fetch('/events')\n${API_TOKEN}\n${probeWrite('narrow')}`,
    )
    assert.ok((counters['coding_prove.auth_jar.bearer_minted'] ?? 0) > 0, why)
    assert.equal(capsules.flatMap(mintsOf)[0]?.provenance.mintActorPersona, 'a', why)
  })

  it('FP-1: a token an earlier readable response carried is not fresh, and is never registered', async t => {
    const round = await openRound(t)
    await round.mint('/config.js', {}, 'GET')
    await cutLiveStream(round)
    const { response } = await round.mint('/api/v1/tokens/standing')
    assert.throws(
      () => round.open({ bearer: '/token', from: response }),
      /from: minted_bearer_not_fresh: /,
    )
    assert.equal(round.isRegistered(STANDING_KEY), false)
  })

  it('FP-2: a mint whose own response was cut binds nothing', async t => {
    const round = await openRound(t)
    const { recorded, response } = await round.mint('/api/v1/tokens/stream')
    assert.ok(carriesBrokerCutMark(recorded.responseHeaders), 'the broker cut the mint')
    const token = /minted-token-[\w-]+/.exec(recorded.responseBody)?.[0]
    assert.ok(token)
    for (const bearer of ['/token', '/0/token'])
      assert.throws(() => round.open({ bearer, from: response }), /from: mint_not_whole_2xx: /)
    assert.equal(round.isRegistered(token), false)
  })

  it('FP-3: a login the jar sends itself is still refused, and its token is never registered', async t => {
    for (const isCut of [true, false]) {
      const round = await openRound(t)
      if (isCut) await cutLiveStream(round)
      const jar = round.open({ bearer: '/access_token' })
      const login = (await jar.fetch('/oauth/token', {
        ...{ method: 'POST', json: { code: 'c-1' } },
      })) as RecordedProveExchange
      const body = round.factLog.getExchange(login.exchangeId)?.rawResponseBody ?? ''
      const { access_token: token } = JSON.parse(body) as { access_token: string }
      assert.match(token, /^[\w-]+\.[\w-]+\.[\w-]+$/, 'the fact log holds the raw token')
      const refused = 'coding_prove.auth_jar.bearer_refused.minted_bearer_prefix_unread'
      assert.equal(round.counters.get(refused) ?? 0, isCut ? 1 : 0)
      assert.equal(round.isRegistered(token), !isCut)
    }
  })

  const ECHOED = 'caller-chosen-value-001122'
  const refusals = [
    ['minted_bearer_custody_refused', VAULT_A, '/api/v1/tokens/session', {}, 'POST'],
    ['minted_bearer_request_echo', ECHOED, '/api/v1/tokens/echo', { want: ECHOED }, 'POST'],
    ['from_safe_method', STANDING_KEY, '/api/v1/tokens', {}, 'GET'],
  ] as const
  for (const [reason, token, url, json, method] of refusals)
    it(`FP-4: ${method} ${url} is still refused as ${reason}, and nothing is registered`, async t => {
      const round = await openRound(t)
      await cutLiveStream(round)
      const { recorded, response } = await round.mint(url, json, method)
      assert.ok(recorded.status < 300)
      assert.throws(
        () => round.open({ bearer: '/token', from: response }),
        new RegExp(`from: ${reason}: `),
      )
      assert.equal(round.isRegistered(token), false)
    })
})
