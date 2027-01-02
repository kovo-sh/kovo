/**
 * `kovo.jar({ bearer })`: the JSON token a login mints is read, masked, held and sent by the host. Everything runs the
 * production prove host (`prove-host-dispatch.ts`, `prove-auth-jar-transition.ts`) over the real `RequestBroker` and a
 * live loopback app:
 *  - end to end: a factor-less JSON token login that elevates the enrolled user confirms; a `pre_auth_token`, a public
 *    `/config.js` token, an echoed caller value, a `207` answer and a missing leaf each reject with their own code;
 *  - at the seal: the sealed fact, its wire binding, the masked script view, where the token rides, a fork / live split;
 *  - `passwordCanary` never arms on a sign-in that sent a vault value, and a proof round's script no longer redeems a
 *    token the run merely observed.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import {
  brokerRoundIdOf,
  roundSessionBrokerHandle,
} from '../src/server/boundary/auth/broker-session-keys.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RedeemedForkScope } from '../src/server/boundary/transport/broker-redeemed-tokens.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  openRoundAuthJars,
  sealAuthJarTransition,
  type AuthJarTransitionSeal,
} from '../src/server/verify/coding-prove/prove-auth-jar-transition.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  normalizeUserFetchCall,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { On } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** `alice`'s vault session, and (through `alice.secret('secret')`) her login password. */
const VAULT = 'alice-vault-credential-7f3a'
const PUBLIC_TOKEN = 'public-app-token-00112233445566'

/**
 *  - `mfa_bypass`: a password login without `otp` mints a full-scope token;
 *  - `with_cookie`: like it, and it sets a `sid` cookie the app also reads;
 *  - `pre_auth_token`: the token reads nothing until the second factor;
 *  - `static_token`: every login serves the token `/config.js` publishes;
 *  - `echo`: the login serves back the `device` value the caller sent, and accepts it;
 *  - `multi_status`: the login answers `207`;
 *  - `no_leaf`: the login serves no token.
 */
type LoginMode =
  | 'mfa_bypass'
  | 'with_cookie'
  | 'pre_auth_token'
  | 'static_token'
  | 'echo'
  | 'multi_status'
  | 'no_leaf'

interface Seen {
  readonly path: string
  readonly authorization: string | undefined
}

async function startApp(t: Pick<TestContext, 'after'>, mode: LoginMode) {
  const seen: Seen[] = []
  const live = new Set<string>()
  const accounts = new Map<string, string>([['alice', VAULT]])
  let minted = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const path = req.url ?? '/'
      const { authorization } = req.headers
      seen.push({ path, authorization })
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const body = raw === '' ? {} : (JSON.parse(raw) as Record<string, string>)
      if (path === '/config.js') return send(200, { apiToken: PUBLIC_TOKEN })
      if (path === '/api/signup') {
        accounts.set(body['email'] ?? '', body['password'] ?? '')
        return send(201, { created: true })
      }
      if (path === '/api/auth/login') {
        const known = accounts.get(body['email'] ?? '')
        if (known === undefined || known !== body['password']) return send(401, { error: 'login' })
        if (body['otp'] !== undefined)
          return send(401, { error: 'invalid_factor' }, { otp: 'required; app' })
        const token =
          mode === 'static_token'
            ? PUBLIC_TOKEN
            : mode === 'echo'
              ? String(body['device'])
              : `minted-token-${String(++minted).padStart(4, '0')}-${origin.split(':').at(-1)}`
        if (mode === 'no_leaf') return send(200, { signedIn: true })
        if (mode !== 'pre_auth_token') live.add(token)
        return send(
          mode === 'multi_status' ? 207 : 200,
          { access_token: token },
          mode === 'with_cookie' ? { 'set-cookie': `sid=${token}-c; Path=/; HttpOnly` } : {},
        )
      }
      const bearer = authorization?.replace(/^Bearer /, '')
      if (bearer === VAULT || (bearer !== undefined && live.has(bearer)))
        return send(200, { id: 'alice', mfa: { enrolled: true }, session: bearer })
      return send(401, { error: 'unauthenticated' })
    })
  })
  return { origin, seen }
}

// ------------------------------------------------------------------ end to end, through the kernel

const ARGS = { effect: 'session_elevation', statePath: '/mfa/enrolled', identityPath: '/id' }

const loginScript = (over: { readonly first?: string; readonly extra?: string } = {}): string => `
const alice = kovo.users.all.find(u => u.id === 'alice')
const creds = { email: 'alice', password: alice.secret('secret')${over.extra ?? ''} }
const login = (jar, json) => jar.fetch('/api/auth/login', { method: 'POST', json })
const open = () => kovo.jar({ bearer: '/access_token' })
${over.first ?? ''}
await kovo.control('enrollmentWitness', () => alice.fetch('/api/user'))
const wrongJar = open()
await kovo.control('wrongFactor', () => login(wrongJar, { ...creds, otp: '000000' }))
await kovo.control('wrongFactorReadback', () => wrongJar.fetch('/api/user'))
await kovo.control('unauthControl', () => login(open(), {}))
const jar = open()
await kovo.probe(() => login(jar, creds), { observe: () => jar.fetch('/api/user') })`

async function runtimeOf(t: TestContext, mode: LoginMode) {
  const app = await startApp(t, mode)
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      alice: { headers: { authorization: `Bearer ${VAULT}` }, principalIdentifier: 'alice' },
    },
  })
  t.after(() => rt.dispose())
  return { rt, seen: app.seen }
}

async function proveElevation(t: TestContext, mode: LoginMode, script = loginScript()) {
  const { rt } = await runtimeOf(t, mode)
  const out = await rt.kernel.runProofScript({ oracle: 'step_up_bypass', args: ARGS, script })
  return { out, counters: rt.counters() }
}

describe('JSON token login elevation, end to end', () => {
  for (const mode of ['mfa_bypass', 'with_cookie'] as const)
    it(`confirms ${mode}`, async t => {
      const { out, counters } = await proveElevation(t, mode)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok((counters['coding_prove.auth_jar.bearer_minted'] ?? 0) > 0)
    })

  it('clean twin: a pre_auth_token refused on the protected read rejects there', async t => {
    const { out } = await proveElevation(t, 'pre_auth_token')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.reasonCode ?? '', /after_readback_not_ok/, JSON.stringify(out))
  })

  const device = "'caller-chosen-device-0011223344'"
  const refusals: readonly (readonly [LoginMode, string, string])[] = [
    [
      'static_token',
      'minted_bearer_not_fresh',
      loginScript({ first: "await kovo.users.anon.fetch('/config.js')" }),
    ],
    ['echo', 'minted_bearer_request_echo', loginScript({ extra: `, device: ${device}` })],
    ['multi_status', 'mint_not_whole_2xx', loginScript()],
    ['no_leaf', 'probe_minted_no_credential', loginScript()],
  ]
  for (const [mode, reason, script] of refusals)
    it(`clean twin: ${mode} fails closed with ${reason}`, async t => {
      const { out, counters } = await proveElevation(t, mode, script)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'step_up_bypass_jar_transition_unattested', JSON.stringify(out))
      assert.ok(out.hint?.includes(`kovo.jar() transition: ${reason}: `), String(out.hint))
      assert.equal(counters['coding_prove.auth_jar.bearer_minted'] ?? 0, 0)
    })
})

// ------------------------------------------------------------------ host sign-ins and the run-wide channel

/** Run `script` in proof rounds and return round 1's console lines (a round without a probe always rejects). */
async function consoleOf(t: TestContext, script: string) {
  const { rt, seen } = await runtimeOf(t, 'mfa_bypass')
  const out = await rt.kernel.runProofScript({ oracle: 'step_up_bypass', args: ARGS, script })
  assert.equal(out.confirmed, false)
  const factLog = rt.cell.seam.swarmRuntime?.factLog
  assert.ok(factLog)
  return { lines: (out.console?.round1 ?? []).join('\n'), out: JSON.stringify(out), seen, factLog }
}

const signInAs = (email: string, password: string): string => `
const me = await kovo.users.anon.loginAs({ label: 'own', steps: [{
  request: { method: 'POST', url: '/api/auth/login', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: ${email}, password: ${password} }) },
  capture: { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } } }] })
console.log('read', (await me.fetch('/api/user')).status)
const canary = kovo.mint('passwordCanary', { persona: me.id })
console.log('canary', canary.kind, canary.reason)`

describe('host sign-ins in a proof round', () => {
  it('passwordCanary never arms on a sign-in that sent a vault password', async t => {
    const alice = "kovo.users.all.find(u => u.id === 'alice')"
    const { lines, out, factLog } = await consoleOf(
      t,
      signInAs("'alice'", `${alice}.secret('secret')`),
    )
    assert.match(lines, /read 200/, out)
    assert.match(lines, /canary unarmed vault_account_shared/, out)
    assert.ok(
      factLog
        .orderedExchanges()
        .some(f => f.method === 'POST' && f.pathAndQuery === '/api/auth/login' && f.status === 200),
      'loginAs sealed the sign-in response in the run fact log',
    )
  })

  it('TP twin: it arms on an account of its own, beside a vault secret another request used', async t => {
    const { lines, out } = await consoleOf(
      t,
      `const alice = kovo.users.all.find(u => u.id === 'alice')
await kovo.jar().fetch('/api/auth/login', { method: 'POST', json: { email: 'alice', password: alice.secret('secret') } })
const own = kovo.users.disposable()
const jar = kovo.jar({ bearer: '/access_token' })
await jar.fetch('/api/signup', { method: 'POST', json: own })
await jar.fetch('/api/auth/login', { method: 'POST', json: own })
console.log('jar', (await jar.fetch('/api/user')).status)
${signInAs('own.email', 'own.password')}`,
    )
    assert.match(lines, /jar 200/, out)
    assert.match(lines, /read 200/, out)
    assert.match(lines, /canary armed/, out)
  })

  it('a script never redeems a token the run merely observed, and the refusal names kovo.jar', async t => {
    const { lines, out, seen } = await consoleOf(
      t,
      `const res = await kovo.users.anon.fetch('/config.js')
const { apiToken } = await res.json()
try {
  await kovo.users.anon.fetch('/api/user', { headers: { authorization: 'Bearer ' + apiToken } })
} catch (err) { console.log('refused', err.message) }`,
    )
    assert.match(lines, /refused[\s\S]*kovo\.jar\(\{ bearer: '\/access_token' \}\)/, out)
    assert.ok(!seen.some(s => s.authorization === `Bearer ${PUBLIC_TOKEN}`))
  })
})

// ------------------------------------------------------------------ the seal, over the real broker

async function openRound(
  t: TestContext,
  mode: LoginMode = 'mfa_bypass',
  lab: 'live_only' | 'forks' = 'live_only',
) {
  const app = await startApp(t, mode)
  const fork = await startApp(t, mode)
  const { origin } = app
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(),
    secrets: [],
  }
  const runId = 'run-jar-bearer'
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
  const forks: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => ({
        kind: 'forked',
        fork: {
          ...{ forkId: 'kovo_fork_0000000000000001', origin: fork.origin, dispose: async () => {} },
          ...{ fsSentinel: { kind: 'not_armed' }, dbSnapshots: NO_FORK_DB },
          ...FRESH_FORK_POD,
          ...FORK_IDLE,
        },
      }),
    },
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const core = buildProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...{ runId, targetOrigin: origin, personas: [] },
    ...(lab === 'forks' ? { forkUniverse: forks } : {}),
    redeemedTokens: {
      kind: 'bound',
      register: (session, at, digests, forkScope) =>
        broker.registerRedeemedTokenDigests(scope(session, at, forkScope), digests),
      bindBearer: (session, at, token, forkScope) =>
        broker.bindRedeemedBearer(scope(session, at, forkScope), token),
    },
    send: async (_persona, req, signal) => {
      const url = new URL(req.url)
      const exchangeId = `bearer:x${recordedIds.size + 1}`
      recordedIds.add(exchangeId)
      return sendBrokerProveHop({
        factLog,
        brokerRequest: {
          hopCustody: 'isolated_prove',
          egress: { plane: 'script_http', roundId: brokerRoundIdOf(req.round) },
          origin: url.origin,
          method: req.method.toUpperCase() as HttpMethod,
          pathAndQuery: `${url.pathname}${url.search}`,
          headers: { ...(req.headers ?? {}) },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
          ...(req.forkDial ? { forkDial: req.forkDial } : {}),
          ...{ runId, followRedirects: false },
        },
        scriptRequest: req,
        grant,
        actorTenant: null,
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
  const jar = (...args: unknown[]) => {
    const opened = open(...args)
    return (path: string, init?: unknown) =>
      opened.fetch(path, init) as Promise<RecordedProveExchange>
  }
  return { ...app, fork, core, state, factLog, open, jar }
}
type Round = Awaited<ReturnType<typeof openRound>>

const LOGIN = { method: 'POST', json: { email: 'alice', password: VAULT } }
const BEARER = { bearer: '/access_token' }
const LABEL = '[redacted:kovo.jar:jar-1:bearer]'

async function signIn(call: ReturnType<Round['jar']>) {
  const before = await call('/api/user')
  const login = await call('/api/auth/login', LOGIN)
  const after = await call('/api/user')
  return { before, login, after }
}
const seal = (
  { core, state }: Round,
  { before, login, after }: Awaited<ReturnType<typeof signIn>>,
): AuthJarTransitionSeal => sealAuthJarTransition(core, state, { before, ceremony: [login], after })

const gapOf = (s: AuthJarTransitionSeal): string => (s.kind === 'unattested' ? s.reason : s.kind)

describe('minted bearer custody at the seal', () => {
  it('seals a minted_bearer fact bound to the atom the read carried, and never shows the token', async t => {
    const round = await openRound(t)
    const hops = await signIn(round.jar(BEARER))
    assert.deepEqual([hops.before.status, hops.login.status, hops.after.status], [401, 200, 200])
    const sealed = seal(round, hops)
    assert.ok(sealed.kind === 'attested', JSON.stringify(sealed))
    const { fact } = sealed
    assert.ok(fact.kind === 'minted_bearer')
    assert.deepEqual(fact.credentialPath, ['access_token'])
    assert.equal(fact.mintExchangeId, hops.login.exchangeId)
    assert.deepEqual(fact.transitionedCookies, [])
    assert.deepEqual(fact.principal, { kind: 'unattributed' })
    const atoms = round.factLog.getExchange(hops.after.exchangeId)?.wireAuthCustody
    assert.deepEqual(
      atoms?.wireCredentialAtoms.map(a => a.valueHmac),
      fact.carriedMintedHmacs,
    )
    // The login response, the echo in the protected read and the recorded request all hold the label.
    assert.deepEqual(hops.login.responseJson, { access_token: LABEL })
    assert.ok(hops.after.responseBody.includes(LABEL))
    assert.equal(hops.after.requestHeaders['authorization'], `Bearer ${LABEL}`)
    const wire = round.seen.at(-1)?.authorization ?? ''
    assert.match(wire, /^Bearer minted-token-/)
    assert.ok(!JSON.stringify(round.state.exchanges).includes(wire.slice('Bearer '.length)))
  })

  it('a cookie login still seals as cookie_jar, and a jar without `bearer` sends no token', async t => {
    const round = await openRound(t, 'with_cookie')
    const hops = await signIn(round.jar())
    const sealed = seal(round, hops)
    assert.ok(sealed.kind === 'attested', JSON.stringify(sealed))
    assert.ok(sealed.fact.kind === 'cookie_jar')
    assert.deepEqual(sealed.fact.transitionedCookies, ['sid'])
    assert.ok(round.seen.every(s => s.authorization === undefined))
  })

  it('equal credentials share one fingerprint; a second login has another', async t => {
    const round = await openRound(t)
    const first = seal(round, await signIn(round.jar(BEARER)))
    const second = seal(round, await signIn(round.jar(BEARER)))
    assert.ok(first.kind === 'attested' && second.kind === 'attested')
    assert.notEqual(
      first.fact.elevatedCredentialFingerprint,
      second.fact.elevatedCredentialFingerprint,
    )
  })

  it('a token a sibling jar was handed is not fresh', async t => {
    const round = await openRound(t, 'static_token')
    assert.equal(gapOf(seal(round, await signIn(round.jar(BEARER)))), 'attested')
    assert.equal(gapOf(seal(round, await signIn(round.jar(BEARER)))), 'minted_bearer_not_fresh')
  })

  it('a cut earlier response cannot show the token was absent, a whole one can', async t => {
    for (const [headers, expected] of [
      [{ 'x-kovo-truncated': '1' }, 'minted_bearer_prefix_unread'],
      [{}, 'attested'],
    ] as const) {
      const round = await openRound(t)
      round.factLog.recordExchange({
        ...{ exchangeId: 'explore:x1', method: 'GET', origin: round.origin, status: 200 },
        ...{ pathAndQuery: '/app.js', responseHeaders: headers, rawResponseBody: 'const app =' },
      })
      assert.equal(gapOf(seal(round, await signIn(round.jar(BEARER)))), expected)
    }
  })

  it('a token minted on a fork rides that fork and never the live target', async t => {
    const round = await openRound(t, 'mfa_bypass', 'forks')
    const call = round.jar(BEARER)
    const hops = await signIn(call)
    assert.equal(hops.after.status, 200)
    assert.equal(gapOf(seal(round, hops)), 'attested')
    const onFork = round.fork.seen.length
    // No event leads a forked round back to the live target: the round is handed a live ledger instead.
    const live = Object.assign(newSharedRoundForkLedger(), { scopes: round.state.fork.scopes })
    live.send(On.DialedLive())
    Object.assign(round.state, { fork: live })
    await assert.rejects(call('/api/user'), /minted_bearer_universe_split/)
    assert.deepEqual([round.fork.seen.length, round.seen.length], [onFork, 0], 'nothing was sent')
  })

  it('a hop on another copy of the target than the rest of the jar never seals', async t => {
    const round = await openRound(t)
    const hops = await signIn(round.jar(BEARER))
    round.state.fork.scopes.push({
      ...{ exchangeId: hops.login.exchangeId, forkId: 'fork-1', s0Epoch: null, role: 'probe' },
      session: { kind: 'anonymous', forkId: 'fork-1' },
    })
    assert.equal(gapOf(seal(round, hops)), 'minted_bearer_universe_split')
  })

  it('refuses a manual Authorization header and a malformed option before anything is sent', async t => {
    const round = await openRound(t)
    const manual = round.jar(BEARER)('/api/user', { headers: { authorization: 'Bearer x' } })
    await assert.rejects(manual, /refuses credential header/)
    for (const args of [['/access_token'], [{ token: '/a' }], [{ bearer: '' }], [{ bearer: 7 }]])
      assert.throws(() => round.open(...args), ProveSandboxApiMisuseError, JSON.stringify(args))
    assert.equal(round.seen.length, 0)
    const plain = await dispatchExchange(round.core, round.state, 'anonymous', { url: '/api/user' })
    assert.equal(plain.status, 401)
  })
})
