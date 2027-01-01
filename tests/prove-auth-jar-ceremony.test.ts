/**
 * `kovo.jar()` login ceremonies of 1..N hops (`prove-auth-jar-transition.ts`, `prove-auth-jar-atom-algebra.ts`), over a
 * real loopback app, the real `RequestBroker` jar, a real `HostFactLog` and the prove host's own dispatch:
 *  - a two-step login whose challenge cookie is scoped to `Path=/auth` seals, and its one-hop reading is refused;
 *  - calls on one jar are sent one at a time in call order, and a failed call never blocks the next;
 *  - missing or overlapping host order stamps, a split universe and a credential seen before the ceremony ended all
 *    fail closed;
 *  - a `user.secret` value carried by a ceremony hop is stated on the fact.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import { HEADER_VALUE_CEILING_CHARS } from '../src/server/boundary/egress/gateway-types.ts'
import { roundSessionBrokerHandle } from '../src/server/boundary/auth/broker-session-keys.ts'
import {
  RequestBroker,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import type {
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  sealJarAtomAlgebra,
  type JarCookieTransition,
  type JarWireHop,
} from '../src/server/verify/coding-prove/prove-auth-jar-atom-algebra.ts'
import {
  openRoundAuthJars,
  sealAuthJarTransition,
  type AuthJarTransitionSeal,
} from '../src/server/verify/coding-prove/prove-auth-jar-transition.ts'
import type { CsrfBinding } from '../src/server/verify/coding-prove/prove-csrf-binding.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  recordHostOrder,
  roundHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { normalizeUserFetchCall } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ------------------------------------------------------------------ pure algebra

const atom = (name: string, value: string): WireCredentialAtom => ({
  carrier: 'cookie',
  name,
  valueHmac: value as WireBindingHmac,
})
const mint = (name: string, value: string, path = '/'): JarCookieTransition => ({
  kind: 'minted',
  name,
  valueHmac: value as WireBindingHmac,
  path,
})
const clear = (name: string, path = '/'): JarCookieTransition => ({ kind: 'cleared', name, path })
const hop = (
  requestPath: string,
  presented: readonly WireCredentialAtom[],
  transitions: readonly JarCookieTransition[] = [],
  vaultReplay = false,
): JarWireHop => ({ requestPath, presented, transitions, vaultReplay })

const challenge = atom('challenge', 'c1')
const sid = atom('sid', 's1')
const outcome = (input: Parameters<typeof sealJarAtomAlgebra>[0]): string => {
  const seal = sealJarAtomAlgebra(input)
  return seal.kind === 'attested' ? 'attested' : seal.reason
}

describe('path-aware (name, path) cookie replay', () => {
  const options = hop('/auth/options', [], [mint('challenge', 'c1', '/auth')])
  const verify = hop('/auth/verify', [challenge], [mint('sid', 's1'), clear('challenge', '/auth')])

  it('a challenge minted by one ceremony hop rides the next, over three hops too', () => {
    const input = { priorHops: [], before: hop('/account', []), after: hop('/account', [sid]) }
    assert.equal(outcome({ ...input, ceremony: [options, verify] }), 'attested')
    const start = hop('/auth/start', [], [mint('flow', 'f1', '/auth')])
    const flow = atom('flow', 'f1')
    const ceremony = [
      start,
      { ...options, presented: [flow] },
      { ...verify, presented: [flow, challenge] },
    ] as const
    assert.equal(outcome({ ...input, ceremony }), 'attested')
  })

  it('a pre-ceremony challenge scoped away from beforeRead may ride the ceremony only when vault-free', () => {
    const input = {
      before: hop('/account', []),
      ceremony: [verify] as const,
      after: hop('/account', [sid]),
    }
    assert.equal(outcome({ ...input, priorHops: [options] }), 'attested')
    assert.equal(
      outcome({ ...input, priorHops: [{ ...options, vaultReplay: true }] }),
      'pre_probe_jar_not_credential_free',
    )
    // A `Path=/` cookie reaches beforeRead, so one that did not ride it is unexplained.
    const wide = hop('/auth/options', [], [mint('challenge', 'c1')])
    assert.equal(outcome({ ...input, priorHops: [wide] }), 'pre_probe_jar_not_credential_free')
  })

  it('a cookie never credits a request its path does not reach', () => {
    const before = hop('/account', [])
    const outOfPath = { ...verify, requestPath: '/login/verify' }
    assert.equal(
      outcome({
        priorHops: [],
        before,
        ceremony: [options, outOfPath],
        after: hop('/account', [sid]),
      }),
      'pre_probe_jar_not_credential_free',
    )
    const scoped = hop('/auth/verify', [], [mint('sid', 's1', '/auth')])
    assert.equal(
      outcome({ priorHops: [], before, ceremony: [scoped], after: hop('/account', [sid]) }),
      'after_missing_probe_credential',
    )
  })

  it('same-name cookies at two paths are two cookies: clearing one keeps the other', () => {
    const login = hop('/auth/verify', [], [mint('sid', 's1'), mint('sid', 's2', '/auth')])
    const input = { priorHops: [], before: hop('/account', []), after: hop('/account', [sid]) }
    const logoutAuth = hop('/auth/done', [atom('sid', 's2')], [clear('sid', '/auth')])
    assert.equal(outcome({ ...input, ceremony: [login, logoutAuth] }), 'attested')
    const logoutAll = hop('/auth/done', [atom('sid', 's2')], [clear('sid')])
    assert.equal(
      outcome({ ...input, ceremony: [login, logoutAll] }),
      'after_missing_probe_credential',
    )
  })

  it('a ceremony that only re-issues a value the jar already held mints no credential', () => {
    const prior = hop('/auth/options', [], [mint('sid', 's1', '/auth')])
    const reissue = hop('/auth/verify', [sid], [mint('sid', 's1')])
    assert.equal(
      outcome({
        priorHops: [prior],
        before: hop('/account', []),
        ceremony: [reissue],
        after: hop('/account', [sid]),
      }),
      'probe_minted_no_credential',
    )
  })
})

// ------------------------------------------------------------------ real wire

interface Seen {
  readonly path: string
  readonly cookie: string
  readonly body: string
}
/**
 * `shared_session`: every login is handed one server-wide session value. `oversized_cookie`: the login also sets a cookie
 * line past the broker's header ceiling, so the recorded line loses its attributes.
 */
type LoginMode = 'fresh_session' | 'shared_session' | 'oversized_cookie'

/** Two-step login: `/auth/options` sets a `Path=/auth` challenge that `/auth/verify` trades for a session. */
async function startLoginApp(t: Pick<TestContext, 'after'>, mode: LoginMode) {
  const seen: Seen[] = []
  const sessions = new Set<string>()
  let minted = 0
  let inFlight = 0
  let maxInFlight = 0
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    maxInFlight = Math.max(maxInFlight, ++inFlight)
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const path = req.url ?? '/'
      const cookie = req.headers.cookie ?? ''
      seen.push({ path, cookie, body })
      const send = (status: number, cookies: string[] = []) => {
        inFlight--
        res.writeHead(status, { 'content-type': 'application/json', 'set-cookie': cookies })
        res.end(JSON.stringify({ status }))
      }
      if (path === '/auth/options') {
        // Slow on purpose: an unqueued next hop would overtake this response and miss its challenge.
        setTimeout(() => send(200, [`challenge=ch-${++minted}; Path=/auth; HttpOnly`]), 40)
        return
      }
      if (path === '/auth/verify') {
        if (!/challenge=ch-\d+/.test(cookie)) return send(401)
        const value = mode === 'shared_session' ? 'sess-shared-0001' : `sess-fresh-${++minted}`
        sessions.add(value)
        return send(200, [
          'challenge=; Path=/auth; Max-Age=0',
          `sid=${value}; Path=/; Expires=Wed, 01 Jan 2098 00:00:00 GMT; HttpOnly`,
          ...(mode === 'oversized_cookie'
            ? [`pad=${'x'.repeat(HEADER_VALUE_CEILING_CHARS)}; Path=/auth`]
            : []),
        ])
      }
      const held = /(?:^|;\s*)sid=([^;]+)/.exec(cookie)?.[1]
      send(held !== undefined && sessions.has(held) ? 200 : 401)
    })
  })
  return { origin, seen, maxInFlight: () => maxInFlight }
}

/** A proof round whose `kovo.jar()` rides the real broker; `call` returns the exchange the host recorded. */
async function openJarRound(t: Pick<TestContext, 'after'>, mode: LoginMode = 'fresh_session') {
  const app = await startLoginApp(t, mode)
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
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const core = buildProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-jar-ceremony',
    targetOrigin: origin,
    personas: [],
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (_persona, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
        followRedirects: false,
      }
      const exchangeId = `jar:x${recordedIds.size + 1}`
      recordedIds.add(exchangeId)
      return sendBrokerProveHop({
        factLog,
        brokerRequest: brokerReq,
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
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  t.after(async () => {
    for (const release of state.deferred.splice(0).reverse()) await release()
  })
  const openJar = openRoundAuthJars({
    core,
    state,
    scriptFile: 'proof.ts',
    normalizeScoped: normalizeUserFetchCall,
    csrfProofMode: () => 'token_allowed',
    frameAt: () => recorded => recorded,
    gate: op => op(),
    cleanupWarnings: [],
  })
  const jar = () => {
    const opened = openJar()
    const call = (path: string, json?: unknown, csrf?: CsrfBinding) =>
      opened.fetch(
        path,
        json === undefined ? undefined : { method: 'POST', json, csrf },
      ) as Promise<RecordedProveExchange>
    return call
  }
  const span = (ex: RecordedProveExchange) => {
    const { sentOrder, doneOrder } = roundHostOrder(state, ex.exchangeId)
    assert.ok(sentOrder !== null && doneOrder !== null)
    return { sentOrder, doneOrder }
  }
  return { ...app, core, state, counters, jar, span }
}
type JarRound = Awaited<ReturnType<typeof openJarRound>>

/** beforeRead -> options -> verify -> afterRead on one new jar. */
async function twoStepLogin(round: JarRound, verifyJson: unknown = { assertion: 'signed' }) {
  const call = round.jar()
  const before = await call('/account')
  const options = await call('/auth/options', { user: 'owner' })
  const verify = await call('/auth/verify', verifyJson)
  const after = await call('/account')
  assert.deepEqual(
    [before.status, options.status, verify.status, after.status],
    [401, 200, 200, 200],
  )
  return { before, options, verify, after }
}
type Login = Awaited<ReturnType<typeof twoStepLogin>>

const sealLogin = (
  { core, state }: JarRound,
  { before, options, verify, after }: Login,
): AuthJarTransitionSeal =>
  sealAuthJarTransition(core, state, { before, ceremony: [options, verify], after })

function assertGap(seal: AuthJarTransitionSeal, reason: string): void {
  assert.equal(seal.kind === 'unattested' ? seal.reason : seal.kind, reason, JSON.stringify(seal))
}

describe('kovo.jar() login ceremonies over the real broker', () => {
  it('seals a two-step login whose challenge cookie is scoped to Path=/auth', async t => {
    const round = await openJarRound(t)
    const login = await twoStepLogin(round)
    const seal = sealLogin(round, login)
    assert.ok(seal.kind === 'attested', JSON.stringify(seal))
    assert.deepEqual(seal.fact.ceremonyExchangeIds, [
      login.options.exchangeId,
      login.verify.exchangeId,
    ])
    assert.deepEqual(seal.fact.transitionedCookies, ['sid'])
    assert.equal(seal.fact.ceremonyCarriedVaultSecret, false)
    assert.equal(round.counters.get('coding_prove.auth_jar.ceremony_sealed'), 1)
  })

  it('seals the one-hop ceremony when the challenge was fetched before beforeRead', async t => {
    const round = await openJarRound(t)
    const call = round.jar()
    await call('/auth/options', {})
    const before = await call('/account')
    const probe = await call('/auth/verify', {})
    const after = await call('/account')
    const seal = sealAuthJarTransition(round.core, round.state, {
      before,
      ceremony: [probe],
      after,
    })
    assert.equal(seal.kind, 'attested', JSON.stringify(seal))
  })

  it('refuses a jar request inside the window that the ceremony does not declare', async t => {
    const round = await openJarRound(t)
    const { before, verify, after } = await twoStepLogin(round)
    const { core, state } = round
    assertGap(
      sealAuthJarTransition(core, state, { before, ceremony: [verify], after }),
      'intervening_jar_exchange',
    )
  })

  /** A token read of `fromPath` (any response header serves as the token here), sent as `x-guard`. */
  const guardFrom = (fromPath: string): CsrfBinding => ({
    from: { kind: 'header', name: 'content-type', fromPath },
    to: { kind: 'header', name: 'x-guard' },
  })

  it('a declared csrf token is read in the turn of its request, and that read is no ceremony hop', async t => {
    const round = await openJarRound(t)
    const call = round.jar()
    const [before, verify, after] = await Promise.all([
      call('/account'),
      call('/auth/verify', {}, guardFrom('/auth/options')),
      call('/account'),
    ])
    assert.deepEqual(
      round.seen.map(s => s.path),
      ['/account', '/auth/options', '/auth/verify', '/account'],
    )
    assert.deepEqual(
      [verify.status, after.status],
      [200, 200],
      'the read left its cookie on the jar',
    )
    const { core, state } = round
    assertGap(
      sealAuthJarTransition(core, state, { before, ceremony: [verify], after }),
      'intervening_jar_exchange',
    )
  })

  it('refuses ceremony hops named out of order or taken from another jar', async t => {
    const round = await openJarRound(t)
    const login = await twoStepLogin(round)
    const { core, state } = round
    const { before, options, verify, after } = login
    assertGap(
      sealAuthJarTransition(core, state, { before, ceremony: [verify, options], after }),
      'jar_order_invalid',
    )
    const other = await twoStepLogin(round)
    assertGap(sealLogin(round, { ...login, options: other.options }), 'arms_not_on_same_jar')
  })

  it('sends concurrent calls on one jar one at a time in call order', async t => {
    const round = await openJarRound(t)
    const call = round.jar()
    const [before, options, verify, after] = await Promise.all([
      call('/account'),
      call('/auth/options', {}),
      call('/auth/verify', {}),
      call('/account'),
    ])
    assert.deepEqual(
      round.seen.map(s => s.path),
      ['/account', '/auth/options', '/auth/verify', '/account'],
    )
    assert.equal(round.maxInFlight(), 1)
    assert.equal(sealLogin(round, { before, options, verify, after }).kind, 'attested')
  })

  it('a refused call never blocks the next one on its jar, and two jars still overlap', async t => {
    const round = await openJarRound(t)
    const call = round.jar()
    const refused = call('http://127.0.0.1:1/off-scope')
    const next = call('/account')
    await assert.rejects(refused, /outside allowedOrigins/)
    assert.equal((await next).status, 401)
    await Promise.all([round.jar()('/auth/options', {}), round.jar()('/auth/options', {})])
    assert.equal(round.maxInFlight(), 2)
  })

  it('fails closed on overlapping spans and on a missing stamp, whatever the completion seq says', async t => {
    const round = await openJarRound(t)
    const login = await twoStepLogin(round)
    const { state } = round
    const optionsSpan = round.span(login.options)
    const verifySpan = round.span(login.verify)
    assert.ok(login.options.seq < login.verify.seq)
    recordHostOrder(state, login.verify.exchangeId, optionsSpan.doneOrder, verifySpan.doneOrder)
    assertGap(sealLogin(round, login), 'jar_order_invalid')
    state.hostClock.byId.delete(login.verify.exchangeId)
    assertGap(sealLogin(round, login), 'host_order_unstamped')
    recordHostOrder(state, login.verify.exchangeId, verifySpan.sentOrder, verifySpan.doneOrder)
    assert.equal(sealLogin(round, login).kind, 'attested')
  })

  it('freshness reads host order: only a sighting wholly after the ceremony is ignored', async t => {
    const round = await openJarRound(t, 'shared_session')
    const login = await twoStepLogin(round)
    const later = await twoStepLogin(round)
    assert.equal(sealLogin(round, login).kind, 'attested')
    // The later login was handed a session value the first one already held.
    assertGap(sealLogin(round, later), 'minted_credential_not_fresh')
    // The same later sighting, sent while the first ceremony was still open, is no longer after it.
    const { sentOrder } = round.span(login.verify)
    const { doneOrder } = round.span(later.verify)
    recordHostOrder(round.state, later.verify.exchangeId, sentOrder, doneOrder)
    assertGap(sealLogin(round, login), 'minted_credential_not_fresh')
    round.state.hostClock.byId.delete(later.verify.exchangeId)
    assertGap(sealLogin(round, login), 'host_order_unstamped')
  })

  it('every jar hop must share one universe: all on one fork seals, one stray hop does not', async t => {
    const round = await openJarRound(t)
    const login = await twoStepLogin(round)
    const { scopes } = round.state.fork
    const onFork = (ex: RecordedProveExchange, forkId: string) => ({
      exchangeId: ex.exchangeId,
      forkId,
      s0Epoch: null,
      role: 'probe' as const,
      session: { kind: 'anonymous' as const, forkId },
    })
    const hops = [login.before, login.options, login.verify, login.after]
    for (const stray of hops) {
      scopes.splice(0, scopes.length, onFork(stray, 'fork-1'))
      assertGap(sealLogin(round, login), 'jar_universe_split')
    }
    scopes.splice(0, scopes.length, ...hops.map(ex => onFork(ex, 'fork-1')))
    assert.equal(sealLogin(round, login).kind, 'attested')
    scopes[1] = onFork(login.options, 'fork-2')
    assertGap(sealLogin(round, login), 'jar_universe_split')
  })

  it('fails closed when the broker cut a Set-Cookie line, so its path is unobserved', async t => {
    const round = await openJarRound(t, 'oversized_cookie')
    assertGap(sealLogin(round, await twoStepLogin(round)), 'cookie_path_unobserved')
  })

  it('states a user.secret value any ceremony hop carried', async t => {
    const round = await openJarRound(t)
    const placeholder = 'kovo-secret-0123456789abcdef01234567'
    const password = 'owner-vault-password-7731'
    round.state.secretCustody.push({
      placeholders: new Map([[placeholder, { kind: 'vault', persona: 'owner', slot: 'password' }]]),
      port: {
        allowedOrigins: new Set([round.origin]),
        stepUpFactorCode: () => null,
        personaLoginOrigins: () => new Set([round.origin]),
        vaultSecret: () => password,
      },
    })
    const login = await twoStepLogin(round, { password: placeholder })
    assert.ok(round.seen.some(s => s.path === '/auth/verify' && s.body.includes(password)))
    const seal = sealLogin(round, login)
    assert.ok(seal.kind === 'attested', JSON.stringify(seal))
    assert.equal(seal.fact.ceremonyCarriedVaultSecret, true)
  })
})
