/**
 * Auth custody v2 (Rung-1, in-process, no network): persona credential carrier ADT (header / cookie / bundle),
 * generation-checked `recover()` (stale-generation 401 retry), the origin-wide suspect ring on the host clock,
 * `SessionConcurrencyMode` single-session classification, the `403` privilege-drift sentinel and per-worker CSRF
 * sub-maps of the run-scoped persona jar.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifyAuthState,
  classifyForbiddenDrift,
} from '../src/server/boundary/auth/session-liveness.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { SessionJar, StoredCsrfToken } from '../src/server/boundary/transport/broker-jar.ts'
import {
  classifySessionConcurrency,
  type CustodyExchange,
  type CustodyHost,
  livenessProbeOutcome,
  PersonaAuthCustody,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  carrierRotationCandidates,
  personaCredentialCarrier,
  withCarrierCredential,
} from '../src/server/boundary/transport/persona-credential-carrier.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { runScopeKey } from '../src/server/boundary/transport/broker-jar-scope.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-v2'

const persona = (fields: Record<string, unknown>): ResolvedPersona =>
  ({ id: `p_${String(fields.handle)}`, ...fields }) as unknown as ResolvedPersona

type Verdict = 'alive' | 'dead' | 'drifted' | 'inconclusive'
function fakeHost(verdicts: Verdict[] = []) {
  let clock = 10_000
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const probes: Array<string | null> = []
  const host: CustodyHost = {
    probe: async (_liveness, headers) => {
      probes.push(headers ? JSON.stringify(headers) : null)
      return verdicts.shift() ?? 'inconclusive'
    },
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  const kinds = () => events.map(e => e.kind)
  return { host, events, kinds, probes, set: (ms: number) => void (clock = ms) }
}

function exchange(
  p: ResolvedPersona,
  opts: { template: string; status: number; startedAt: number; method?: string; key?: string },
): CustodyExchange {
  const method = opts.method ?? 'GET'
  const handle = String((p as { handle: string }).handle)
  return {
    runKey: RUN,
    personaKey: opts.key ?? `${RUN}\0${handle}\0shared`,
    handle,
    persona: p,
    origin: ORIGIN,
    pathAndQuery: opts.template,
    template: opts.template,
    method,
    mutating: method !== 'GET',
    status: opts.status,
    startedAt: opts.startedAt,
    wireCookies: { sent: new Map(), jarAdopts: false },
    callerAuthHeaders: [],
  }
}

const NO_RESPONSE = { headers: {}, body: '', mediaType: 'application/json' }
const remint = (secret: () => string): PersonaReauth => ({
  kind: 'remint',
  mint: async () => ({ secret: secret() }),
})

test('carrier ADT: header, cookie and bundle sessions are explicit variants', () => {
  const bearer = personaCredentialCarrier(
    persona({ handle: 'b', authKind: 'bearer', secret: 'Bearer tok-1', headerName: null }),
  )
  assert.equal(bearer?.kind, 'header')
  const staticCookie = persona({
    handle: 'c',
    authKind: 'cookie',
    secret: 'sid=a1',
    headerName: null,
  })
  const cookie = personaCredentialCarrier(staticCookie)
  assert.equal(cookie?.kind, 'cookie')
  assert.ok(cookie && cookie.kind === 'cookie')
  assert.deepEqual(withCarrierCredential({ cookie: 'sid=old', 'X-A': '1' }, cookie, 'sid=new'), {
    'X-A': '1',
    Cookie: 'sid=new',
  })
  cookie.adopt('sid=new')
  assert.equal(staticCookie.secret, 'sid=new')
  assert.deepEqual(staticCookie.secretHistory, ['sid=a1'])
  const loginCookie = personaCredentialCarrier(
    persona({
      handle: 'l',
      authKind: 'login',
      headerName: null,
      secret: '',
      session: { headerType: 'cookie', value: 'sess=xyz', adapterUsed: 'json' },
    }),
  )
  assert.equal(loginCookie?.kind, 'cookie')
  const bundle = personaCredentialCarrier(
    persona({
      handle: 'u',
      authKind: 'login',
      headerName: null,
      secret: '',
      session: {
        headerType: 'cookie',
        value: 'a=1',
        adapterUsed: 'browser_session',
        bundle: { v: 2, cookies: [{ name: 'a', value: '1' }], headers: { 'X-T': 'v' } },
      },
    }),
  )
  assert.deepEqual(bundle, { kind: 'bundle', frames: 2 })
  // Only header carriers escrow in-band rotations; a cookie rotation is the jar's custody.
  const rotated = {
    headers: {},
    body: '{"token":"Zq8xR2mK9vL4tP7wN3sB6yC1"}',
    mediaType: 'application/json',
  }
  assert.deepEqual(carrierRotationCandidates(cookie, rotated), [])
})

test('cookie persona heals by re-mint; bundle persona degrades with a typed reason', async () => {
  const cookiePersona = persona({
    handle: 'c',
    authKind: 'cookie',
    secret: 'sid=a1',
    headerName: null,
  })
  const custody = new PersonaAuthCustody()
  const { host, kinds } = fakeHost()
  const out = await custody.recover(
    exchange(cookiePersona, { template: '/api/me', status: 401, startedAt: 1 }),
    { Cookie: 'sid=a1' },
    remint(() => 'sid=fresh'),
    false,
    host,
  )
  assert.deepEqual(out, { kind: 'recovered', rebuilt: { Cookie: 'sid=fresh' } })
  assert.equal(cookiePersona.secret, 'sid=fresh')
  assert.ok(!kinds().includes('broker.persona_auth.degraded'))

  const bundlePersona = persona({
    handle: 'u',
    authKind: 'login',
    headerName: null,
    secret: '',
    session: { headerType: 'cookie', value: 'a=1', adapterUsed: 'x', bundle: { cookies: [{}] } },
  })
  const b = fakeHost(['dead'])
  custody.observe(
    exchange(bundlePersona, { template: '/home', status: 200, startedAt: 1 }),
    NO_RESPONSE,
    b.host,
  )
  const dead = await custody.recover(
    exchange(bundlePersona, { template: '/api/x', status: 401, startedAt: 2 }),
    { Cookie: 'a=1' },
    remint(() => 'never'),
    false,
    b.host,
  )
  assert.equal(dead.kind === 'recovered', false)
  const degraded = b.events.find(e => e.kind === 'broker.persona_auth.degraded')
  assert.match(String(degraded?.detail.reason), /^remint_unsupported_bundle_session/)
})

test('stale-generation 401 retries with the current credential and never confirms death', async () => {
  const p = persona({ handle: 'm', authKind: 'bearer', secret: 'Bearer stale', headerName: null })
  const custody = new PersonaAuthCustody()
  const { host, kinds, probes, set } = fakeHost()
  set(500)
  let mints = 0
  const reauth = remint(() => `fresh-${++mints}`)
  const healed = await custody.recover(
    exchange(p, { template: '/api/me', status: 401, startedAt: 400 }),
    { Authorization: 'Bearer stale' },
    reauth,
    false,
    host,
  )
  assert.equal(healed.kind === 'recovered', true)
  assert.equal(p.secret, 'Bearer fresh-1')
  // An in-flight request sent at 450 (before the heal at 500) answers 401 after the heal.
  set(600)
  const stale = await custody.recover(
    exchange(p, { template: '/api/orders', status: 401, startedAt: 450, method: 'POST' }),
    { Authorization: 'Bearer stale', 'X-Keep': '1' },
    reauth,
    false,
    host,
  )
  assert.deepEqual(stale, {
    kind: 'recovered',
    rebuilt: { 'X-Keep': '1', Authorization: 'Bearer fresh-1' },
  })
  assert.equal(mints, 1, 'a stale 401 never re-mints (no ping-pong)')
  assert.deepEqual(probes, [], 'a stale 401 never probes liveness')
  assert.ok(kinds().includes('broker.persona_auth.stale_generation_retry'))
  // A 401 sent after the heal is fresh evidence again.
  const fresh = await custody.recover(
    exchange(p, { template: '/api/me', status: 401, startedAt: 650 }),
    { Authorization: 'Bearer fresh-1' },
    reauth,
    false,
    host,
  )
  assert.equal(
    fresh.kind === 'recovered',
    false,
    'paced: re-mint within the soft-refresh interval is skipped',
  )
})

test('origin suspect ring blames a sibling persona mutation on the host clock', async () => {
  const admin = persona({
    handle: 'admin',
    authKind: 'bearer',
    secret: 'Bearer adm',
    headerName: null,
  })
  const member = persona({
    handle: 'member',
    authKind: 'bearer',
    secret: 'Bearer mem',
    headerName: null,
  })
  const custody = new PersonaAuthCustody()
  const { host, events, set } = fakeHost(['dead'])
  set(100)
  custody.observe(
    exchange(member, { template: '/api/me', status: 200, startedAt: 100 }),
    NO_RESPONSE,
    host,
  )
  set(200)
  const revoke = exchange(admin, {
    template: '/api/sessions/:id',
    status: 204,
    startedAt: 190,
    method: 'DELETE',
  })
  custody.observe(revoke, NO_RESPONSE, host)
  set(300)
  await custody.recover(
    exchange(member, { template: '/api/feed', status: 401, startedAt: 290 }),
    { Authorization: 'Bearer mem' },
    { kind: 'static_unrecoverable', reason: 'static' },
    false,
    host,
  )
  const q = events.find(e => e.kind === 'broker.session_self_brick_quarantined')
  assert.equal(q?.detail.blamedPersona, 'admin')
  assert.match(
    String(custody.selfBrickDenial(revoke.personaKey, 'DELETE', '/api/sessions/:id')),
    /Quarantined/,
  )

  // A member success sent AFTER the admin mutation clears the cross-persona suspicion.
  const c2 = new PersonaAuthCustody()
  const h2 = fakeHost(['dead'])
  h2.set(200)
  c2.observe(revoke, NO_RESPONSE, h2.host)
  c2.observe(
    exchange(member, { template: '/api/me', status: 200, startedAt: 250 }),
    NO_RESPONSE,
    h2.host,
  )
  await c2.recover(
    exchange(member, { template: '/api/feed', status: 401, startedAt: 290 }),
    { Authorization: 'Bearer mem' },
    { kind: 'static_unrecoverable', reason: 'static' },
    false,
    h2.host,
  )
  assert.ok(!h2.kinds().includes('broker.session_self_brick_quarantined'))
  c2.disposeRun(RUN)
})

test('SessionConcurrencyMode: one GET after a sibling mint detects single-session eviction', async () => {
  assert.deepEqual(classifySessionConcurrency('alive', 5), { kind: 'concurrent', probedAt: 5 })
  assert.deepEqual(classifySessionConcurrency('dead', 5), { kind: 'single_session', probedAt: 5 })
  assert.deepEqual(classifySessionConcurrency('inconclusive', 5), { kind: 'unknown' })

  const p = persona({ handle: 'm', authKind: 'bearer', secret: 'Bearer shared', headerName: null })
  const custody = new PersonaAuthCustody()
  const { host, events, probes, set } = fakeHost(['dead', 'dead'])
  set(1_000)
  custody.observe(
    exchange(p, { template: '/api/me', status: 200, startedAt: 1_000 }),
    NO_RESPONSE,
    host,
  )
  set(1_100)
  custody.observe(
    exchange(p, { template: '/api/note', status: 201, startedAt: 1_050, method: 'POST' }),
    NO_RESPONSE,
    host,
  )
  const isolated = exchange(p, {
    template: '/api/me',
    status: 401,
    startedAt: 1_150,
    key: `${RUN}\0m\0isolated\0s`,
  })
  set(1_200)
  await custody.probeSessionConcurrency(isolated, 1_200, host, null)
  assert.equal(probes.length, 1, 'exactly one liveness GET')
  const classified = events.find(e => e.kind === 'broker.persona_session_concurrency_classified')
  assert.equal(classified?.detail.mode, 'single_session')
  await custody.probeSessionConcurrency(isolated, 1_250, host, null)
  assert.equal(probes.length, 1, 'classified once per persona')
  // The shared session's confirmed death is the sibling mint's eviction, not a self-brick of POST /api/note.
  set(1_300)
  await custody.recover(
    exchange(p, { template: '/api/feed', status: 401, startedAt: 1_290 }),
    { Authorization: 'Bearer shared' },
    { kind: 'static_unrecoverable', reason: 'static' },
    false,
    host,
  )
  assert.ok(events.some(e => e.kind === 'broker.persona_session_evicted_by_sibling_mint'))
  assert.equal(custody.selfBrickDenial(`${RUN}\0m\0shared`, 'POST', '/api/note'), null)
})

test('403 privilege-drift sentinel never fires on an ordinary authorization denial', async () => {
  assert.equal(
    classifyForbiddenDrift({ status: 403, priorSuccess: false, anonymousStatus: null }),
    'authorization_denial',
  )
  assert.equal(
    classifyForbiddenDrift({ status: 403, priorSuccess: true, anonymousStatus: 403 }),
    'anonymous_equivalent',
  )
  assert.equal(
    classifyForbiddenDrift({ status: 403, priorSuccess: true, anonymousStatus: 401 }),
    'privilege_drift',
  )
  assert.equal(
    classifyForbiddenDrift({ status: 404, priorSuccess: true, anonymousStatus: null }),
    'not_forbidden',
  )
  const calibrated = {
    requestOrigin: ORIGIN,
    verificationPath: '/api/me',
    expectedStatus: 200,
    anonymousStatus: 401,
  }
  assert.deepEqual(classifyAuthState({ ...calibrated, status: 403 }), {
    status: 'inconclusive',
    reason: 'privilege_drift',
  })
  assert.deepEqual(
    classifyAuthState({ requestOrigin: ORIGIN, verificationPath: '/api/x', status: 403 }),
    {
      status: 'inconclusive',
      reason: 'unexpected_status',
    },
  )
  assert.equal(livenessProbeOutcome(403, true), 'drifted')
  assert.equal(livenessProbeOutcome(403, false), 'inconclusive')

  const p = persona({ handle: 'm', authKind: 'bearer', secret: 'Bearer t', headerName: null })
  const custody = new PersonaAuthCustody()
  const { host, events, set } = fakeHost(['drifted'])
  let mints = 0
  custody.observe(
    exchange(p, { template: '/api/me', status: 200, startedAt: 1 }),
    NO_RESPONSE,
    host,
  )
  set(20_000)
  const out = await custody.recover(
    exchange(p, { template: '/api/feed', status: 401, startedAt: 19_000 }),
    { Authorization: 'Bearer t' },
    remint(() => `x-${++mints}`),
    false,
    host,
  )
  assert.equal(out.kind === 'recovered', false)
  assert.equal(mints, 0, 'drift is not death: no re-mint')
  assert.equal(events.filter(e => e.kind === 'broker.persona_auth.privilege_drift').length, 1)
})

class JarProbe extends RequestBroker {
  jarFor(req: BrokerHttpRequest, grant: Grant): SessionJar | undefined {
    return this.getOrCreateSessionJar(req, grant)
  }
  writeCsrf(jar: SessionJar, url: URL, value: string): StoredCsrfToken | null {
    const opts = { wasMutating: false, retiredSecrets: [], transientSecrets: [] }
    return this.writeJarCsrfToken(
      jar,
      `${url.origin}\0/form`,
      { value, sourceKind: 'hidden_input' },
      opts,
    )
  }
  lookup(jar: SessionJar, url: URL): StoredCsrfToken | undefined {
    return this.lookupCsrfToken(jar, url)
  }
  slots(jar: SessionJar): string[] {
    return [...jar.secretSlots.keys()]
  }
}

test('run-scoped persona jar: per-worker CSRF sub-maps never clobber across workers', () => {
  const broker = new JarProbe({ rejectUnauthorized: false })
  const grant = makeLabGrant(ORIGIN, { tier: 3, personas: new Map() }) as unknown as Grant
  const req = (assignmentId: string) =>
    ({
      ...{ origin: ORIGIN, method: 'POST', pathAndQuery: '/form', runId: RUN, assignmentId },
      persona: 'member',
    }) as unknown as BrokerHttpRequest
  const url = new URL('/form/submit', ORIGIN)
  const a = broker.jarFor(req('worker-a'), grant)
  const b = broker.jarFor(req('worker-b'), grant)
  assert.ok(a && b)
  assert.equal(a.jarKey, b.jarKey, 'one shared run-scoped jar')
  assert.equal(a.cookies, b.cookies, 'cookies stay shared')
  assert.ok(broker.writeCsrf(a, url, 'tok-worker-a-123'))
  assert.equal(
    broker.lookup(b, url)?.value,
    'tok-worker-a-123',
    'Phase-0 harvest serves a later worker',
  )
  assert.ok(broker.writeCsrf(b, url, 'tok-worker-b-456'))
  assert.equal(broker.lookup(a, url)?.value, 'tok-worker-a-123', 'worker B never clobbers worker A')
  assert.equal(broker.lookup(b, url)?.value, 'tok-worker-b-456')
  assert.equal(new Set(broker.slots(a)).size, 2, 'worker-scoped redaction slots')
  // Freshness written through a worker handle lands on the shared jar.
  a.vaultRefreshedAt = 42
  assert.equal(broker.jarFor(req('worker-c'), grant)?.vaultRefreshedAt, 42)
  broker.purgeSessionJars(
    { kind: 'run_origin', runId: runScopeKey(RUN), origin: ORIGIN },
    undefined,
  )
  assert.equal(broker.lookup(a, url), undefined, 'origin purge clears every worker sub-map')
  assert.deepEqual(broker.slots(a), [])
})
