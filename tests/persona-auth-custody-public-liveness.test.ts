/**
 * C-LIVENESS-PUBLIC (in-process real `RequestBroker`, table-driven transport, no network): a persona `2xx` GET is a
 * liveness / session-concurrency / death-corroboration witness only after ONE credential-free GET of the same request
 * answered non-`2xx`. A public route (`GET /`, `GET /api/status`) answering `2xx` anonymously never keeps a dead
 * session alive, never classifies a single-session app as concurrent, and never uncorroborates a death; an
 * auth-gated `GET /api/me` (anonymous 401) is the witness that detects session death and single-session eviction.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const ORIGIN = 'https://app.public-liveness.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const SHARED_TOKEN = 'shared_tok_aaaaaaaaaaaa'
const SIBLING_TOKEN = 'sibling_tok_bbbbbbbbbbbb'
const PUBLIC_ROUTES = new Set(['/', '/api/status'])

/** The persona path of a custody route template (`origin\0path\0METHOD`). */
const pathOf = (template: unknown): string => String(template).split('\0')[1] ?? ''

/** One wire hit: `persona` = sent with a bearer, `anon` = the credential-free anonymous control. */
type Hit = { readonly path: string; readonly as: 'persona' | 'anon'; readonly token: string }

/**
 * Real broker over a table-driven app: `/` and `/api/status` answer 200 to everyone; `/api/me` answers 401 without a
 * live bearer; `/api/feed` is a restricted route that always answers 401 (the custody's recovery trigger).
 * `anonFails` makes the anonymous control of a path fail at the transport (a failed probe proves nothing).
 */
function harness() {
  const runId = `run-public-liveness-${randomUUID()}`
  const live = new Set([SHARED_TOKEN])
  const anonFails = new Set<string>()
  const wire: Hit[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const storage: SecondOrderStore = {
    insertSecondOrderCanary: () => assert.fail('no canary'),
    event: (_run: string | null, kind: string, _msg: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail: detail ?? {} }),
  }
  const persona: ResolvedPersona = {
    id: 'p_m',
    handle: 'm',
    roleLabel: 'member',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: SHARED_TOKEN,
    canaryMarkers: [],
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 500,
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([['m', persona]]),
  }
  const json = { 'content-type': 'application/json' }
  const broker = new SealedRunBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async () => {
      live.add(SIBLING_TOKEN)
      return mintedLogin({ headers: { Authorization: `Bearer ${SIBLING_TOKEN}` } })
    },
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1] ?? ''
      const path = url.pathname
      wire.push({ path, as: token ? 'persona' : 'anon', token })
      if (!token && anonFails.has(path))
        throw Object.assign(new Error('reset'), { code: 'ECONNRESET' })
      if (PUBLIC_ROUTES.has(path)) return { status: 200, headers: json, body: '{"ok":true}' }
      if (path === '/api/feed' || !live.has(token))
        return { status: 401, headers: json, body: '{"error":"unauthenticated"}' }
      return { status: 200, headers: json, body: JSON.stringify({ path }) }
    },
  })
  const get = (pathAndQuery: string, session?: string) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery,
        persona: 'm',
        runId,
        ...(session ? { session: brokerSessionHandle(session) } : {}),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  const observeAll = async (paths: readonly string[]) => {
    for (const p of paths) assert.equal((await get(p)).status, 200, p)
  }
  /** Hits since `mark`: persona liveness probes (bearer, not the trigger) and anonymous controls. */
  const since = (mark: number, trigger: string) => {
    const hits = wire.slice(mark)
    return {
      probed: hits.filter(h => h.as === 'persona' && h.path !== trigger).map(h => h.path),
      anonProbed: hits.filter(h => h.as === 'anon').map(h => h.path),
    }
  }
  const find = (kind: string) => events.find(e => e.kind === kind)
  return {
    wire,
    events,
    live,
    anonFails,
    get,
    observeAll,
    since,
    find,
    dispose: () => broker.disposeRun(runId),
  }
}

test('public GET / and /api/status are rejected; auth-gated /api/me detects the session death', async t => {
  const h = harness()
  t.after(h.dispose)
  // `/` is the persona's FIRST 2xx GET (the pre-fix liveness template) and `/api/status` its newest other GET.
  await h.observeAll(['/', '/api/me', '/api/status'])
  h.live.delete(SHARED_TOKEN)
  const mark = h.wire.length
  assert.equal((await h.get('/api/feed')).status, 401, 'the rejection is returned as data')
  const { probed, anonProbed } = h.since(mark, '/api/feed')
  assert.deepEqual(probed, ['/api/me'], 'public routes are never probed as the persona')
  assert.equal(pathOf(h.find('broker.persona_dead')?.detail.livenessTemplate), '/api/me')
  assert.equal(h.find('broker.persona_auth.death_uncorroborated'), undefined)
  const rejected = h.events.filter(e => e.kind === 'broker.persona_liveness_public_rejected')
  assert.deepEqual(rejected.map(e => pathOf(e.detail.template)).sort(), ['/', '/api/status'])
  assert.equal(rejected[0]?.detail.anonymousStatus, 200)
  // Memoized per run: each template got exactly ONE anonymous control.
  assert.deepEqual([...anonProbed].sort(), ['/', '/api/me', '/api/status'])
})

test('a public-only persona has no liveness witness until an auth-gated GET appears', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.observeAll(['/', '/api/status'])
  let mark = h.wire.length
  assert.equal((await h.get('/api/feed')).status, 401)
  assert.deepEqual(
    h.since(mark, '/api/feed').probed,
    [],
    'a public 200 never answers alive for a dead session',
  )
  assert.equal(h.find('broker.persona_dead'), undefined)
  // A later public GET never re-becomes the liveness template; the first gated GET does.
  await h.observeAll(['/', '/api/me'])
  h.live.delete(SHARED_TOKEN)
  mark = h.wire.length
  assert.equal((await h.get('/api/feed')).status, 401)
  assert.deepEqual(h.since(mark, '/api/feed').probed, ['/api/me'])
  assert.equal(pathOf(h.find('broker.persona_dead')?.detail.livenessTemplate), '/api/me')
})

test('session concurrency is never classified on a public route; /api/me detects single-session eviction', async t => {
  // Public-only persona: the isolated sibling login's ONE shared-session liveness GET has no gated witness.
  const pub = harness()
  t.after(pub.dispose)
  await pub.observeAll(['/', '/api/status'])
  let mark = pub.wire.length
  assert.equal((await pub.get('/api/me', 'r1:7')).status, 200, 'the isolated sibling session works')
  assert.deepEqual(
    pub.wire
      .slice(mark)
      .filter(w => w.token === SHARED_TOKEN)
      .map(w => w.path),
    [],
    'GET / answering 200 never classifies the app as concurrent',
  )
  assert.deepEqual(
    pub.wire
      .slice(mark)
      .filter(w => w.as === 'anon')
      .map(w => w.path),
    ['/', '/api/status'],
    'both public witnesses fail their anonymous control',
  )
  assert.equal(pub.find('broker.persona_session_concurrency_classified'), undefined)

  // Gated persona on a single-session app: the sibling login evicts the shared session.
  const gated = harness()
  t.after(gated.dispose)
  await gated.observeAll(['/', '/api/me'])
  gated.live.delete(SHARED_TOKEN)
  mark = gated.wire.length
  assert.equal((await gated.get('/api/me', 'r1:7')).status, 200)
  assert.deepEqual(
    gated.wire
      .slice(mark)
      .filter(w => w.token === SHARED_TOKEN)
      .map(w => w.path),
    ['/api/me'],
  )
  const classified = gated.find('broker.persona_session_concurrency_classified')
  assert.equal(classified?.detail.mode, 'single_session')
  assert.equal(pathOf(classified?.detail.template), '/api/me')
})

test('a failed anonymous control proves nothing: the witness stays untrusted and is re-checked', async t => {
  const h = harness()
  t.after(h.dispose)
  await h.observeAll(['/api/me'])
  h.live.delete(SHARED_TOKEN)
  h.anonFails.add('/api/me')
  let mark = h.wire.length
  assert.equal((await h.get('/api/feed')).status, 401)
  const first = h.since(mark, '/api/feed')
  assert.deepEqual(first.probed, [], 'an unproven witness is never trusted')
  assert.ok(
    h.find('broker.persona_liveness_anonymous_probe_failed'),
    'the failed control is reported',
  )
  assert.equal(h.find('broker.persona_dead'), undefined)
  h.anonFails.delete('/api/me')
  mark = h.wire.length
  assert.equal((await h.get('/api/feed')).status, 401)
  const second = h.since(mark, '/api/feed')
  assert.deepEqual(
    [...first.anonProbed, ...second.anonProbed],
    ['/api/me', '/api/me'],
    'a failed control is not memoized',
  )
  assert.deepEqual(second.probed, ['/api/me'])
  assert.equal(pathOf(h.find('broker.persona_dead')?.detail.livenessTemplate), '/api/me')
})
