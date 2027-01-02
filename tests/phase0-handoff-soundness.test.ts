/**
 * Phase-0 hand-off soundness: a request-ceiling or circuit stop is no verdict about an origin, so every configured
 * origin without a proven negative (`transport_dead`, `broker_denied`) reaches `activeDiscovery.liveOrigins`, and the
 * `GET /` redirect evidence seen before the stop is kept. Real `Store` + `RequestBroker`; only the wire is scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { newProject, newRun, type CapabilityTier } from '../src/domain.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { PHASE0_ROOT_PROBE_BUDGETS } from '../src/server/run-safety-budgets.ts'
import { hideSecrets } from '../src/server/core/redact/hidden-text.ts'
import { StepAttempt } from '../src/server/observability/run-timeline-tracer.ts'
import { Store } from '../src/server/store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

// One lane: origins are probed in input order, so the shared ceiling is spent deterministically.
process.env.KOVO_PHASE0_ORIGIN_CONCURRENCY = '1'

const WWW = 'https://www.app-a.example'
const API = 'https://api.app-a.example'
const ADMIN = 'https://admin.app-a.example'
const SAMPLES = PHASE0_ROOT_PROBE_BUDGETS.samplePaths
const REDIRECT = [{ kind: 'root_redirect', path: '/v2/login' }]

type Answer = { status: number; headers: Record<string, string>; body: string }
type Site = (path: string) => Answer
const answer = (status: number, headers: Record<string, string> = {}): Answer => ({
  status,
  headers: { 'content-type': 'text/plain', ...headers },
  body: `status ${status}`,
})
const walled: Site = () => answer(401)
const healthy: Site = () => answer(200)
/** `GET /` -> `/v2/login` (401, so calibration paths follow); every other path answers `rest`. */
const loginRedirect =
  (rest: number): Site =>
  path =>
    path === '/'
      ? answer(302, { location: '/v2/login' })
      : answer(path === '/v2/login' ? 401 : rest)
const refused: Site = () => {
  throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' })
}

const silent: Site = () => {
  throw Object.assign(new Error('no answer'), { name: 'TimeoutError' })
}

interface Scenario {
  readonly sites: Readonly<Record<string, Site>>
  readonly denied?: readonly string[]
  /** Pre-pass request ceiling; `0` = unlimited. */
  readonly ceiling?: number
  readonly tier?: CapabilityTier
  /** Broker breaker threshold; omitted = the production default. */
  readonly circuit5xxThreshold?: number
}

async function recon(t: TestContext, scenario: Scenario) {
  const { sites, denied = [], ceiling = 0, tier = 1, circuit5xxThreshold } = scenario
  const dir = mkdtempSync(join(tmpdir(), 'kovo-r4c-phase0-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const origins = Object.keys(sites)
  const project = storage.createProject(
    newProject.parse({ requestId: randomUUID(), name: 'app-a', seeds: origins }),
  )
  const { id: runId } = storage.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Phase-0 hand-off' }),
  )
  const run = storage.run(runId)
  const dialed: string[] = []
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async ({ origin, pathname }) => {
      dialed.push(origin)
      return sites[origin]!(pathname)
    },
    originBudgetBreaker: {},
    ...(circuit5xxThreshold === undefined ? {} : { circuit5xxThreshold }),
  })
  const grant: Grant = {
    tier,
    canRead: o => origins.includes(o) && !denied.includes(o),
    audit: () => undefined,
    maxRpsPerOrigin: 500,
  }
  const result = await runPhase0Recon({
    storage,
    runId: run.id,
    scopeRevision: run.scopeRevision,
    origins,
    budgetRequests: ceiling * 2,
    reposDir: undefined,
    broker,
    timeline: new StepAttempt(storage, runId, 'surface_map', text => hideSecrets(text, [])),
    grant,
    signal: AbortSignal.timeout(4_000),
    assignmentId: 'asg-phase0',
    onExchange: () => randomUUID(),
  })
  const discovery = storage.eventsAfter(run.id, 0).find(e => e.kind === 'phase0.discovery')
  const stops = (discovery?.detail as { stops: { origin: string; reason: string }[] }).stops
  return { ...result, stops, dialed }
}

describe('Phase-0 active-discovery hand-off', () => {
  it('a request-ceiling stop keeps half-probed and unprobed origins plus the root redirect', async t => {
    const { activeDiscovery, stops, dialed, skippedDeadHosts } = await recon(t, {
      sites: { [WWW]: walled, [API]: loginRedirect(404), [ADMIN]: healthy },
      ceiling: SAMPLES + 1, // the whole WWW sample set, then only the API root
    })
    assert.deepEqual(stops, [
      { origin: API, reason: 'request_ceiling' },
      { origin: ADMIN, reason: 'request_ceiling' },
    ])
    assert.ok(!dialed.includes(ADMIN), 'the last origin was never probed')
    assert.deepEqual(activeDiscovery.liveOrigins, [WWW, API, ADMIN])
    assert.deepEqual(activeDiscovery.observedPathsByOrigin[API], REDIRECT)
    assert.equal(activeDiscovery.prepassRequestsUsed, SAMPLES + 1)
    assert.deepEqual(skippedDeadHosts, [])
  })

  it('a circuit opening on a calibration path keeps the origin and its root redirect', async t => {
    const { activeDiscovery, stops } = await recon(t, {
      sites: { [WWW]: walled, [API]: loginRedirect(503) },
      circuit5xxThreshold: 1,
    })
    assert.deepEqual(stops, [{ origin: API, reason: 'circuit_open' }])
    assert.deepEqual(activeDiscovery.liveOrigins, [WWW, API])
    assert.deepEqual(activeDiscovery.observedPathsByOrigin[API], REDIRECT)
  })

  it('a site that never answers is dead, also when the operator gives it up after fewer timeouts than samples', async t => {
    for (const limit of [1, SAMPLES - 1, SAMPLES, SAMPLES + 1]) {
      using _ = withEnv({ KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS: String(limit) })
      const { activeDiscovery, stops, skippedDeadHosts, dialed } = await recon(t, {
        sites: { [WWW]: healthy, [API]: silent },
      })
      assert.deepEqual(stops, [], `limit ${limit}`)
      assert.deepEqual(
        skippedDeadHosts.map(h => [h.origin, h.reason]),
        [[API, 'transport_error:TimeoutError']],
      )
      assert.equal(dialed.filter(o => o === API).length, Math.min(limit, SAMPLES))
      assert.deepEqual(activeDiscovery.liveOrigins, [WWW])
    }
  })

  /** `/` and every other path answer a redirect to a page of `to`. */
  const redirectsTo =
    (to: string): Site =>
    () =>
      answer(302, { location: `${to}/login` })
  /** The first request gets `first`, later ones `rest`. */
  const firstThen = (first: Site, rest: Site): Site => {
    let asked = false
    return path => {
      const site = asked ? rest : first
      asked = true
      return site(path)
    }
  }
  const ANSWERED_THEN_STOPPED: readonly {
    readonly name: string
    readonly limit: number
    readonly sites: () => Scenario['sites']
    readonly dead: readonly string[]
    readonly circuit5xxThreshold?: number
  }[] = [
    {
      name: 'its redirect target is paused, after its own probe and one more timeout',
      limit: SAMPLES + 1,
      sites: () => ({ [API]: silent, [WWW]: redirectsTo(API) }),
      dead: [API],
    },
    {
      name: 'its redirect target is paused by this probe alone',
      limit: 1,
      sites: () => ({ [WWW]: redirectsTo(API), [API]: silent }),
      dead: [],
    },
    {
      name: 'it answered a redirect to a silent site, then fell silent and is paused itself',
      limit: 1,
      sites: () => ({ [WWW]: firstThen(redirectsTo(API), silent), [API]: silent }),
      dead: [],
    },
    {
      name: 'its own 503 opens the circuit after a refused connection',
      limit: SAMPLES + 1,
      sites: () => ({ [WWW]: firstThen(refused, () => answer(503)) }),
      dead: [],
      circuit5xxThreshold: 2,
    },
  ]
  for (const { name, limit, sites, dead, ...rest } of ANSWERED_THEN_STOPPED)
    it(`a site that answered stays live: ${name}`, async t => {
      using _ = withEnv({ KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS: String(limit) })
      const { activeDiscovery, stops, skippedDeadHosts } = await recon(t, {
        sites: sites(),
        ...rest,
      })
      assert.ok(activeDiscovery.liveOrigins.includes(WWW))
      assert.deepEqual(
        stops.filter(s => s.origin === WWW),
        [{ origin: WWW, reason: 'circuit_open' }],
      )
      assert.deepEqual(
        skippedDeadHosts.map(h => h.origin),
        dead,
      )
    })

  it('transport_dead and broker_denied origins are excluded', async t => {
    const { activeDiscovery, stops, skippedDeadHosts, dialed } = await recon(t, {
      sites: { [WWW]: healthy, [API]: refused, [ADMIN]: healthy },
      denied: [ADMIN],
    })
    assert.deepEqual(stops, [{ origin: ADMIN, reason: 'broker_denied' }])
    assert.ok(!dialed.includes(ADMIN), 'a denied origin is refused before the wire')
    assert.deepEqual(
      skippedDeadHosts.map(h => [h.origin, h.requestsUsed]),
      [[API, SAMPLES]],
    )
    assert.deepEqual(activeDiscovery.liveOrigins, [WWW])
  })

  it('clean twin: fully probed origins are all live, with no stop', async t => {
    const { activeDiscovery, stops } = await recon(t, {
      sites: { [WWW]: healthy, [API]: loginRedirect(404) },
    })
    assert.deepEqual(stops, [])
    assert.deepEqual(activeDiscovery.liveOrigins, [WWW, API])
    assert.deepEqual(activeDiscovery.observedPathsByOrigin, { [WWW]: [], [API]: REDIRECT })
  })
})
