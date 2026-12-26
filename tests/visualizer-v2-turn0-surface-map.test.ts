/** Run timeline, Turn-0: the planner records every surface-mapping step and behaves the same (no network, <5s). */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import {
  BrokerDenied,
  RequestBroker,
  type BrokerExchangeResult,
} from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import {
  buildRunTimeline,
  buildTimelineStepPage,
  RUN_TIMELINE_EVENT_KINDS,
} from '../src/server/observability/run-timeline-tracer.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'http://127.0.0.1:9'
const API = 'http://127.0.0.1:10'
const ADMIN = 'http://127.0.0.1:11'
const PUBLIC = 'https://app-a.example'
const SECRET = 'planted-bearer-value-4b1f77c2'
const FIXED_STEPS = [
  'find subdomains',
  'read the mounted repositories',
  'load declared API specs and GraphQL routes',
  'save the endpoint map',
  'look for API specs the target serves',
]

type Answer = (path: string) => number
const refused: Answer = () => {
  throw Object.assign(new Error(`connect ECONNREFUSED ${SECRET}`), { code: 'ECONNREFUSED' })
}
const denied: Answer = () => {
  throw new BrokerDenied(`origin denied ${SECRET}`, 'out_of_scope')
}

function exchange(origin: string, path: string, status: number): BrokerExchangeResult {
  const body = `status ${status} ${SECRET}`
  return {
    origin,
    finalOrigin: origin,
    redirectOrigins: [],
    method: 'GET',
    pathAndQuery: path,
    personaHandle: null,
    status,
    mediaType: 'text/plain',
    reqHeaders: { authorization: `Bearer ${SECRET}` },
    respHeaders: { 'content-type': 'text/plain', 'set-cookie': `sid=${SECRET}` },
    setCookies: [],
    bodyPreview: body,
    body,
    bodySha256: createHash('sha256').update(body).digest('hex'),
    bodyBytes: Buffer.byteLength(body),
    bodyTruncated: false,
    durationMs: 1,
    secretMatches: [],
    observation: {
      ...{ origin, finalOrigin: origin, status, mediaType: 'text/plain' },
      source: 'public response',
    },
  } as unknown as BrokerExchangeResult
}

/** The real planner over a real store; only the wire is scripted. */
async function plannerFor(
  t: TestContext,
  sites: Readonly<Record<string, Answer>>,
  options: { readonly budgetRequests?: number; readonly environment?: 'public' } = {},
) {
  const env = withEnv({ KOVO_PHASE0_ORIGIN_CONCURRENCY: '1' })
  t.after(() => env[Symbol.dispose]())
  const { storage } = makeStore(t)
  const { run, projectId } = await setupApprovedRun(storage, {
    seeds: Object.keys(sites),
    environment: 'local-lab',
    tier: 2,
    personas: [{ handle: 'user_a', roleLabel: 'member', authKind: 'bearer', secret: SECRET }],
    ...options,
  })
  const controller = new AbortController()
  const broker = new RequestBroker()
  broker.executeHttp = async req =>
    exchange(req.origin, req.pathAndQuery, sites[req.origin]!(req.pathAndQuery))
  const execution = new Execution(storage, { broker, backend: stubWorkerBackend() })
  const { reconPlanner } = execution as unknown as { reconPlanner: ExecReconPlanner }
  const { goalRevision, scopeRevision } = run
  const task = { controller, goalRevision, scopeRevision }
  const events = () => storage.eventsOfKinds(run.id, RUN_TIMELINE_EVENT_KINDS)
  const step = () => {
    const timeline = buildRunTimeline(events(), false)
    assert.deepEqual([timeline.unreadableRecords, timeline.lostWrites], [0, 0])
    assert.equal(JSON.stringify(events()).includes(SECRET), false, 'no credential in any record')
    const phase = timeline.phases[0]
    assert.ok(phase?.kind === 'built')
    return phase.steps.find(row => row.key === 'surface_map')!
  }
  return {
    storage,
    projectId,
    runId: run.id,
    controller,
    prepare: () => reconPlanner.prepareRunForV9(storage.run(run.id), task),
    mapSurface: () => reconPlanner.runPhase0IfNeeded(storage.run(run.id), task),
    step,
    row: (name: string) => step().steps.find(row => row.name === name),
    detail: (name: string) => {
      const row = step().steps.find(candidate => candidate.name === name)
      assert.ok(row, `no row named ${name}`)
      return buildTimelineStepPage(events(), false, row.stepId)?.detail
    },
  }
}

const rootOnly = (path: string) => (path === '/' ? 200 : 404)

test('a surface map records its six kinds of step in order, with counts and timed requests', async t => {
  const map = await plannerFor(t, { [APP]: rootOnly })
  const repo = join(map.storage.directory, 'repos', map.projectId, 'org-a', 'app-a')
  mkdirSync(repo, { recursive: true })
  writeFileSync(join(repo, 'schema.graphql'), 'type Query { items: [String] }\n')
  map.storage.upsertProjectSpecRaw(map.projectId, {
    name: 'api.json',
    kind: 'openapi',
    content: JSON.stringify({
      openapi: '3.0.0',
      info: { title: 'app-a', version: '1' },
      paths: { '/items': { get: { parameters: [{ name: 'page', in: 'query' }] } } },
    }),
  })
  assert.ok((await map.prepare()).phase0CompletedAt)

  const step = map.step()
  assert.ok(step.state.kind === 'recorded' && step.state.outcome === 'succeeded')
  const names = step.steps.map(row => row.name)
  assert.deepEqual(names, [...FIXED_STEPS.slice(0, 3), `probe ${APP}`, ...FIXED_STEPS.slice(3)])
  assert.deepEqual(map.detail(FIXED_STEPS[0]!), {
    kind: 'subdomains_found',
    result: { kind: 'skipped', reason: 'not_public_target' },
  })
  assert.deepEqual(map.detail(FIXED_STEPS[1]!), {
    kind: 'mounted_repos_read',
    result: { kind: 'ran', repoCount: 1, fileCount: 1, warnings: [] },
  })
  const declared = map.detail(FIXED_STEPS[2]!)
  assert.ok(declared?.kind === 'declared_surface_loaded' && declared.result.kind === 'ran')
  const { specCount, endpointCount, parameterCount, graphqlRouteCount } = declared.result
  assert.deepEqual([specCount, endpointCount, parameterCount], [1, 1, 1])
  assert.ok(graphqlRouteCount > 0)
  const probe = map.detail(`probe ${APP}`)
  assert.ok(probe?.kind === 'origin_probed')
  assert.deepEqual(probe.result, { kind: 'answered' })
  assert.deepEqual(
    probe.requests.map(({ method, path, status }) => ({ method, path, status })),
    [{ method: 'GET', path: '/', status: 200 }],
  )
  const served = map.detail(FIXED_STEPS[4]!)
  assert.ok(served?.kind === 'served_specs_checked' && served.result.kind === 'ran')
  assert.equal(served.result.originCount, 1)
  assert.ok(served.result.requestCount > 0)
})

test('401, 403 and 5xx count as probed', async t => {
  const map = await plannerFor(t, { [APP]: () => 401, [API]: () => 403, [ADMIN]: () => 503 })
  await map.prepare()
  for (const [origin, status] of [
    [APP, 401],
    [API, 403],
    [ADMIN, 503],
  ] as const) {
    assert.equal(map.row(`probe ${origin}`)?.state.kind, 'succeeded')
    const detail = map.detail(`probe ${origin}`)
    assert.ok(detail?.kind === 'origin_probed')
    assert.deepEqual(detail.result, { kind: 'answered' })
    assert.equal(detail.requests[0]?.status, status)
  }
})

test('an unreachable or broker-denied origin fails its probe, and mapping still completes', async t => {
  const map = await plannerFor(t, { [APP]: rootOnly, [API]: refused, [ADMIN]: denied })
  assert.ok((await map.prepare()).phase0CompletedAt)
  assert.equal(map.row(`probe ${APP}`)?.state.kind, 'succeeded')
  assert.equal(map.row(`probe ${API}`)?.state.kind, 'failed')
  const dead = map.detail(`probe ${API}`)
  assert.ok(dead?.kind === 'origin_probed')
  assert.deepEqual(dead.result, { kind: 'unreachable', reason: 'transport_error:Error' })
  assert.ok(dead.requests.length > 0)
  assert.ok(dead.requests.every(request => request.status === null))

  assert.equal(map.row(`probe ${ADMIN}`)?.state.kind, 'failed')
  assert.deepEqual(map.detail(`probe ${ADMIN}`), {
    kind: 'origin_probed',
    origin: ADMIN,
    requests: [],
    result: { kind: 'stopped', reason: 'broker_denied' },
  })
  assert.equal(map.row(FIXED_STEPS[3]!)?.state.kind, 'succeeded')
})

test('a spent request budget and an abort each say which one stopped a probe', async t => {
  // Approved origins are listed in text order, so API (port 10) is probed before APP (port 9).
  await t.test('budget', async t => {
    const map = await plannerFor(t, { [API]: () => 401, [APP]: rootOnly }, { budgetRequests: 2 })
    await map.prepare()
    const detail = map.detail(`probe ${APP}`)
    assert.ok(detail?.kind === 'origin_probed')
    assert.deepEqual(detail.requests, [])
    assert.deepEqual(detail.result, { kind: 'stopped', reason: 'request_ceiling' })
  })
  await t.test('abort', async t => {
    let abort = () => {}
    const stopping: Answer = () => {
      abort()
      return 401
    }
    const map = await plannerFor(t, { [API]: stopping, [APP]: rootOnly })
    abort = () => map.controller.abort()
    await map.mapSurface()
    for (const origin of [API, APP]) {
      const detail = map.detail(`probe ${origin}`)
      assert.ok(detail?.kind === 'origin_probed')
      assert.deepEqual(detail.result, { kind: 'stopped', reason: 'aborted' })
      assert.equal(detail.requests.length, origin === API ? 1 : 0)
    }
    assert.equal(map.row(FIXED_STEPS[3]!), undefined, 'an aborted map is never saved')
  })
})

test('a swallowed mapping failure is recorded and the run continues', async t => {
  const map = await plannerFor(t, { [APP]: rootOnly })
  map.storage.listProjectSpecsFull = () => {
    throw new Error(`specs unreadable with ${SECRET}`)
  }
  assert.equal((await map.prepare()).phase0CompletedAt ?? null, null)
  const step = map.step()
  assert.ok(step.state.kind === 'recorded' && step.state.outcome === 'failed')
  const failed = map.row(FIXED_STEPS[2]!)
  assert.ok(failed?.state.kind === 'failed')
  assert.match(failed.state.error.message, /^specs unreadable with /)
  const warnings = map.storage.eventsOfKinds(map.runId, ['planner.lifecycle_warning'])
  assert.equal(warnings.length, 1, 'the existing warning is still the one the run logs')
})

test('a swallowed subdomain failure is recorded and mapping still completes', async t => {
  const map = await plannerFor(t, { [PUBLIC]: rootOnly }, { environment: 'public' })
  const { storage } = map
  const readRun = storage.run.bind(storage)
  storage.run = id => {
    const run = readRun(id)
    for (const candidate of run.candidates)
      Object.defineProperty(candidate, 'thirdParty', {
        get: () => {
          if (inSubdomainStep()) throw new Error(`discovery failed ${SECRET}`)
          return false
        },
      })
    return run
  }
  /** True between the subdomain row's start and end records. */
  const inSubdomainStep = () => {
    const last = storage.eventsOfKinds(map.runId, RUN_TIMELINE_EVENT_KINDS).at(-1)
    return last?.kind === 'timeline.step_started'
  }
  assert.ok((await map.prepare()).phase0CompletedAt)
  const failed = map.row(FIXED_STEPS[0]!)
  assert.ok(failed?.state.kind === 'failed')
  assert.match(failed.state.error.message, /^discovery failed /)
  assert.equal(map.row(`probe ${PUBLIC}`)?.state.kind, 'succeeded')
})

test('a resumed run and a covered target say why mapping was skipped', async t => {
  const skippedReasons = (map: Awaited<ReturnType<typeof plannerFor>>, attemptId: string) =>
    map
      .step()
      .steps.filter(row => row.attemptId === attemptId)
      .map(row => {
        const events = map.storage.eventsOfKinds(map.runId, RUN_TIMELINE_EVENT_KINDS)
        const detail = buildTimelineStepPage(events, false, row.stepId)?.detail
        assert.ok(detail && 'result' in detail && detail.result.kind === 'skipped')
        return [row.name, detail.result.reason]
      })

  const resumed = await plannerFor(t, { [APP]: rootOnly })
  await resumed.prepare()
  const first = resumed.step().steps
  await resumed.prepare()
  const all = resumed.step().steps
  assert.deepEqual(all.slice(0, first.length), first, 'the first attempt keeps its rows')
  assert.deepEqual(
    skippedReasons(resumed, all.at(-1)!.attemptId),
    FIXED_STEPS.map(name => [name, 'already_mapped']),
  )

  const covered = await plannerFor(t, { [APP]: rootOnly })
  const endpoint = { runId: covered.runId, origin: APP, method: 'GET', pathTemplate: '/items' }
  covered.storage.upsertEndpoint({ ...endpoint, source: 'openapi' })
  await covered.prepare()
  assert.deepEqual(
    skippedReasons(covered, covered.step().steps[0]!.attemptId),
    FIXED_STEPS.map(name => [name, 'declared_surface_covers_target']),
  )
})

test('a failing trace write never changes the mapping', async t => {
  const map = await plannerFor(t, { [APP]: rootOnly, [API]: refused })
  const write = map.storage.event.bind(map.storage)
  map.storage.event = (...args) => {
    if (RUN_TIMELINE_EVENT_KINDS.includes(args[1])) throw new Error('database is locked')
    return write(...args)
  }
  assert.ok((await map.prepare()).phase0CompletedAt)
  assert.equal(map.step().state.kind, 'not_recorded')
})
