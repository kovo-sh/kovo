/**
 * Rung-1 loopback guard for the Phase-0 universal host primitive: a real `RequestBroker` against 127.0.0.1 servers.
 * Root liveness costs one request on a self-served 2xx root; the edge-wall fact is vendor-neutral (identical denial
 * body across distinct nonce paths, or a foreign final origin) and feeds the origin quarantine; dead hosts are
 * reported; the only Phase-0 wire limits are the registered `PHASE0_ROOT_PROBE_BUDGETS` (clipped bodies and the
 * pre-pass request ceiling surface as truncation telemetry); an aborted run is never stamped complete.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import type { Phase0ReconResult } from '../src/server/discovery/providers/phase0/types.ts'
import { detectQuarantinedOrigins } from '../src/server/orchestration/assignments/exec-dispatch-helpers.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import * as runSafetyBudgets from '../src/server/run-safety-budgets.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

type Handler = (req: IncomingMessage, res: ServerResponse) => void

async function serve(
  t: TestContext,
  handler: Handler,
): Promise<{ origin: string; hits: string[] }> {
  const hits: string[] = []
  const server = createServer((req, res) => {
    hits.push(req.url ?? '')
    handler(req, res)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hits }
}

/** A loopback port with nothing listening (connection refused). */
async function closedOrigin(): Promise<string> {
  const server = createServer()
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  await new Promise<void>(resolve => server.close(() => resolve()))
  return `http://127.0.0.1:${port}`
}

function grantFor(origins: readonly string[]): Grant {
  const allowed = new Set(origins)
  return {
    runId: 'phase0-loopback',
    scopeRevision: 1,
    tier: 1,
    allowLocalLab: true,
    origin: origins[0],
    maxRpsPerOrigin: 1000,
    canRead: (origin: string) => allowed.has(origin),
    canWrite: () => false,
    canUseAuth: () => false,
    audit: () => undefined,
  } as unknown as Grant
}

interface Phase0Run {
  readonly result: Phase0ReconResult
  readonly completedAt: number | null
  readonly exchanges: string[]
  readonly events: ReadonlyArray<{ kind: string; detail: Record<string, unknown> }>
}

async function runPhase0(
  t: TestContext,
  origin: string,
  opts: {
    extraScope?: readonly string[]
    budgetRequests?: number
    signal?: AbortSignal
  } = {},
): Promise<Phase0Run> {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const { storage } = makeStore(t, 'phase0-loopback-db-')
  const setup = await setupApprovedRun(storage, { seeds: [origin], tier: 1 })
  t.after(() => runAllRunDisposers(setup.runId))
  const exchanges: string[] = []
  const result = await runPhase0Recon({
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 1,
    origins: [origin],
    reposDir: undefined,
    broker: new RequestBroker({ rejectUnauthorized: false }),
    browser: null,
    personas: [],
    assignmentId: 'asg-phase0-loopback',
    grant: grantFor([origin, ...(opts.extraScope ?? [])]),
    signal: opts.signal ?? AbortSignal.timeout(4_000),
    budgetRequests: opts.budgetRequests ?? 400,
    requestTimeoutMs: 1_000,
    onExchange: ex => {
      exchanges.push(`${ex.status} ${ex.pathAndQuery}`)
      return `ex-${exchanges.length}`
    },
  })
  const events = storage.eventsAfter(setup.runId, 0, 5_000).map(e => ({
    kind: e.kind,
    detail: (typeof e.detail === 'string' ? JSON.parse(e.detail) : (e.detail ?? {})) as Record<
      string,
      unknown
    >,
  }))
  return {
    result,
    completedAt: storage.run(setup.runId).phase0CompletedAt ?? null,
    exchanges,
    events,
  }
}

const quarantine = (origin: string, result: Phase0ReconResult) =>
  detectQuarantinedOrigins({ approvedOrigins: [origin], ...result }).records

describe('phase0 root probe: liveness', () => {
  test('a self-served 2xx root costs exactly one request and yields no quarantine fact', async t => {
    const app = await serve(t, (_req, res) =>
      res.writeHead(200, { 'content-type': 'text/html' }).end('<html>ok</html>'),
    )
    const run = await runPhase0(t, app.origin)
    assert.deepEqual(app.hits, ['/'])
    assert.deepEqual(run.exchanges, ['200 /'])
    assert.deepEqual(run.result, {
      skippedDeadHosts: [],
      edgeProtectedOrigins: [],
      activeDiscovery: { liveOrigins: [app.origin], staticRows: 0, prepassRequestsUsed: 1 },
    })
    assert.ok(run.completedAt !== null, 'a finished Phase 0 is stamped complete')
    const discovery = run.events.find(e => e.kind === 'phase0.discovery')
    assert.equal(discovery?.detail.requestsUsed, 1)
  })

  test('connection refused and an all-502 origin are dead hosts that the quarantine consumes', async t => {
    const refused = await closedOrigin()
    const refusedRun = await runPhase0(t, refused)
    assert.equal(refusedRun.result.skippedDeadHosts.length, 1)
    assert.match(refusedRun.result.skippedDeadHosts[0]!.reason, /^transport_error:/)
    assert.equal(quarantine(refused, refusedRun.result)[0]?.source, 'phase0_dead_host')

    const gateway = await serve(t, (_req, res) => res.writeHead(502).end('bad gateway'))
    const gatewayRun = await runPhase0(t, gateway.origin)
    assert.deepEqual(gatewayRun.result.skippedDeadHosts, [
      { origin: gateway.origin, reason: 'origin_down_http_502', requestsUsed: 3 },
    ])
    assert.equal(new Set(gateway.hits).size, 3, 'calibration paths are distinct')
  })
})

describe('phase0 root probe: vendor-neutral edge wall', () => {
  test('an identical 401 body on three distinct nonce paths is an edge wall the quarantine consumes', async t => {
    const wall = await serve(t, (_req, res) =>
      res.writeHead(401, { 'content-type': 'text/html' }).end('<h1>Access denied</h1>'),
    )
    const run = await runPhase0(t, wall.origin)
    assert.deepEqual(run.result.edgeProtectedOrigins, [
      {
        origin: wall.origin,
        reason: 'edge_wall_identical_body_http_401',
        status: 401,
        requestsUsed: 3,
      },
    ])
    assert.equal(new Set(wall.hits).size, 3)
    assert.equal(wall.hits[0], '/')
    assert.equal(quarantine(wall.origin, run.result)[0]?.source, 'phase0_edge_protected')
    assert.ok(run.completedAt !== null)
  })

  test('clean twin: vendor edge headers with path-dependent 401 bodies are an app login gate, not a wall', async t => {
    const app = await serve(t, (req, res) =>
      res
        .writeHead(401, {
          'content-type': 'application/json',
          server: 'cloudflare',
          'cf-ray': '8f00-LHR',
          'x-amzn-waf-action': 'challenge',
        })
        .end(JSON.stringify({ error: 'unauthorized', path: req.url })),
    )
    const run = await runPhase0(t, app.origin)
    assert.deepEqual(run.result, {
      skippedDeadHosts: [],
      edgeProtectedOrigins: [],
      activeDiscovery: { liveOrigins: [app.origin], staticRows: 0, prepassRequestsUsed: 3 },
    })
    assert.deepEqual(quarantine(app.origin, run.result), [])
  })

  test('clean twin: an identical 404 body is a soft-404 SPA shell, not a wall', async t => {
    const app = await serve(t, (_req, res) =>
      res.writeHead(404, { 'content-type': 'text/html' }).end('<div id=root></div>'),
    )
    const run = await runPhase0(t, app.origin)
    assert.deepEqual(run.result.edgeProtectedOrigins, [])
  })

  test('every path landing on one foreign final origin is an edge wall', async t => {
    const portal = await serve(t, (_req, res) =>
      res.writeHead(200, { 'content-type': 'text/html' }).end('<form>sso</form>'),
    )
    const gate = await serve(t, (_req, res) =>
      res.writeHead(302, { location: `${portal.origin}/login` }).end(),
    )
    const run = await runPhase0(t, gate.origin, { extraScope: [portal.origin] })
    assert.deepEqual(run.result.edgeProtectedOrigins, [
      {
        origin: gate.origin,
        reason: 'edge_wall_foreign_final_origin_http_200',
        status: 200,
        requestsUsed: 3,
      },
    ])
  })
})

describe('phase0 root probe: registered limits only', () => {
  test('the root body window and pre-pass request ceiling surface as truncation telemetry', async t => {
    const { maxBodyBytes } = runSafetyBudgets.PHASE0_ROOT_PROBE_BUDGETS
    const big = await serve(t, (_req, res) =>
      res.writeHead(200, { 'content-type': 'text/html' }).end('x'.repeat(maxBodyBytes + 4096)),
    )
    const bigRun = await runPhase0(t, big.origin)
    const clipped = bigRun.events.find(e => e.kind === 'phase0.truncation')?.detail
      .truncations as Array<Record<string, unknown>>
    assert.equal(clipped?.[0]?.category, 'root_probe_body_bytes')
    assert.equal(clipped[0]!.cap, maxBodyBytes)

    const budgetRequests = 4
    const ceiling = runSafetyBudgets.resolvePrepassRequestCeiling({
      runBudgetRequests: budgetRequests,
    })!.ceiling
    assert.ok(ceiling < runSafetyBudgets.PHASE0_ROOT_PROBE_BUDGETS.samplePaths)
    const wall = await serve(t, (_req, res) => res.writeHead(401).end('denied'))
    const capped = await runPhase0(t, wall.origin, { budgetRequests })
    assert.equal(wall.hits.length, ceiling)
    assert.deepEqual(capped.result.edgeProtectedOrigins, [], 'too few samples never invent a wall')
    const stops = capped.events.find(e => e.kind === 'phase0.discovery')?.detail.stops
    assert.deepEqual(stops, [{ origin: wall.origin, reason: 'request_ceiling' }])
    const truncation = capped.events.find(e => e.kind === 'phase0.truncation')?.detail
      .truncations as Array<Record<string, unknown>>
    assert.equal(truncation?.[0]?.category, 'prepass_request_ceiling')
  })

  test('no shadow Phase-0 parse ceilings or crawler stages remain', () => {
    const phase0Exports = Object.keys(runSafetyBudgets)
      .filter(k => k.startsWith('PHASE0_'))
      .sort()
    assert.deepEqual(phase0Exports, ['PHASE0_ROOT_PROBE_BUDGETS'])
    assert.ok(!('NEXT_ACTIONS_PER_ORIGIN_MAX' in runSafetyBudgets))
    const phase0Dir = join(import.meta.dirname, '../src/server/discovery/providers/phase0')
    for (const retired of [
      'host.ts',
      'stages',
      'js-harvest.ts',
      'json-harvest.ts',
      'param-discovery.ts',
      'runtime-catalogs.ts',
    ]) {
      assert.ok(!existsSync(join(phase0Dir, retired)), `${retired} is retired`)
    }
  })
})

describe('phase0 root probe: abort', () => {
  test('an abort mid-probe stops the lane and never stamps Phase 0 complete', async t => {
    const controller = new AbortController()
    const app = await serve(t, (_req, res) => {
      controller.abort()
      setTimeout(() => res.writeHead(401).end('denied'), 50)
    })
    const run = await runPhase0(t, app.origin, { signal: controller.signal })
    assert.equal(run.completedAt, null)
    assert.deepEqual(run.result, {
      skippedDeadHosts: [],
      edgeProtectedOrigins: [],
      activeDiscovery: { liveOrigins: [], staticRows: 0, prepassRequestsUsed: 1 },
    })
    assert.ok(app.hits.length <= 1)
    assert.ok(
      !run.events.some(e => e.kind === 'phase0.surface_fold'),
      'the SPI tail never runs after an abort',
    )
  })
})
