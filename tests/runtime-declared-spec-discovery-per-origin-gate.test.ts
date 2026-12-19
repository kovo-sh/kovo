/**
 * Rung-1 loopback guard: the runtime declared-spec probe is gated per live origin, not on the run-global static row
 * count. A project OpenAPI reference declared for a FOREIGN origin (an identity-provider / API origin outside the live
 * targets) attaches its rows to that origin only (`ingestDeclaredSurface`), so it must not suppress spec probing on a
 * live app origin that has zero declared rows, nor report that origin's coverage as `static`. Clean twin: a project
 * reference declared for the live origin itself still suppresses probing (zero runtime spec requests).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const FOREIGN_IDP_ORIGIN = 'https://idp.loopback.invalid'

const APP_DOC = {
  openapi: '3.0.3',
  info: { title: 'app', version: '1' },
  paths: { '/widgets/{widgetId}': { get: {} }, '/widgets': { post: {} } },
}

const IDP_DOC = {
  openapi: '3.0.3',
  info: { title: 'idp', version: '1' },
  paths: { '/oauth/token': { post: {} } },
}

async function serveApp(t: TestContext): Promise<{ origin: string; hits: string[] }> {
  const hits: string[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    hits.push(req.url ?? '')
    if (req.url === '/v3/api-docs')
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(APP_DOC))
    else if (req.url === '/')
      res.writeHead(200, { 'content-type': 'text/html' }).end('<div id=root></div>')
    else res.writeHead(404, { 'content-type': 'application/json' }).end('{"error":"not found"}')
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

function grantFor(origin: string): Grant {
  return {
    runId: 'runtime-spec-per-origin-gate',
    scopeRevision: 1,
    tier: 1,
    allowLocalLab: true,
    origin,
    maxRpsPerOrigin: 1000,
    canRead: (o: string) => o === origin,
    canWrite: () => false,
    canUseAuth: () => false,
    audit: () => undefined,
  } as unknown as Grant
}

interface GateRun {
  readonly storage: Store
  readonly runId: string
  readonly coverage: Record<string, unknown> | undefined
  /** App-origin rows when passive Phase-0 returned (before the runtime spec pass). */
  readonly phase0AppRows: readonly string[]
}

async function runWithProjectReference(
  t: TestContext,
  app: { origin: string; hits: string[] },
  referenceOrigin: string,
): Promise<GateRun> {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const { storage } = makeStore(t, 'runtime-spec-per-origin-gate-db-')
  const setup = await setupApprovedRun(storage, { seeds: [app.origin], tier: 1 })
  t.after(() => runAllRunDisposers(setup.runId))
  storage.upsertProjectSpecRaw(setup.projectId, {
    name: 'declared-reference.json',
    kind: 'openapi',
    origin: referenceOrigin,
    content: JSON.stringify(referenceOrigin === app.origin ? APP_DOC : IDP_DOC),
  })
  const common = {
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 1 as const,
    budgetRequests: 400,
    broker: new RequestBroker({ rejectUnauthorized: false }),
    assignmentId: 'asg-runtime-spec-per-origin-gate',
    grant: grantFor(app.origin),
    signal: AbortSignal.timeout(4_000),
    requestTimeoutMs: 1_000,
    onExchange: (ex: { status: number }) => `ex-${ex.status}`,
  }
  const recon = await runPhase0Recon({
    ...common,
    origins: [app.origin],
    reposDir: undefined,
    browser: null,
    personas: [],
  })
  assert.deepEqual(recon.activeDiscovery.liveOrigins, [app.origin], 'the app origin is live')
  const phase0AppRows = rowsOn({ storage, runId: setup.runId }, app.origin)
  await runRuntimeDeclaredSpecDiscovery({ ...common, handoff: recon.activeDiscovery })
  const event = storage
    .eventsAfter(setup.runId, 0, 5_000)
    .find(e => e.kind === 'discovery.static_coverage')
  const coverage = event
    ? ((typeof event.detail === 'string' ? JSON.parse(event.detail) : event.detail) as Record<
        string,
        unknown
      >)
    : undefined
  return { storage, runId: setup.runId, coverage, phase0AppRows }
}

const rowsOn = (run: Pick<GateRun, 'storage' | 'runId'>, origin: string): string[] =>
  run.storage
    .listEndpoints(run.runId)
    .filter(e => e.origin === origin)
    .map(e => `${e.method} ${e.pathTemplate}`)
    .sort()

describe('runtime declared spec discovery: per-origin static gate', () => {
  test('a foreign-origin project reference does not suppress spec probing on a live origin with zero declared rows', async t => {
    const app = await serveApp(t)
    const run = await runWithProjectReference(t, app, FOREIGN_IDP_ORIGIN)
    assert.ok(
      rowsOn(run, FOREIGN_IDP_ORIGIN).length > 0,
      'the IdP reference rows attach to the IdP origin',
    )
    assert.deepEqual(run.phase0AppRows, [], 'Phase-0 declared nothing on the live app origin')
    assert.ok(
      app.hits.includes('/v3/api-docs'),
      `the live app origin's runtime spec location is probed (hits: ${JSON.stringify(app.hits)})`,
    )
    assert.ok(
      rowsOn(run, app.origin).length > 0,
      "the app origin's runtime-served REST surface is projected",
    )
    assert.notEqual(
      run.coverage?.static_coverage,
      'static',
      'an origin with zero declared rows is not reported as static coverage',
    )
  })

  test('clean twin: a project reference declared for the live origin itself still suppresses probing', async t => {
    const app = await serveApp(t)
    const run = await runWithProjectReference(t, app, app.origin)
    assert.ok(rowsOn(run, app.origin).length > 0, 'the reference rows attach to the live origin')
    assert.deepEqual(app.hits, ['/'], 'only the Phase-0 liveness root probe went out')
    assert.equal(run.coverage?.static_coverage, 'static')
    assert.equal(run.coverage?.originsProbed, 0)
  })
})
