/**
 * Rung-1 loopback guard for the post-approval runtime declared-spec discovery: a real `RequestBroker` against
 * 127.0.0.1. Passive Phase-0 sends only the root liveness probe; afterwards, with no static surface, a runtime-served
 * OpenAPI / Swagger document lands in `endpoints` through the ONE declared-spec codec (`extractDeclaredRouteIR`),
 * attributed to the origin that served it; HTML shells, 404s and non-spec JSON inject zero rows and the raw
 * `static_coverage: 'none'` fact is emitted; a non-empty static surface probes nothing; the shared pre-pass request
 * ceiling continues from Phase-0's spend.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { resolvePrepassRequestCeiling } from '../src/server/run-safety-budgets.ts'
import type { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, makeTempDir, setupApprovedRun } from './v4-tier-helpers.ts'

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

function grantFor(origin: string): Grant {
  return {
    runId: 'runtime-spec-discovery',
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

interface RuntimeSpecRun {
  readonly storage: Store
  readonly runId: string
  readonly coverage: Record<string, unknown> | undefined
  /** Origin hits recorded when passive Phase-0 returned (before active discovery started). */
  readonly phase0Hits: readonly string[]
}

async function runPhase0ThenActiveDiscovery(
  t: TestContext,
  app: { origin: string; hits: string[] },
  opts: { reposDir?: string; budgetRequests?: number } = {},
): Promise<RuntimeSpecRun> {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const { storage } = makeStore(t, 'runtime-spec-discovery-db-')
  const setup = await setupApprovedRun(storage, { seeds: [app.origin], tier: 1 })
  t.after(() => runAllRunDisposers(setup.runId))
  const common = {
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 1 as const,
    budgetRequests: opts.budgetRequests ?? 400,
    broker: new RequestBroker({ rejectUnauthorized: false }),
    assignmentId: 'asg-runtime-spec-discovery',
    grant: grantFor(app.origin),
    signal: AbortSignal.timeout(4_000),
    requestTimeoutMs: 1_000,
    onExchange: (ex: { status: number }) => `ex-${ex.status}`,
  }
  const recon = await runPhase0Recon({
    ...common,
    origins: [app.origin],
    reposDir: opts.reposDir,
    browser: null,
    personas: [],
  })
  assert.ok(storage.run(setup.runId).phase0CompletedAt, 'a finished Phase 0 is stamped complete')
  const phase0Hits = [...app.hits]
  assert.deepEqual(phase0Hits, ['/'], 'passive Phase-0 sends only the root liveness probe')
  assert.ok(
    !storage.eventsAfter(setup.runId, 0, 5_000).some(e => e.kind === 'discovery.static_coverage'),
    'Phase-0 never runs the runtime spec projection',
  )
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
  return { storage, runId: setup.runId, coverage, phase0Hits }
}

const OPENAPI_DOC = {
  openapi: '3.0.3',
  info: { title: 'loopback', version: '1' },
  servers: [{ url: '/api' }],
  paths: {
    '/widgets/{widgetId}': {
      get: {
        parameters: [
          { name: 'widgetId', in: 'path', required: true },
          { name: 'expand', in: 'query' },
        ],
      },
      delete: {},
    },
    '/widgets': {
      post: {
        requestBody: {
          content: {
            'application/json': {
              schema: { type: 'object', properties: { label: { type: 'string' } } },
            },
          },
        },
      },
    },
  },
}

const html = (res: ServerResponse) =>
  res.writeHead(200, { 'content-type': 'text/html' }).end('<div id=root></div>')

describe('runtime declared spec discovery: projection', () => {
  test('a runtime-served OpenAPI 3 document with no repo populates endpoints via the declared-spec codec', async t => {
    const app = await serve(t, (req, res) => {
      if (req.url === '/v3/api-docs')
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(OPENAPI_DOC))
      else if (req.url === '/') html(res)
      else res.writeHead(404, { 'content-type': 'application/json' }).end('{"error":"not found"}')
    })
    const run = await runPhase0ThenActiveDiscovery(t, app)
    const rows = run.storage
      .listEndpoints(run.runId)
      .map(e => `${e.origin} ${e.method} ${e.pathTemplate} ${e.source}`)
      .sort()
    assert.deepEqual(rows, [
      `${app.origin} DELETE /api/widgets/:id openapi`,
      `${app.origin} GET /api/widgets/:id openapi`,
      `${app.origin} POST /api/widgets openapi`,
    ])
    const params = run.storage
      .listEndpointParams(run.runId)
      .map(p => `${p.location}:${p.name}`)
      .sort()
    assert.deepEqual(params, ['json:label', 'path:widgetId', 'path:widgetId', 'query:expand'])
    assert.equal(run.coverage?.static_coverage, 'runtime_spec')
    assert.deepEqual(
      (run.coverage?.specs as Array<Record<string, unknown>>).map(s => [
        s.origin,
        s.path,
        s.endpoints,
      ]),
      [[app.origin, '/v3/api-docs', 3]],
    )
    assert.equal(
      app.hits.at(-1),
      '/v3/api-docs',
      'probing stops at the first structural spec document',
    )
  })
})

describe('runtime declared spec discovery: fail closed', () => {
  test('404s, HTML shells and non-spec JSON inject zero rows and emit static_coverage none', async t => {
    const app = await serve(t, (req, res) => {
      if (req.url === '/' || req.url === '/openapi.json') html(res)
      else if (req.url === '/swagger.json')
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end('{"paths":{"/x":{"get":{}}}}')
      else if (req.url === '/v3/api-docs')
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end('{"openapi":"3.0.0","info":{}}')
      else res.writeHead(404, { 'content-type': 'text/html' }).end('<h1>404</h1>')
    })
    const run = await runPhase0ThenActiveDiscovery(t, app)
    assert.deepEqual(run.storage.listEndpoints(run.runId), [])
    assert.equal(run.coverage?.static_coverage, 'none')
    assert.deepEqual(run.coverage?.specs, [])
    assert.equal(run.coverage?.originsProbed, 1)
    assert.ok((run.coverage?.requestsUsed as number) > 1, 'every conventional location was tried')
    assert.ok(app.hits.includes('/swagger.json') && app.hits.includes('/v3/api-docs'))
  })

  test('a non-empty static surface sends zero runtime spec requests', async t => {
    const reposDir = makeTempDir(t, 'runtime-spec-discovery-repo-')
    mkdirSync(join(reposDir, 'acme', 'svc'), { recursive: true })
    writeFileSync(join(reposDir, 'acme', 'svc', 'openapi.json'), JSON.stringify(OPENAPI_DOC))
    const app = await serve(t, (_req, res) => html(res))
    const run = await runPhase0ThenActiveDiscovery(t, app, { reposDir })
    assert.deepEqual(app.hits, ['/'], 'only the liveness root probe went out')
    assert.equal(run.coverage?.static_coverage, 'static')
    assert.ok((run.coverage?.staticRows as number) > 0)
    assert.equal(run.coverage?.originsProbed, 0)
  })

  test('the shared pre-pass ceiling continues from Phase-0 spend and surfaces truncation', async t => {
    const budgetRequests = 2
    assert.equal(resolvePrepassRequestCeiling({ runBudgetRequests: budgetRequests })?.ceiling, 1)
    const app = await serve(t, (_req, res) => html(res))
    const run = await runPhase0ThenActiveDiscovery(t, app, { budgetRequests })
    assert.equal(run.coverage?.static_coverage, 'none')
    assert.deepEqual(app.hits, ['/'], 'no request beyond the ceiling Phase-0 already reached')
    assert.equal(run.coverage?.requestsUsed, 0)
    assert.deepEqual(run.coverage?.stops, [{ origin: app.origin, reason: 'request_ceiling' }])
    assert.equal((run.coverage?.truncations as unknown[]).length, 1)
  })
})
