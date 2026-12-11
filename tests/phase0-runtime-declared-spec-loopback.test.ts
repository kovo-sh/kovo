/**
 * Rung-1 loopback guard for the Phase-0 runtime declared-spec projection: a real `RequestBroker` against 127.0.0.1.
 * With no static surface, a runtime-served OpenAPI / Swagger document lands in `endpoints` through the ONE declared-spec
 * codec (`extractDeclaredRouteIR`), attributed to the origin that served it; HTML shells, 404s and non-spec JSON inject
 * zero rows and the raw `static_coverage: 'none'` fact is emitted; a non-empty static surface probes nothing.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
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
    runId: 'phase0-runtime-spec',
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
}

async function runPhase0(
  t: TestContext,
  origin: string,
  reposDir?: string,
): Promise<RuntimeSpecRun> {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const { storage } = makeStore(t, 'phase0-runtime-spec-db-')
  const setup = await setupApprovedRun(storage, { seeds: [origin], tier: 1 })
  t.after(() => runAllRunDisposers(setup.runId))
  await runPhase0Recon({
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 1,
    origins: [origin],
    reposDir,
    broker: new RequestBroker({ rejectUnauthorized: false }),
    browser: null,
    personas: [],
    assignmentId: 'asg-phase0-runtime-spec',
    grant: grantFor(origin),
    signal: AbortSignal.timeout(4_000),
    budgetRequests: 400,
    requestTimeoutMs: 1_000,
    onExchange: ex => `ex-${ex.status}`,
  })
  assert.ok(storage.run(setup.runId).phase0CompletedAt, 'a finished Phase 0 is stamped complete')
  const event = storage
    .eventsAfter(setup.runId, 0, 5_000)
    .find(e => e.kind === 'phase0.static_coverage')
  const coverage = event
    ? ((typeof event.detail === 'string' ? JSON.parse(event.detail) : event.detail) as Record<
        string,
        unknown
      >)
    : undefined
  return { storage, runId: setup.runId, coverage }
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

describe('phase0 runtime declared spec: projection', () => {
  test('a runtime-served OpenAPI 3 document with no repo populates endpoints via the declared-spec codec', async t => {
    const app = await serve(t, (req, res) => {
      if (req.url === '/v3/api-docs')
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(OPENAPI_DOC))
      else if (req.url === '/') html(res)
      else res.writeHead(404, { 'content-type': 'application/json' }).end('{"error":"not found"}')
    })
    const run = await runPhase0(t, app.origin)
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

describe('phase0 runtime declared spec: fail closed', () => {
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
    const run = await runPhase0(t, app.origin)
    assert.deepEqual(run.storage.listEndpoints(run.runId), [])
    assert.equal(run.coverage?.static_coverage, 'none')
    assert.deepEqual(run.coverage?.specs, [])
    assert.equal(run.coverage?.originsProbed, 1)
    assert.ok((run.coverage?.requestsUsed as number) > 1, 'every conventional location was tried')
    assert.ok(app.hits.includes('/swagger.json') && app.hits.includes('/v3/api-docs'))
  })

  test('a non-empty static surface sends zero runtime spec requests', async t => {
    const reposDir = makeTempDir(t, 'phase0-runtime-spec-repo-')
    mkdirSync(join(reposDir, 'acme', 'svc'), { recursive: true })
    writeFileSync(join(reposDir, 'acme', 'svc', 'openapi.json'), JSON.stringify(OPENAPI_DOC))
    const app = await serve(t, (_req, res) => html(res))
    const run = await runPhase0(t, app.origin, reposDir)
    assert.deepEqual(app.hits, ['/'], 'only the liveness root probe went out')
    assert.equal(run.coverage?.static_coverage, 'static')
    assert.ok((run.coverage?.staticRows as number) > 0)
    assert.equal(run.coverage?.originsProbed, 0)
  })
})
