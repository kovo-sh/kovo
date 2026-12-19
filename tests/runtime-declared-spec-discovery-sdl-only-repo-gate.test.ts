/**
 * Rung-1 loopback guard: a mounted repository whose ONLY declared surface is a GraphQL SDL file must not suppress the
 * runtime OpenAPI / Swagger probe on the primary origin. SDL operation rows describe the `/graphql` transport, not a
 * REST surface, so an app that ships `schema.graphql` and serves its REST document only at runtime (`/api-json`) must
 * still have that document projected and report `runtime_spec` coverage. Clean twin: the same repo without the SDL
 * file probes the runtime spec location and projects the REST surface.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const REST_DOC = {
  openapi: '3.0.3',
  info: { title: 'rest', version: '1' },
  paths: { '/api/widgets/{widgetId}': { get: {} }, '/api/widgets': { post: {} } },
}

const SCHEMA_SDL =
  'type Query {\n  widget(id: ID!): String\n}\n\ntype Mutation {\n  renameWidget(id: ID!, name: String!): String\n}\n'

async function serveApp(t: TestContext): Promise<{ origin: string; hits: string[] }> {
  const hits: string[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    hits.push(req.url ?? '')
    if (req.url === '/api-json')
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(REST_DOC))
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
    runId: 'runtime-spec-sdl-only-repo-gate',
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

function makeRepos(t: TestContext, withSdl: boolean): string {
  const reposDir = mkdtempSync(join(tmpdir(), 'kovo-sdl-only-repo-'))
  t.after(() => rmSync(reposDir, { recursive: true, force: true }))
  mkdirSync(join(reposDir, 'app'), { recursive: true })
  writeFileSync(join(reposDir, 'app', 'README.md'), '# app\n', 'utf8')
  if (withSdl) writeFileSync(join(reposDir, 'app', 'schema.graphql'), SCHEMA_SDL, 'utf8')
  return reposDir
}

async function runWithRepo(t: TestContext, app: { origin: string }, withSdl: boolean) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const { storage } = makeStore(t, 'runtime-spec-sdl-only-repo-gate-db-')
  const setup = await setupApprovedRun(storage, { seeds: [app.origin], tier: 1 })
  t.after(() => runAllRunDisposers(setup.runId))
  const common = {
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 1 as const,
    budgetRequests: 400,
    broker: new RequestBroker({ rejectUnauthorized: false }),
    assignmentId: 'asg-runtime-spec-sdl-only-repo-gate',
    grant: grantFor(app.origin),
    signal: AbortSignal.timeout(4_000),
    requestTimeoutMs: 1_000,
    onExchange: (ex: { status: number }) => `ex-${ex.status}`,
  }
  const recon = await runPhase0Recon({
    ...common,
    origins: [app.origin],
    reposDir: makeRepos(t, withSdl),
    browser: null,
    personas: [],
  })
  assert.deepEqual(recon.activeDiscovery.liveOrigins, [app.origin], 'the app origin is live')
  const staticRows = recon.activeDiscovery.staticRowsByOrigin[app.origin] ?? 0
  await runRuntimeDeclaredSpecDiscovery({ ...common, handoff: recon.activeDiscovery })
  const events = storage.eventsAfter(setup.runId, 0, 5_000)
  const event = events.find(e => e.kind === 'discovery.static_coverage')
  const coverage = (
    event ? (typeof event.detail === 'string' ? JSON.parse(event.detail) : event.detail) : undefined
  ) as Record<string, unknown> | undefined
  const rows = storage
    .listEndpoints(setup.runId)
    .filter(e => e.origin === app.origin)
    .map(e => `${e.method} ${e.pathTemplate}`)
    .sort()
  return { rows, coverage, staticRows }
}

const restRows = (rows: readonly string[]): string[] => rows.filter(r => r.includes('/api/widgets'))

describe('runtime declared spec discovery: SDL-only repository gate', () => {
  test('a repo with only schema.graphql does not suppress the runtime REST spec probe', async t => {
    const app = await serveApp(t)
    const run = await runWithRepo(t, app, true)
    assert.ok(
      run.rows.some(r => r.startsWith('POST /graphql')),
      `Phase-0 persisted the SDL transport/operation rows (rows: ${JSON.stringify(run.rows)}, staticRows: ${run.staticRows})`,
    )
    assert.ok(
      app.hits.includes('/api-json'),
      `the runtime spec location is probed despite SDL-only static rows (hits: ${JSON.stringify(app.hits)})`,
    )
    assert.ok(
      restRows(run.rows).length > 0,
      "the origin's runtime-served REST surface is projected",
    )
    assert.equal(run.coverage?.static_coverage, 'runtime_spec')
  })

  test('clean twin: the same repo without the SDL file projects the runtime REST spec', async t => {
    const app = await serveApp(t)
    const run = await runWithRepo(t, app, false)
    assert.equal(run.staticRows, 0, 'no static rows on the origin')
    assert.ok(app.hits.includes('/api-json'), `spec probed (hits: ${JSON.stringify(app.hits)})`)
    assert.ok(restRows(run.rows).length > 0, 'the runtime-served REST surface is projected')
    assert.equal(run.coverage?.static_coverage, 'runtime_spec')
  })
})
