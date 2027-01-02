/**
 * RECALL-UNLOCK-WAVE4 W4-1 (Rung 1, hermetic, `$0`): served OpenAPI operations seed the run's route plane.
 *
 *   - `foldServedSpecs` records every served operation in `discoveredRoutes` under its own origin, beside
 *     the repo spec's verbatim rows (neither spelling is rewritten into the other);
 *   - an out-of-scope placeholder `servers[0].url` origin rebinds to the live target while the mounted pathname stays
 *     (`route_ledger.served_spec_server_origin_rebound`); an origin the run reached on the wire keeps its origin;
 *   - a real explore round's document belongs to the origin that served it, never to the primary target's mounts;
 *   - the project's stored OpenAPI references (`projectSpecOpenapiRowsOf`, the one declared-spec codec) reach
 *     `openapi-routes.jsonl` through `createSeamSurface().seedSharedPlane` before turn 1, black-box included, and a
 *     parameterized op the repo spec repeats dedupes on the repo walk's exact `opKey` (never a second `:id` row).
 */
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it, type TestContext } from 'node:test'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  createSeamSurface,
  OPENAPI_ROUTES_DOC,
  planeOpenapiRoutesOf,
  type OpenapiRouteRow,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { projectSpecOpenapiRowsOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { ProveExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { discoveredOps, discoveredRoutes, placedOps } from './helpers/route-coverage.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'w4-s1-openapi-'))
  dirs.push(d)
  return d
}

function harness() {
  const root = tmp()
  const exchangesDir = join(root, 'exchanges')
  const plane = join(root, 'shared')
  mkdirSync(exchangesDir, { recursive: true })
  const counts = new Map<string, number>()
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: (n, d = 1) => void counts.set(n, (counts.get(n) ?? 0) + d),
    personas: [{ id: 'owner', authenticated: true }],
    onAnomaly: () => assert.fail('a served spec route is raw telemetry, never a lead'),
  })
  let seq = 0
  const ex = (origin: string, path: string, body: string): ProveExploreExchange => {
    seq += 1
    const stem = `r1-e${seq}`
    writeFileSync(join(exchangesDir, `${stem}.body`), body)
    return {
      exchangeId: `e${seq}`,
      persona: 'owner',
      method: 'GET',
      path,
      status: 200,
      bytes: Buffer.byteLength(body),
      preview: body.slice(0, 1024),
      bodyDigest: `sha256:body-${seq}`,
      universe: { kind: 'canonical' as const },
      foreignCanaryHits: [],
      archive: {
        origin,
        artifact: `/kovo-scratch/exchanges/${stem}.body`,
        meta: `/kovo-scratch/exchanges/${stem}.meta.json`,
        contentType: 'application/json',
        bodyBytes: Buffer.byteLength(body),
        bodyDigest: `sha256:${seq}`,
        bodyTruncated: false,
      },
    }
  }
  const fold = (exchanges: ProveExploreExchange[]): void =>
    ledger.foldServedSpecs({ exchanges, exchangesDir, plane })
  return { ledger, counts, ex, fold, plane }
}

const specWithServer = (url: string): string =>
  JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'app-a', version: '1' },
    servers: [{ url }],
    paths: { '/items/{id}': { get: {}, delete: {} } },
  })

describe('foldServedSpecs: mount projection + out-of-scope server origin rebind', () => {
  it('rebinds a placeholder server origin to the target and keeps the mounted pathname', () => {
    const h = harness()
    h.fold([
      h.ex(TARGET, '/openapi.json', specWithServer('https://placeholder.invalid/app-context/api')),
    ])
    assert.deepEqual(discoveredOps(h.ledger), [
      'DELETE /app-context/api/items/:id',
      'GET /app-context/api/items/:id',
    ])
    assert.equal(h.counts.get('route_ledger.served_spec_server_origin_rebound'), 1)
    const rows = planeOpenapiRoutesOf(h.plane)
    assert.deepEqual(
      rows.map(r => r.pathTemplate),
      ['/app-context/api/items/:id', '/app-context/api/items/:id'],
    )
    assert.ok(rows.every(r => !r.opKey.includes('placeholder.invalid')))
  })

  it('a mounted served spec and the mount-less repo spec stay two spellings, told apart by path', () => {
    const h = harness()
    const ops = ['x', 'y', 'z']
    h.ledger.seedDeclaredRoutes(ops.map(s => ({ method: 'GET', pathTemplate: `/api/${s}/{id}` })))
    const paths = Object.fromEntries(ops.map(s => [`/api/${s}/{id}`, { get: {} }]))
    const body = JSON.stringify({ ...JSON.parse(specWithServer('/ctx')), paths })
    h.fold([h.ex(TARGET, '/openapi.json', body)])
    assert.deepEqual(discoveredRoutes(h.ledger), [
      ...ops.map(s => ({ op: `GET /api/${s}/:id`, sources: ['declared_spec'] })),
      ...ops.map(s => ({ op: `GET /ctx/api/${s}/:id`, sources: ['served_spec'] })),
    ])
  })

  it('a cross-origin server the run reached on the wire keeps its origin (no rebind)', () => {
    const h = harness()
    const other = 'http://127.0.0.2:8080'
    h.fold([h.ex(other, '/openapi.json', specWithServer(`${other}/api`))])
    assert.deepEqual(placedOps(h.ledger), [
      [other, 'DELETE /api/items/:id'],
      [other, 'GET /api/items/:id'],
    ])
    assert.equal(h.counts.get('route_ledger.served_spec_server_origin_rebound'), undefined)
  })
})

describe('a served document belongs to the origin that served it (real explore round, two loopback origins)', () => {
  /** Explore `/openapi.json` on each named origin and fold the host's own exchanges; `null` server: none declared. */
  async function explored(
    t: TestContext,
    reads: readonly ('app' | 'api')[],
    serverOf: (origin: string) => string | null,
  ) {
    const serve = async (): Promise<string> => {
      const { origin } = await listenDisposable(t, (_req, res) => {
        const { servers, ...doc } = JSON.parse(specWithServer(serverOf(origin) ?? ''))
        res.setHeader('content-type', 'application/json')
        res.end(JSON.stringify(serverOf(origin) === null ? doc : { ...doc, servers }))
      })
      return origin
    }
    const at = { app: await serve(), api: await serve() }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'w4-s1-served-origin',
      targetOrigin: at.app,
      allowedOrigins: [at.app, at.api],
      personas: [],
      send: async (_persona, req) => {
        const res = await fetch(req.url, { method: req.method })
        return {
          status: res.status,
          headers: Object.fromEntries(res.headers),
          body: await res.text(),
        }
      },
    })
    const scratchDir = tmp()
    const plane = join(scratchDir, 'shared')
    const urls = reads.map(r => `${at[r]}/openapi.json`)
    const { ok, error, exchanges } = await host.runExploreScript({
      script: `for (const url of ${JSON.stringify(urls)}) await kovo.user('anonymous').fetch(url)`,
      archive: { scratchDir, shared: { dir: plane, containerDir: '/kovo-shared' }, runTag: 'r1' },
    })
    assert.equal(ok, true, JSON.stringify(error))
    assert.deepEqual(
      exchanges.map(ex => ex.path),
      reads.map(() => '/openapi.json'),
      'the host names no origin on the path',
    )
    const counts = new Map<string, number>()
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: at.app,
      counter: (n, d = 1) => void counts.set(n, (counts.get(n) ?? 0) + d),
      personas: [],
      onAnomaly: () => {},
    })
    for (const [i, { persona, status, exchangeId }] of exchanges.entries())
      ledger.recordHop(tappedHop({ url: urls[i]!, persona, status, exchangeId, round: 0 }))
    ledger.foldExplore({ workerId: 'w1', roundId: 'r1', exchanges, personaCount: 1, plane })
    ledger.foldServedSpecs({ exchanges, exchangesDir: join(scratchDir, 'exchanges'), plane })
    const served = placedOps(ledger)
    const mounts = ledger.coverage().mounts.map(m => [m.origin, m.path])
    ledger.declareSource([{ method: 'PUT', pathTemplate: '/notes' }])
    const source = discoveredOps(ledger).filter(op => op.startsWith('PUT '))
    const rebound = counts.get('route_ledger.served_spec_server_origin_rebound') ?? 0
    const published = planeOpenapiRoutesOf(plane).map(r => `${r.method} ${r.pathTemplate}`)
    return { at, served, mounts, source, rebound, published }
  }
  const itemOps = (base: string) => [`DELETE ${base}/items/:id`, `GET ${base}/items/:id`]
  const placed = (origin: string, base: string) => itemOps(base).map(op => [origin, op])

  it('keeps a secondary-origin server on its origin and out of the target mounts', async t => {
    const r = await explored(t, ['api'], origin => `${origin}/v1`)
    assert.deepEqual(r.served, placed(r.at.api, '/v1'))
    assert.deepEqual(r.mounts, [], 'only a mount of the target is a mount fact')
    assert.deepEqual(r.published, itemOps(`${r.at.api}/v1`))
    assert.equal(r.rebound, 0)
    assert.deepEqual(r.source, ['PUT /notes'])
  })

  it('attributes a relative or placeholder server to the serving origin', async t => {
    const relative = await explored(t, ['api'], () => '/v1')
    assert.deepEqual(relative.served, placed(relative.at.api, '/v1'))
    assert.deepEqual(relative.source, ['PUT /notes'])
    const placeholder = await explored(t, ['api'], () => 'https://placeholder.invalid/v1')
    assert.deepEqual(placeholder.served, placed(placeholder.at.api, '/v1'))
    assert.equal(placeholder.rebound, 1)
    assert.deepEqual(placeholder.source, ['PUT /notes'])
  })

  it('folds the same bytes once per serving origin', async t => {
    const r = await explored(t, ['app', 'api', 'api'], () => null)
    assert.deepEqual(r.served, [...placed(r.at.app, ''), ...placed(r.at.api, '')])
    assert.deepEqual(r.published, [...itemOps(''), ...itemOps(r.at.api)])
  })

  it('twin: the target own document records its base path; a source route keeps its spelling', async t => {
    for (const [server, rebound] of [
      [(origin: string) => `${origin}/v1`, 0],
      [() => 'https://placeholder.invalid/v1', 1],
    ] as const) {
      const own = await explored(t, ['app'], server)
      assert.deepEqual(own.served, placed(own.at.app, '/v1'))
      assert.deepEqual(own.mounts, [[own.at.app, '/v1']])
      assert.deepEqual(own.source, ['PUT /notes'])
      assert.equal(own.rebound, rebound)
    }
  })
})

describe('project spec rows seed openapi-routes.jsonl before turn 1 (one declared-spec codec)', () => {
  const OTHER = 'http://127.0.0.3:7000'
  const ordersSpec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'app-b', version: '1' },
    paths: {
      '/api/v1/orders/{orderId}': {
        get: { security: [{ bearer: [] }] },
        patch: {
          requestBody: {
            content: {
              'application/json': {
                schema: { type: 'object', properties: { note: { type: 'string' } } },
              },
            },
          },
        },
      },
    },
  })
  const rpcSpec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'app-c', version: '1' },
    paths: { '/rpc/items': { post: {} } },
  })
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  const store = {
    listProjectSpecsFull: (projectId: string) => {
      assert.equal(projectId, 'project-1')
      return [
        { id: 'spec-1', kind: 'openapi' as const, origin: null, content: ordersSpec },
        { id: 'spec-2', kind: 'openapi' as const, origin: OTHER, content: rpcSpec },
        { id: 'spec-3', kind: 'notes' as const, origin: null, content: 'free text' },
        { id: 'spec-4', kind: 'openapi' as const, origin: null, content: 'not a spec' },
      ]
    },
    event: (_runId: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail }),
  }
  const RUN = { id: 'run-1', projectId: 'project-1' }

  it('projects stored specs through the declared-spec codec: declared param names kept, unparsed specs logged', () => {
    events.length = 0
    const rows = projectSpecOpenapiRowsOf(store, RUN, [TARGET])
    assert.deepEqual(
      rows.map(r => r.opKey),
      [
        'http:GET /api/v1/orders/:orderId',
        'http:PATCH /api/v1/orders/:orderId',
        `http:POST ${OTHER}/rpc/items`,
      ],
    )
    assert.deepEqual(rows[0]!.security, {
      kind: 'required',
      alternatives: [[{ scheme: 'bearer', scopes: [] }]],
      allowsAnonymous: false,
    })
    assert.deepEqual(rows[1]!.paramSlots, [
      { name: 'orderId', location: 'path' },
      { name: 'note', location: 'body' },
    ])
    assert.equal(rows[2]!.pathTemplate, `${OTHER}/rpc/items`)
    assert.deepEqual(events, [
      {
        kind: 'surface.project_spec_routes',
        detail: {
          truncated: [],
          parseFailures: 1,
          unresolvedPathRefs: 0,
          incompleteBodies: 0,
          serverMountGaps: [],
        },
      },
    ])
  })

  const seed = async (repoRoot: string, rows: readonly OpenapiRouteRow[], shared: string) => {
    const counters: Record<string, number> = {}
    const surface = createSeamSurface({
      timeline: UNRECORDED_TURN0,
      runtime: liveHostRuntime,
      repoRoot,
      origins: ['http://127.0.0.1:9'],
      externalReport: null,
      runtimeSpecRows: rows,
      listTemplates: () => [],
      rolePairs: () => [],
      bump: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    })
    await surface.seedSharedPlane(shared, new AbortController().signal)
    await surface.drainCodeGraph()
    return counters
  }

  it('a repo without a spec publishes the project spec rows, and the ledger seed reads them', async () => {
    const shared = join(tmp(), 'shared')
    const rows = projectSpecOpenapiRowsOf(store, RUN, [TARGET])
    mkdirSync(shared)
    const counters = await seed(SOURCE_REPO_DIR, rows, shared)
    assert.deepEqual(planeOpenapiRoutesOf(shared), rows)
    assert.equal(counters['surface.openapi_routes.runtime_spec_rows'], 3)
    const h = harness()
    h.ledger.seedDeclaredRoutes(planeOpenapiRoutesOf(shared))
    assert.ok(discoveredOps(h.ledger).includes('GET /api/v1/orders/:id'))
  })

  it('a white-box repo spec repeating a parameterized project spec op yields ONE row per op', async () => {
    const repo = tmp()
    writeFileSync(join(repo, 'openapi.json'), ordersSpec)
    const shared = join(tmp(), 'shared')
    mkdirSync(shared)
    const counters = await seed(repo, projectSpecOpenapiRowsOf(store, RUN, [TARGET]), shared)
    const lines = readFileSync(join(shared, OPENAPI_ROUTES_DOC), 'utf8').trim().split('\n')
    const keys = lines.map(l => (JSON.parse(l) as OpenapiRouteRow).opKey)
    assert.deepEqual(keys, [
      'http:GET /api/v1/orders/:orderId',
      'http:PATCH /api/v1/orders/:orderId',
      `http:POST ${OTHER}/rpc/items`,
    ])
    assert.equal(counters['surface.openapi_routes.runtime_spec_rows'], 1)
    const h = harness()
    h.ledger.seedDeclaredRoutes(planeOpenapiRoutesOf(shared))
    assert.equal(discoveredOps(h.ledger).filter(r => r.endsWith('/orders/:id')).length, 2)
  })
})
