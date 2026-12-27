/**
 * The stage-1 structural index carries the runtime (project-spec / served-spec) routes the host holds, so a repo that
 * commits no spec document no longer gets an empty `structural-index.jsonl`. Hermetic (temp repo, live seam), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  buildStage1StructuralIndex,
  STRUCTURAL_INDEX_DOC,
  type StructuralIndexRow,
} from '../src/server/discovery/stage1-structural-index.ts'
import {
  createSeamSurface,
  planeOpenapiRoutesOf,
  type OpenapiRouteRow,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'

const ORIGIN = 'http://127.0.0.1:9'
const SERVED = `${ORIGIN}/openapi.json`

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-pulse51-'))
  dirs.push(d)
  return d
}

const specOf = (basePath: string, ops: Readonly<Record<string, readonly string[]>>): string =>
  JSON.stringify({
    openapi: '3.0.0',
    info: { title: 'fixture', version: '1' },
    servers: [{ url: basePath }],
    paths: Object.fromEntries(
      Object.entries(ops).map(([path, methods]) => [
        path,
        Object.fromEntries(methods.map(m => [m, { responses: {} }])),
      ]),
    ),
  })

/** The rows the production served-spec codec yields for a document the target served. */
const servedRows = (spec: string, url = SERVED): OpenapiRouteRow[] =>
  servedSpecRoutesOf(spec, url, { served: ORIGIN, target: ORIGIN }).rows.map(r => r.row)

/** Seed one plane through the production surface binding. */
async function seed(
  files: Readonly<Record<string, string>>,
  runtimeSpecRows: readonly OpenapiRouteRow[],
) {
  const [repoRoot, plane] = [tmp(), tmp()]
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repoRoot, rel)), { recursive: true })
    writeFileSync(join(repoRoot, rel), text)
  }
  const counters: Record<string, number> = {}
  const surface = createSeamSurface({
    timeline: UNRECORDED_TURN0,
    runtime: liveHostRuntime,
    repoRoot,
    origins: [ORIGIN],
    externalReport: null,
    runtimeSpecRows,
    listTemplates: () => [],
    rolePairs: () => [],
    bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
  })
  await surface.seedSharedPlane(plane, new AbortController().signal)
  await surface.drainCodeGraph()
  const text = readFileSync(join(plane, STRUCTURAL_INDEX_DOC), 'utf8')
  const rows = text
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as StructuralIndexRow)
  return {
    text,
    routes: rows.filter(r => r.kind === 'route'),
    specs: rows.filter(r => r.kind === 'spec'),
    planeRows: planeOpenapiRoutesOf(plane),
    planeOps: planeOpenapiRoutesOf(plane).map(r => r.opKey),
    counts: [
      counters['surface.structural_index.routes'],
      counters['surface.structural_index.specs'],
    ],
  }
}

const SPECLESS = { 'src/server.ts': "export const handler = () => 'ok'\n" }

describe('structural index over runtime route rows', () => {
  it('a spec-less repo indexes the served routes, sorted and byte-identical for any input order', async () => {
    const rows = servedRows(specOf('/', { '/items/{itemId}': ['get', 'delete'], '/a': ['get'] }))
    assert.equal(rows.length, 3)
    const got = await seed(SPECLESS, rows)
    assert.deepEqual(
      got.routes.map(r => r.opKey),
      ['http:DELETE /items/:itemId', 'http:GET /a', 'http:GET /items/:itemId'],
    )
    for (const r of got.routes) {
      assert.ok(r.declaredAt.startsWith(`${SERVED}:`), r.declaredAt)
      assert.equal(r.handlerAt, null)
    }
    assert.deepEqual(got.routes[0]?.params, [{ name: 'itemId', location: 'path' }])
    assert.deepEqual(got.specs, [{ kind: 'spec', path: SERVED, operations: 3 }])
    assert.deepEqual(got.counts, [3, 1])
    assert.equal((await seed(SPECLESS, [...rows].reverse())).text, got.text)
  })

  it('a repo-declared row wins over the served copy of its operation, server mount included', async () => {
    const committed = specOf('/api', { '/items': ['get'] })
    const served = servedRows(specOf('/api', { '/items': ['get'], '/extra': ['post'] }))
    const got = await seed({ 'api/openapi.json': committed }, served)
    assert.deepEqual(
      got.routes.map(r => [r.opKey, r.declaredAt.startsWith('api/openapi.json:')]),
      [
        ['http:GET /api/items', true],
        ['http:POST /api/extra', false],
      ],
    )
    assert.deepEqual(
      got.specs.map(s => [s.path, s.operations]),
      [
        ['api/openapi.json', 1],
        [SERVED, 1],
      ],
    )
    assert.deepEqual(got.planeOps, ['http:GET /api/items', 'http:POST /api/extra'])
  })

  it('a served operation under a mount the index does not list yet is kept', async () => {
    const committed = specOf('/v1', { '/items': ['get'] })
    const got = await seed(
      { 'openapi.json': committed },
      servedRows(specOf('/v2', { '/items': ['get'] })),
    )
    assert.deepEqual(
      got.routes.map(r => r.opKey),
      ['http:GET /v1/items', 'http:GET /v2/items'],
    )
  })

  it('one operation served by two documents is one row, as in openapi-routes.jsonl', async () => {
    const spec = specOf('/', { '/items': ['get'] })
    const rows = [...servedRows(spec), ...servedRows(spec, `${ORIGIN}/v2/openapi.json`)]
    const got = await seed(SPECLESS, rows)
    assert.deepEqual(got.counts, [1, 1])
    assert.deepEqual(got.planeOps, ['http:GET /items'])
  })
})

describe('structural index over placed repo routes', () => {
  const multiServer = (paths: Readonly<Record<string, unknown>>): string =>
    JSON.stringify({ openapi: '3.0.0', servers: [{ url: '/v1' }, { url: '/v2' }], paths })

  it('lists a repo operation on every server, exactly as openapi-routes.jsonl does', async () => {
    const spec = multiServer({ '/items': { get: {} } })
    const got = await seed(
      { 'openapi.json': spec },
      servedRows(specOf('/v2', { '/items': ['get'] })),
    )
    assert.deepEqual(
      got.routes.map(r => [r.opKey, r.declaredAt]),
      [
        ['http:GET /v1/items', 'openapi.json:1'],
        ['http:GET /v2/items', 'openapi.json:1'],
      ],
      'the served copy of a placed route is not a second row',
    )
    assert.deepEqual(got.planeOps.sort(), ['http:GET /v1/items', 'http:GET /v2/items'])
    assert.deepEqual(got.counts, [2, 1])
  })

  it('two minified keys placed on one route are one row holding both parameter sets', async () => {
    const op = (name: string) => ({ get: { parameters: [{ in: 'query', name }] } })
    const spec = multiServer({ '/items': op('page'), '/v2/items': op('owner') })
    const got = await seed({ 'openapi.json': spec }, [])
    const shared = got.routes.filter(r => r.opKey === 'http:GET /v2/items')
    assert.deepEqual(
      shared.map(r => r.params.map(p => p.name).sort()),
      [['owner', 'page']],
    )
    assert.deepEqual(
      got.planeRows.map(r => [r.opKey, r.paramSlots]).sort(),
      got.routes.map(r => [r.opKey, r.params]).sort(),
    )
  })
})

describe('buildStage1StructuralIndex', () => {
  it('drops an exact runtime repeat without tripping, and keeps one operation at two locations', () => {
    const [row] = servedRows(specOf('/', { '/items': ['get'] }))
    assert.ok(row)
    const elsewhere = { ...row, sourceFile: 'project-spec/other.json' }
    const index = buildStage1StructuralIndex({
      declaredRoutes: [],
      runtimeRoutes: [row, elsewhere, row],
    })
    assert.deepEqual([index.routes, index.specs], [2, 2])
  })

  it('no routes at all is an empty index', () => {
    assert.deepEqual(buildStage1StructuralIndex({ declaredRoutes: [], runtimeRoutes: [] }), {
      rows: [],
      routes: 0,
      specs: 0,
    })
  })
})
