/**
 * RECALL-UNLOCK-WAVE4 W4-1 (Rung 1, hermetic, `$0`): served OpenAPI operations seed the run's route plane.
 *
 *   - `foldServedSpecs` records every served operation in `discovered` (`unprobedRoutes`) as live mount evidence, never
 *     in the repo map's `declaredShapes` (a mounted served spec projects the repo map once, under its mount);
 *   - an out-of-scope placeholder `servers[0].url` origin rebinds to the live target while the mounted pathname stays
 *     (`route_ledger.served_spec_server_origin_rebound`); an origin the run reached on the wire keeps its origin;
 *   - Phase-0 persisted `source === 'openapi'` endpoints (`phase0OpenapiRowsOf`) reach `openapi-routes.jsonl` through
 *     `createSeamSurface().seedSharedPlane` before turn 1, black-box included, without duplicating repo rows.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import {
  createSeamSurface,
  OPENAPI_ROUTES_DOC,
  planeOpenapiRoutesOf,
  type OpenapiRouteRow,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { phase0OpenapiRowsOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { EndpointParamRow, EndpointRow } from '../src/server/storage/store-session-types.ts'
import type { ProveExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'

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
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (n, d = 1) => void counts.set(n, (counts.get(n) ?? 0) + d),
    personas: [{ id: 'owner', authenticated: true, tenant: 't1', role: 'r1' }],
    onAnomaly: () => assert.fail('a served spec route is raw telemetry, never a lead'),
  })
  let seq = 0
  const ex = (path: string, status: number, body: string): ProveExploreExchange => {
    seq += 1
    const stem = `r1-e${seq}`
    writeFileSync(join(exchangesDir, `${stem}.body`), body)
    return {
      exchangeId: `e${seq}`,
      persona: 'owner',
      method: 'GET',
      path,
      status,
      bytes: Buffer.byteLength(body),
      preview: body.slice(0, 1024),
      bodyDigest: `sha256:body-${seq}`,
      foreignCanaryHits: [],
      archive: {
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
      h.ex('/openapi.json', 200, specWithServer('https://placeholder.invalid/app-context/api')),
    ])
    assert.deepEqual(h.ledger.probeCoverage().unprobedRoutes, [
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

  it('a mounted served spec projects the repo map under its mount: one row per operation, never two', () => {
    const h = harness()
    const ops = ['x', 'y', 'z']
    h.ledger.seedDeclaredRoutes(ops.map(s => ({ method: 'GET', pathTemplate: `/api/${s}/{id}` })))
    const paths = Object.fromEntries(ops.map(s => [`/api/${s}/{id}`, { get: {} }]))
    const body = JSON.stringify({ ...JSON.parse(specWithServer('/ctx')), paths })
    h.fold([h.ex('/openapi.json', 200, body)])
    // Served ops stay live mount evidence (never map shapes), so the declared map is listed once, under `/ctx`.
    assert.deepEqual(h.ledger.probeCoverage().unprobedRoutes, [
      'GET /ctx/api/x/{id}',
      'GET /ctx/api/y/{id}',
      'GET /ctx/api/z/{id}',
    ])
  })

  it('a cross-origin server the run reached on the wire keeps its origin (no rebind)', () => {
    const h = harness()
    const other = 'http://127.0.0.2:8080'
    h.fold([h.ex(`${other}/openapi.json`, 200, specWithServer(`${other}/api`))])
    assert.deepEqual(h.ledger.probeCoverage().unprobedRoutes, [
      `DELETE ${other}/api/items/:id`,
      `GET ${other}/api/items/:id`,
    ])
    assert.equal(h.counts.get('route_ledger.served_spec_server_origin_rebound'), undefined)
  })
})

describe('Phase-0 runtime spec rows seed openapi-routes.jsonl before turn 1', () => {
  const endpoint = (id: string, origin: string, method: string, path: string): EndpointRow =>
    ({
      id,
      origin,
      method,
      pathTemplate: path,
      source: 'openapi',
      authRequirement: 'bearer',
    }) as EndpointRow
  const store = {
    findingsRepo: {
      iterateEndpoints: (_runId: string, filter: { source: 'openapi' }) => {
        assert.equal(filter.source, 'openapi')
        return [
          endpoint('ep1', TARGET, 'GET', '/api/v1/orders/:orderId'),
          endpoint('ep2', 'http://127.0.0.3:7000', 'POST', '/rpc/items'),
        ]
      },
    },
    listEndpointParams: (): EndpointParamRow[] =>
      [
        { endpointId: 'ep1', name: 'orderId', location: 'path', source: 'openapi' },
        { endpointId: 'ep1', name: 'note', location: 'json', source: 'openapi' },
        { endpointId: 'ep1', name: 'x', location: 'query', source: 'har' },
      ] as EndpointParamRow[],
  }

  it('projects persisted openapi endpoints onto openapi-routes.jsonl rows', () => {
    const rows = phase0OpenapiRowsOf(store, 'run-1', TARGET)
    assert.deepEqual(rows[0], {
      opKey: 'http:GET /api/v1/orders/:orderId',
      method: 'GET',
      pathTemplate: '/api/v1/orders/:orderId',
      sourceFile: 'phase0:endpoint/ep1',
      line: 0,
      guardChain: ['bearer'],
      paramSlots: [
        { name: 'orderId', location: 'path' },
        { name: 'note', location: 'body' },
      ],
    })
    assert.equal(rows[1]!.pathTemplate, 'http://127.0.0.3:7000/rpc/items')
  })

  const seed = async (
    repoRoot: string | null,
    rows: readonly OpenapiRouteRow[],
    shared: string,
  ) => {
    const counters: Record<string, number> = {}
    const surface = createSeamSurface({
      repoRoot,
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

  it('a black-box run publishes the Phase-0 rows, and the ledger seed reads them', async () => {
    const shared = join(tmp(), 'shared')
    const rows = phase0OpenapiRowsOf(store, 'run-1', TARGET)
    const counters = await seed(null, rows, shared)
    assert.deepEqual(planeOpenapiRoutesOf(shared), rows)
    assert.equal(counters['surface.openapi_routes.runtime_spec_rows'], 2)
    const h = harness()
    h.ledger.seedDeclaredRoutes(planeOpenapiRoutesOf(shared))
    assert.ok(h.ledger.probeCoverage().unprobedRoutes.includes('GET /api/v1/orders/:orderId'))
  })

  it('a white-box run appends only the operations the repo spec does not already declare', async () => {
    const repo = tmp()
    writeFileSync(
      join(repo, 'openapi.json'),
      JSON.stringify({
        openapi: '3.0.3',
        info: { title: 'app-b', version: '1' },
        paths: { '/api/v1/orders/{orderId}': { get: {} } },
      }),
    )
    const shared = join(tmp(), 'shared')
    mkdirSync(shared)
    const rows = phase0OpenapiRowsOf(store, 'run-1', TARGET)
    await seed(repo, rows, shared)
    const lines = readFileSync(join(shared, OPENAPI_ROUTES_DOC), 'utf8').trim().split('\n')
    const keys = lines.map(l => (JSON.parse(l) as OpenapiRouteRow).opKey)
    assert.deepEqual(keys, [
      'http:GET /api/v1/orders/:orderId',
      'http:POST http://127.0.0.3:7000/rpc/items',
    ])
  })
})
