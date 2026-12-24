/**
 * Post-merge P0s pmr-932f7d87dd48 + pmr-9678f5d42a78: one contract (`GridRoute.provenance`) decides which session
 * routes are owed coverage. Stored Phase-0 rows take provenance from their `EndpointSource` (`endpointSourceProvenance`)
 * so an uploaded-spec / repo-SDL / JS-AST row stays `declared`; runtime catalog rows are `declared`. Only wire-observed
 * rows (`surface_probe`, `spa_crawl`) are owed, so a declared-but-undeployed operation never holds
 * `coverage_converged` open. Runs the real Store -> bootstrapV9Routes -> mergePhase0CatalogRoutes -> owedTemplates path.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { endpointSources, newRun } from '../src/domain.ts'
import { owedTemplates } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { bootstrapV9Routes, mergePhase0CatalogRoutes } from '../src/server/engine/live-bootstrap.ts'
import { endpointSourceProvenance } from '../src/server/engine/proxy-grid.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app-a.example.test'

test('stored declared-source endpoints and catalog rows are never owed; wire-observed rows are', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-route-provenance-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'route provenance',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: runId } = storage.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'route provenance' }),
  )
  const run = storage.run(runId)
  for (const source of endpointSources)
    storage.upsertEndpoint({
      runId: run.id,
      origin: ORIGIN,
      method: 'GET',
      pathTemplate: `/api/${source}`,
      source,
    })

  const routes = mergePhase0CatalogRoutes(
    bootstrapV9Routes(storage, run),
    {
      sdlOperations: [],
      openApiOperations: [{ method: 'DELETE', path: '/api/runtime-spec', serviceOrigin: ORIGIN }],
      apiDependencies: [],
      graphqlEndpoints: [{ origin: ORIGIN, endpoint: '/graphql' }],
    },
    [ORIGIN],
  )
  const byPath = new Map(routes.map(r => [r.pathTemplate, r.provenance]))
  for (const source of endpointSources)
    assert.equal(byPath.get(`/api/${source}`), endpointSourceProvenance(source), source)
  assert.equal(byPath.get('/api/openapi'), 'declared')
  assert.equal(byPath.get('/api/repo_ast'), 'declared')
  assert.equal(byPath.get('/api/runtime-spec'), 'declared')

  const owed = owedTemplates({ routes, wireCatalog: null }, [ORIGIN])
    .map(o => `${o.method} ${o.pathTemplate}`)
    .sort()
  assert.deepEqual(owed, ['GET /api/spa_crawl', 'GET /api/surface_probe'])
})
