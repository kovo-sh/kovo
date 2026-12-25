/**
 * Post-merge P0s pmr-932f7d87dd48 + pmr-9678f5d42a78: one contract (`GridRoute.provenance`) tells wire-observed
 * session routes from declared ones. Stored Phase-0 rows take provenance from their `EndpointSource` (`endpointSourceProvenance`)
 * so an uploaded-spec / repo-SDL / JS-AST row stays `declared`. Runs the real Store -> bootstrapV9Routes
 * path.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { endpointSources, newRun } from '../src/domain.ts'
import { bootstrapV9Routes } from '../src/server/engine/live-bootstrap.ts'
import { endpointSourceProvenance } from '../src/server/engine/proxy-grid.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app-a.example.test'

test('stored declared-source endpoints stay declared; only wire-observed rows are captured', t => {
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

  const routes = bootstrapV9Routes(storage, run)
  const byPath = new Map(routes.map(r => [r.pathTemplate, r.provenance]))
  for (const source of endpointSources)
    assert.equal(byPath.get(`/api/${source}`), endpointSourceProvenance(source), source)
  assert.equal(byPath.get('/api/openapi'), 'declared')
  assert.equal(byPath.get('/api/repo_ast'), 'declared')

  const captured = routes.filter(r => r.provenance === 'captured').map(r => r.pathTemplate)
  assert.deepEqual(captured.sort(), ['/api/spa_crawl', '/api/surface_probe'])
})
