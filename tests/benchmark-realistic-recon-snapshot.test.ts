/**
 * scripts/benchmark-realistic-recon-snapshot.ts: the warm-start snapshot carries only the Phase-0 surface. Probing
 * mutates endpoint `testedClasses` and dependency `testedBola` in place on Phase-0 rows (their
 * `createdAt` stays before the boundary), so those fields are never captured and a rehydrated run starts them fresh.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { AppName } from '../benchmarks/realistic-bench/lib/types.ts'
import {
  applyReconSnapshot,
  captureReconSnapshot,
} from '../scripts/benchmark-realistic-recon-snapshot.ts'
import { newRun } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app-a.example.test'

function freshRun(storage: Store): string {
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'recon snapshot',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const run = newRun.parse({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'recon snapshot',
  })
  return storage.createRun(run).id
}

test('post-Phase-0 probing state on Phase-0 rows never enters the snapshot or the warm run', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-recon-snapshot-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const runId = freshRun(storage)
  const endpoint = (pathTemplate: string) =>
    storage.upsertEndpoint({
      runId,
      origin: ORIGIN,
      method: 'GET',
      pathTemplate,
      source: 'surface_probe',
    })
  const producer = endpoint('/api/items')
  const consumer = endpoint('/api/items/{id}')
  const dep = {
    runId,
    producerEndpointId: producer.id,
    consumerEndpointId: consumer.id,
    resourceKey: 'item',
  }
  storage.recordApiDependency(dep)
  const boundary = Date.now()

  // Post-boundary probing updates the Phase-0 rows in place.
  storage.upsertEndpoint({
    runId,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/items/{id}',
    source: 'surface_probe',
    testedClasses: ['bola'],
  })
  storage.recordApiDependency({ ...dep, testedBola: true })
  assert.deepEqual(
    storage.listEndpoints(runId, { limit: 10 }).find(r => r.id === consumer.id)?.testedClasses,
    ['bola'],
  )

  const { snapshot } = captureReconSnapshot({
    storage,
    runId,
    keyInputs: {
      app: 'app-a' as AppName,
      seed: 1,
      split: 'dev',
      mode: 'grey-box',
      variantHash: 'v',
    },
    sourceOrigin: ORIGIN,
    phase0CompletedAt: boundary,
    observedDurationMs: 0,
    personaSessions: [],
    secrets: [],
    gitSha: 'deadbeef',
  })
  assert.equal(snapshot.surface.endpoints.length, 2)
  assert.equal(snapshot.surface.apiDependencies.length, 1)
  for (const ep of snapshot.surface.endpoints) {
    assert.equal('testedClasses' in ep, false)
  }
  assert.equal('testedBola' in snapshot.surface.apiDependencies[0]!, false)

  const warmRunId = freshRun(storage)
  applyReconSnapshot({ storage, runId: warmRunId, origin: ORIGIN, snapshot })
  for (const row of storage.listEndpoints(warmRunId, { limit: 10 })) {
    assert.deepEqual(row.testedClasses, [])
  }
  assert.deepEqual(
    storage.listApiDependencies(warmRunId).map(d => d.testedBola),
    [false],
  )
})
