/**
 * The hot store statements (`run()`'s row / lease / label reads and the run-event insert) are prepared once and reused.
 * A reused statement must read exactly what a fresh `prepare` would: queued exchange writes flushed first, live lease
 * rows, a `runs.label` column another connection added after the first read, and events in write order.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import { openPrimedStore, STORE_DB_FILE } from './helpers/store-template.ts'
import { STORE_SCRATCH_ROOT } from './helpers/store-scratch-root.ts'

const ORIGIN = 'https://app-a.example.test'

function openRun(t: TestContext) {
  const dir = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-reused-stmt-'))
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject(
    newProject.parse({ requestId: randomUUID(), name: 'App A', seeds: [ORIGIN] }),
  )
  const { id } = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'Assess app-a' }),
  )
  const run = store.run(id)
  const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'Inspect', 'Verify')
  const exchange = (path: string) =>
    store.recordExchange({
      runId: id,
      assignmentId: worker.id,
      scopeRevision: run.scopeRevision,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery: path,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{}',
      durationMs: 1,
    })
  return { dir, store, id, exchange }
}

test('run() on warm statements still flushes queued exchanges before it reads', t => {
  const { store, id, exchange } = openRun(t)
  const before = store.run(id).spentRequests
  for (const n of [1, 2, 3]) {
    exchange(`/items/${n}`)
    assert.equal(store.run(id).spentRequests, before + n)
  }
})

test('an event appended after a queued exchange is stored after that exchange', t => {
  const { store, id, exchange } = openRun(t)
  store.event(id, 'probe.marker', 'warm the insert statement', { nested: { n: 0 } })
  const start = store.eventsAfter(id, 0).at(-1)!.id
  exchange('/ordered')
  store.event(id, 'probe.marker', 'after', { nested: { n: 1 } })
  const rows = store.eventsAfter(id, start)
  assert.equal(rows.length, 2)
  assert.match(rows[0]!.message, /\/ordered/)
  assert.equal(rows[1]!.message, 'after')
  assert.deepEqual(rows[1]!.detail, { nested: { n: 1 } })
})

test('run() projects a lease granted, then one retired by a scope revision, after its first read', t => {
  const { store, id } = openRun(t)
  assert.deepEqual(store.run(id).approvedEndpointPatterns, [])
  store.grantApprovalLease(store.run(id), {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/profile',
    sourceApprovalId: randomUUID(),
    expiresInMs: 60_000,
  })
  assert.equal(store.run(id).approvedEndpointPatterns?.length, 1)
  store.updateRun(id, { scopeRevision: store.run(id).scopeRevision + 1 })
  assert.deepEqual(store.run(id).approvedEndpointPatterns, [])
})

test('run() sees a label column another connection added after it was read as absent', t => {
  const { dir, store, id } = openRun(t)
  assert.equal(store.run(id).label, null)
  const other = new DatabaseSync(join(dir, STORE_DB_FILE))
  try {
    other.exec('ALTER TABLE runs ADD COLUMN label TEXT')
    other.prepare('UPDATE runs SET label = ? WHERE id = ?').run('Nightly', id)
  } finally {
    other.close()
  }
  assert.equal(store.run(id).label, 'Nightly')
})

test('a warm run() read and event append compile no SQL', t => {
  const { store, id } = openRun(t)
  store.run(id)
  store.event(id, 'probe.marker', 'warm')
  const prepare = t.mock.method(DatabaseSync.prototype, 'prepare')
  store.run(id)
  store.event(id, 'probe.marker', 'reused')
  assert.deepEqual(
    prepare.mock.calls.map(c => c.arguments[0]),
    [],
  )
})
