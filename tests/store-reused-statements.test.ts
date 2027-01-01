/**
 * The hot store statements (`run()`'s row / lease / label reads and the run-event insert) are prepared once and reused.
 * A reused statement must read exactly what a fresh `prepare` would: queued exchange writes flushed first, live lease
 * rows, a `runs.label` column another connection added after the first read, and events in write order.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import { openPrimedStore, STORE_DB_FILE } from './helpers/store-template.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { placeRun } from './helpers/place-run.ts'

const ORIGIN = 'https://app-a.example.test'

function openRun(t: TestContext) {
  const dir = storeScratchDir('kovo-reused-stmt-')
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
      extent: 'whole',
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

/** The lists one wake pass reads for a run: `Store` calls the liveness check and the runnable scan make. */
const wakePassLists = (store: ReturnType<typeof openRun>['store'], id: string) => ({
  assignments: store.workerList(id),
  steps: store.listChainSteps(id, store.run(id).goalRevision),
  members: store.listBoardMembers(id),
  requests: store.listApprovalRequests(id),
  leases: store.listApprovalLeases(id),
  running: store.runnable().map(r => r.id),
})

test('warm wake-pass lists see every later write, only of their own run and goal revision', t => {
  const { store, id } = openRun(t)
  const { projectId } = store.run(id)
  const other = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId, goal: 'Assess app-a again' }),
  )
  const before = wakePassLists(store, id)
  assert.deepEqual([before.assignments.length, before.running], [1, []])
  placeRun(store, id, { status: 'running' })
  const run = store.run(id)
  store.makeWorker(run, 'investigation', run.candidates[0], 'Second', 'Verify')
  store.addChainStep(run, { title: 'Step', hypothesis: 'h', targetAssetIds: [] })
  store.upsertBoardMember(run, { handle: 'scout', role: 'specialist' })
  store.grantApprovalLease(run, {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/profile',
    sourceApprovalId: randomUUID(),
    expiresInMs: 60_000,
  })
  const after = wakePassLists(store, id)
  assert.equal(after.assignments.length, 2)
  assert.equal(after.steps.length, before.steps.length + 1)
  const handles = (lists: typeof after) => lists.members.map(m => m.handle)
  assert.ok(!handles(before).includes('scout'))
  assert.deepEqual(handles(after).sort(), [...handles(before), 'scout'].sort())
  assert.equal(after.leases.length, 1)
  assert.deepEqual(after.running, [id])
  assert.deepEqual(
    store.listChainSteps(id).map(s => s.id),
    after.steps.map(s => s.id),
  )
  assert.deepEqual(store.listChainSteps(id, run.goalRevision + 1), [])
  assert.deepEqual([store.workerList(other.id), store.listApprovalLeases(other.id)], [[], []])
})

test('a warm wake pass compiles no list SQL', t => {
  const { store, id } = openRun(t)
  wakePassLists(store, id)
  const prepare = t.mock.method(DatabaseSync.prototype, 'prepare')
  wakePassLists(store, id)
  const lists =
    /from "(assignments|chain_steps|board_members|approval_requests|approval_leases|runs)"/
  assert.deepEqual(
    prepare.mock.calls.map(c => String(c.arguments[0])).filter(sql => lists.test(sql)),
    [],
  )
})
