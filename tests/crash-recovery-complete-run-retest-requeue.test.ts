/**
 * A Verify Fix retest runs on a completed run. If the process dies during it, recovery must queue it again: a row left
 * `running` under a dead lease is never dispatched, and makes deleting its run or project fail as busy.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { newRun, type RunStatus } from '../src/domain.ts'
import { Execution } from '../src/server/execution.ts'
import {
  Store,
  deleteProjectWithActiveGuard,
  deleteRunWithActiveGuard,
} from '../src/server/store.ts'
import { makeDeleteControls } from './helpers/delete-controls.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'

type RetestRow = { status: 'queued' | 'running'; leaseExpiresAt: number | null }
const LIVE_LEASE: RetestRow = { status: 'running', leaseExpiresAt: Date.now() + 3_600_000 }
const EXPIRED_LEASE: RetestRow = { status: 'running', leaseExpiresAt: 1 }
const QUEUED: RetestRow = { status: 'queued', leaseExpiresAt: null }

/** Persist a run holding one retest, then open the data directory again as a restarted process would. */
function crashedStore(t: TestContext, runStatus: RunStatus, retest: RetestRow) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-crash-retest-'))
  const before = new Store(dir)
  const project = before.createProject({
    requestId: randomUUID(),
    name: 'Crash during retest',
    seeds: ['http://127.0.0.1:9'],
  })
  const { id: runId } = before.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Retest recovery',
      capabilityTier: 1,
    }),
  )
  const worker = before.makeWorker(before.run(runId), 'retest', undefined, 'Verify Fix', 'Retest', {
    subject: { kind: 'finding', findingId: 'f-1' },
  })
  placeRun(before, runId, { phase: 'complete', status: runStatus })
  before.close()
  // What the crash left. A store that is open lets nobody write the state of a worker like this.
  const crashed = new DatabaseSync(join(dir, 'kovo.sqlite'))
  crashed
    .prepare('UPDATE assignments SET status = ?, lease = ?, lease_expires_at = ? WHERE id = ?')
    .run(
      retest.status,
      retest.status === 'running' ? 'dead-lease' : null,
      retest.leaseExpiresAt,
      worker.id,
    )
  crashed.close()

  const store = new Store(dir, { autoRecover: false })
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  return { store, runId, projectId: project.id, workerId: worker.id }
}

for (const [name, retest] of [
  ['live', LIVE_LEASE],
  ['expired', EXPIRED_LEASE],
] as const) {
  test(`a retest stranded with ${name} lease on a completed run is queued again, once`, t => {
    const { store, runId, workerId } = crashedStore(t, 'complete', retest)
    assert.deepEqual(store.runsWithPendingRetests(), [])

    const report = store.recover()

    assert.equal(report.requeuedAssignments, 1)
    assert.equal(report.changed, true)
    const row = store.worker(workerId)
    assert.deepEqual([row.status, row.lease, row.leaseExpiresAt], ['queued', null, null])
    assert.equal(store.run(runId).status, 'complete')
    assert.deepEqual(
      store.runsWithPendingRetests().map(run => run.id),
      [runId],
    )
    const second = store.recover()
    assert.deepEqual([second.requeuedAssignments, second.changed], [0, false])
  })
}

test('a queued retest on a completed run is left exactly as it was', t => {
  const { store, runId, workerId } = crashedStore(t, 'complete', QUEUED)
  const before = store.worker(workerId)

  const report = store.recover()

  assert.deepEqual([report.requeuedAssignments, report.changed], [0, false])
  assert.deepEqual(store.worker(workerId), before)
  assert.deepEqual(
    store.runsWithPendingRetests().map(run => run.id),
    [runId],
  )
})

for (const status of ['stopped', 'failed'] as const) {
  test(`a retest stranded on a ${status} run is still canceled, not queued`, t => {
    const { store, workerId } = crashedStore(t, status, LIVE_LEASE)
    assert.equal(store.recover().requeuedAssignments, 0)
    assert.equal(store.worker(workerId).status, 'canceled')
    assert.deepEqual(store.runsWithPendingRetests(), [])
  })
}

for (const [name, retest] of [
  ['running', LIVE_LEASE],
  ['queued', QUEUED],
] as const) {
  test(`after recovery the run and project of a ${name} retest can be deleted`, async t => {
    const { exec, lab } = makeDeleteControls()
    const one = crashedStore(t, 'complete', retest)
    one.store.recover()
    const run = await deleteRunWithActiveGuard(one.store, exec, lab, { runId: one.runId })
    assert.equal(run.deleted, true)

    const two = crashedStore(t, 'complete', retest)
    two.store.recover()
    const project = await deleteProjectWithActiveGuard(two.store, exec, lab, {
      projectId: two.projectId,
    })
    assert.deepEqual([project.deleted, project.deletedRuns], [true, 1])
  })
}

test('after recovery a wake dispatches the retest, it settles, and the run can be deleted', async t => {
  const { store, runId, workerId } = crashedStore(t, 'complete', EXPIRED_LEASE)
  store.recover()
  const execution = new Execution(store, { deterministicOnly: true })
  t.after(() => execution.stop())

  execution.wake()
  assert.equal(store.worker(workerId).status, 'running', 'the wake claims the recovered retest')
  assert.notEqual(store.worker(workerId).lease, 'dead-lease')
  while (execution.active.has(workerId)) await new Promise(resolve => setImmediate(resolve))
  // This retest names no finding, so its worker records a failure: a settled row either way.
  assert.equal(store.worker(workerId).status, 'failed')

  const deleted = await deleteRunWithActiveGuard(store, execution, execution.labRunner, { runId })
  assert.equal(deleted.deleted, true)
})
