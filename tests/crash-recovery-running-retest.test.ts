/**
 * A Verify Fix retest runs on an already `complete` run. When the server dies while the retest is in flight, its row is
 * persisted as `running` under a lease nobody holds any more. Reopening the store must release that row (requeue or
 * settle it), or the finding reads `verifying` forever and the run and its project can no longer be deleted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import { indexFindingFixStates } from '../src/findings-view.ts'
import { claimAssignment } from '../src/server/assignment-claim.ts'
import { Execution } from '../src/server/execution.ts'
import {
  deleteProjectWithActiveGuard,
  deleteRunWithActiveGuard,
  Store,
} from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { placeRun } from './helpers/place-run.ts'

const ORIGIN = 'http://127.0.0.1:9'

/** Seeds a completed run with one retest, stops the first process at `crashPoint`, and reopens the store. */
function reopenAfterCrash(t: TestContext, crashPoint: 'retest_queued' | 'retest_running') {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-crash-retest-'))
  const before = new Store(dir)
  const project = before.createProject({
    requestId: randomUUID(),
    name: 'Crash during Verify Fix',
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  const { id: runId } = before.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify a fix',
      capabilityTier: 1,
    }),
  )
  placeRun(before, runId, { phase: 'complete', status: 'complete' })
  const run = before.run(runId)
  const findingId = randomUUID()
  // The same row `retest_finding` queues: phase `retest`, with the finding id as its step id.
  const retest = before.makeWorker(
    run,
    'retest',
    run.candidates[0],
    'Verify Fix',
    'Re-run the replay spec.',
    {
      stepId: findingId,
      sourceOrigins: [ORIGIN],
    },
  )
  if (crashPoint === 'retest_running') {
    assert.ok(
      claimAssignment(before, {
        runId,
        assignmentId: retest.id,
        leaseKind: 'retest',
        releaseStatus: 'queued',
      }),
    )
    assert.equal(before.worker(retest.id).status, 'running')
  }
  // The claim handle is never settled or released: closing only drops the process lock and the database handle.
  before.close()

  const store = new Store(dir)
  let execution: Execution | undefined
  t.after(async () => {
    await execution?.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  /** The restarted server: it has no in-memory job for the interrupted retest. */
  const startExecution = () => (execution = new Execution(store, { deterministicOnly: true }))
  return { store, projectId: project.id, runId, retestId: retest.id, findingId, startExecution }
}

test('clean twin: a retest still queued at the crash stays queued and is dispatched again', t => {
  const { store, runId, retestId } = reopenAfterCrash(t, 'retest_queued')
  assert.equal(store.run(runId).status, 'complete')
  assert.equal(store.worker(retestId).status, 'queued')
  assert.deepEqual(
    store.runsWithPendingRetests().map(r => r.id),
    [runId],
  )
})

test('crash recovery releases a retest that was running on a completed run', t => {
  const { store, runId, retestId, findingId } = reopenAfterCrash(t, 'retest_running')
  // A later recovery, well past any lease, must not leave it running either.
  store.recover(Date.now() + 7 * 24 * 60 * 60 * 1000)

  const row = store.worker(retestId)
  const fix = indexFindingFixStates([{ id: findingId }], {
    assignments: store.workerList(runId),
  }).get(findingId)
  const dispatchable = store.runsWithPendingRetests().some(r => r.id === runId)
  assert.notEqual(row.status, 'running', 'no process owns this retest after the restart')
  assert.equal(row.lease, null, 'the lease of the dead process is cleared')
  assert.equal(
    fix?.state === 'verifying',
    dispatchable,
    'the finding reads `verifying` only while a retest can still run',
  )
})

test('clean twin: a completed run whose retest was still queued at the crash can be deleted', async t => {
  const { store, runId, startExecution } = reopenAfterCrash(t, 'retest_queued')
  const execution = startExecution()
  const result = await deleteRunWithActiveGuard(store, execution, execution.labRunner, {
    runId,
    stopActive: true,
    waitTimeoutMs: 300,
  })
  assert.equal(result.deleted, true)
})

test('a completed run whose retest was interrupted by a crash can be stopped and deleted', async t => {
  const { store, runId, retestId, startExecution } = reopenAfterCrash(t, 'retest_running')
  // Expire the dead lease, so a wake that reaps expired leases has every chance to release the row.
  store.client
    .prepare('UPDATE assignments SET lease_expires_at = 1 WHERE id = ? AND lease IS NOT NULL')
    .run(retestId)
  const execution = startExecution()
  execution.wake()

  const result = await deleteRunWithActiveGuard(store, execution, execution.labRunner, {
    runId,
    stopActive: true,
    waitTimeoutMs: 300,
  })
  assert.equal(result.deleted, true)
})

test('a project whose completed run had a retest interrupted by a crash can be stopped and deleted', async t => {
  const { store, projectId, startExecution } = reopenAfterCrash(t, 'retest_running')
  const execution = startExecution()

  const result = await deleteProjectWithActiveGuard(store, execution, execution.labRunner, {
    projectId,
    stopActive: true,
    waitTimeoutMs: 300,
  })
  assert.equal(result.deleted, true)
})
