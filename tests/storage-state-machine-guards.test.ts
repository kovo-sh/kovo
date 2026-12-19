/**
 * Storage state-machine guards (Blindspot Audit #5 P1-6, P1-7, P1-8, P2-8, P2-11).
 *
 *  1. `cancel_step` is a no-op on settled steps and never overwrites a terminal worker.
 *  2. `claimAssignment` only claims claimable rows with a null/expired lease; `settle()` finalizes
 *     the handle only after a durable outcome so transient SQLite errors can retry.
 *  3. `deleteRunWithActiveGuard` re-checks run status / running workers inside the delete tx.
 *  4. Stale-scope approval cards are durably `canceled` even though the deciding tx rolls back.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import {
  AssignmentClaimRegistry,
  claimAssignment,
  type AssignmentClaimStore,
} from '../src/server/storage/repos/runs-claim.ts'
import { StaleApprovalScopeError } from '../src/server/storage/repos/runs-approval-decisions.ts'
import {
  RunDeleteBusyError,
  deleteRunWithActiveGuard,
  type DeleteExecutionControl,
  type DeleteLabControl,
} from '../src/server/storage/store-facade-delete-guard.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://state-machine.b5.example.invalid'

function countEvents(storage: Store, runId: string, kind: string): number {
  const row = storage.client
    .prepare('SELECT count(*) AS n FROM events WHERE run_id = ? AND kind = ?')
    .get(runId, kind) as { n: number }
  return row.n
}

function addStepWithWorker(storage: Store, run: ReturnType<Store['run']>, title: string) {
  const step = storage.addChainStep(run, {
    title,
    hypothesis: 'H',
    category: 'broken-access-control',
    priority: 50,
    targetAssetIds: [run.candidates[0]!.id],
    sourceOrigins: [ORIGIN],
    skills: [],
  })
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0], title, 'Obj', {
    stepId: step.id,
    sourceOrigins: [ORIGIN],
  })
  return { step, worker }
}

/** Claim store over a real `Store` whose next N `transaction()` calls fail with a transient error. */
function flakyClaimStore(storage: Store): AssignmentClaimStore & { failNext: number } {
  const flaky = {
    failNext: 0,
    worker: (id: string) => storage.worker(id),
    workerList: (runId: string) => storage.workerList(runId),
    updateWorker: (id: string, s: Parameters<Store['updateWorker']>[1]) =>
      storage.updateWorker(id, s),
    event: (r: string, k: string, m: string, d?: Record<string, unknown>) =>
      storage.event(r, k, m, d),
    transaction<T>(fn: () => T, o?: { behavior?: 'deferred' | 'immediate' | 'exclusive' }): T {
      if (flaky.failNext > 0) {
        flaky.failNext -= 1
        throw new Error('SQLITE_BUSY: database is locked')
      }
      return storage.session.transaction(fn, o)
    },
  }
  return flaky
}

describe('storage state-machine guards', () => {
  test('cancel_step no-ops on settled steps and never overwrites a terminal worker', async t => {
    const { storage } = makeStore(t, 'kovo-b5-cancel-')
    const { run } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
    })
    const cancel = (stepId: string) =>
      storage.command({ requestId: randomUUID(), runId: run.id, action: 'cancel_step', stepId })

    // Settled step + completed worker: nothing rewritten, no event.
    const done = addStepWithWorker(storage, run, 'Done step')
    storage.updateChainStep(done.step.id, { status: 'complete', assignedWorkerId: done.worker.id })
    storage.updateWorker(done.worker.id, { status: 'complete', outcome: 'Found it.' })
    cancel(done.step.id)
    const doneStep = storage
      .listChainSteps(run.id, run.goalRevision)
      .find(s => s.id === done.step.id)!
    assert.equal(doneStep.status, 'complete')
    assert.equal(storage.worker(done.worker.id).status, 'complete')
    assert.equal(storage.worker(done.worker.id).outcome, 'Found it.')
    assert.equal(countEvents(storage, run.id, 'chain_step.canceled'), 0)

    // Live step whose worker already failed: step cancels, worker outcome preserved.
    const racy = addStepWithWorker(storage, run, 'Racy step')
    storage.updateChainStep(racy.step.id, { status: 'running', assignedWorkerId: racy.worker.id })
    storage.updateWorker(racy.worker.id, { status: 'failed', outcome: 'Crashed.' })
    cancel(racy.step.id)
    const racyStep = storage
      .listChainSteps(run.id, run.goalRevision)
      .find(s => s.id === racy.step.id)!
    assert.equal(racyStep.status, 'canceled')
    assert.equal(storage.worker(racy.worker.id).status, 'failed')
    assert.equal(storage.worker(racy.worker.id).outcome, 'Crashed.')

    // Clean twin: live step + running worker both cancel.
    const live = addStepWithWorker(storage, run, 'Live step')
    storage.updateChainStep(live.step.id, { status: 'running', assignedWorkerId: live.worker.id })
    storage.updateWorker(live.worker.id, {
      status: 'running',
      lease: 'l',
      leaseExpiresAt: Date.now() + 60_000,
    })
    cancel(live.step.id)
    assert.equal(storage.worker(live.worker.id).status, 'canceled')
    assert.equal(storage.worker(live.worker.id).lease, null)
    assert.equal(countEvents(storage, run.id, 'chain_step.canceled'), 2)
  })

  test('claimAssignment refuses terminal rows and live leases; reclaims expired leases', async t => {
    const { storage } = makeStore(t, 'kovo-b5-claim-')
    const { run } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
    })
    const mk = (title: string) =>
      storage.makeWorker(run, 'verification', run.candidates[0], title, 'Obj', {
        sourceOrigins: [ORIGIN],
      })

    const finished = mk('Finished')
    storage.updateWorker(finished.id, { status: 'complete', outcome: 'done' })
    assert.equal(claimAssignment(storage, { runId: run.id, assignmentId: finished.id }), null)
    assert.equal(storage.worker(finished.id).status, 'complete')

    const owned = mk('Owned')
    const first = claimAssignment(storage, { runId: run.id, assignmentId: owned.id })
    assert.ok(first)
    assert.equal(claimAssignment(storage, { runId: run.id, assignmentId: owned.id }), null)
    assert.equal(storage.worker(owned.id).lease, first.lease, 'live lease must not be stolen')

    const queuedLive = mk('Queued with live lease')
    storage.updateWorker(queuedLive.id, { lease: 'other', leaseExpiresAt: Date.now() + 60_000 })
    assert.equal(claimAssignment(storage, { runId: run.id, assignmentId: queuedLive.id }), null)

    const queuedExpired = mk('Queued with expired lease')
    storage.updateWorker(queuedExpired.id, { lease: 'stale', leaseExpiresAt: Date.now() - 1_000 })
    const reclaimed = claimAssignment(storage, { runId: run.id, assignmentId: queuedExpired.id })
    assert.ok(reclaimed)
    assert.equal(storage.worker(queuedExpired.id).status, 'running')
  })

  test('ClaimHandle.settle keeps the handle live across a transient error so a retry commits', async t => {
    const { storage } = makeStore(t, 'kovo-b5-settle-')
    const { run } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
    })
    const registry = new AssignmentClaimRegistry()
    const store = flakyClaimStore(storage)
    const worker = storage.makeWorker(run, 'verification', run.candidates[0], 'W', 'Obj', {
      sourceOrigins: [ORIGIN],
    })
    const handle = claimAssignment(store, { runId: run.id, assignmentId: worker.id, registry })!

    store.failNext = 1
    const failed = handle.settle({ status: 'complete', outcome: 'ok' })
    assert.equal(failed.settled, false)
    assert.equal(handle.isSettled, false)
    assert.equal(handle.isReleased, false)
    assert.equal(registry.has(worker.id), true)
    assert.equal(storage.worker(worker.id).status, 'running')

    const retried = handle.settle({ status: 'complete', outcome: 'ok' })
    assert.equal(retried.settled, true)
    assert.equal(handle.isSettled, true)
    assert.equal(registry.has(worker.id), false)
    assert.equal(storage.worker(worker.id).status, 'complete')
    assert.equal(handle.settle({ status: 'failed' }).reason, 'already_settled')

    // A clean `already_*` race finalizes the handle without retry.
    const raced = storage.makeWorker(run, 'verification', run.candidates[0], 'R', 'Obj', {
      sourceOrigins: [ORIGIN],
    })
    const racedHandle = claimAssignment(store, { runId: run.id, assignmentId: raced.id, registry })!
    storage.updateWorker(raced.id, { status: 'canceled', lease: null, leaseExpiresAt: null })
    assert.equal(racedHandle.settle({ status: 'complete' }).reason, 'already_canceled')
    assert.equal(racedHandle.isSettled, true)
    assert.equal(registry.has(raced.id), false)

    // release() after a failed settle still unregisters so the orphan reaper can reclaim the row.
    const stuck = storage.makeWorker(run, 'verification', run.candidates[0], 'S', 'Obj', {
      sourceOrigins: [ORIGIN],
    })
    const stuckHandle = claimAssignment(store, { runId: run.id, assignmentId: stuck.id, registry })!
    store.failNext = 1
    stuckHandle.release()
    assert.equal(stuckHandle.isReleased, true)
    assert.equal(registry.has(stuck.id), false)
  })

  test('deleteRunWithActiveGuard aborts when a concurrent resume reactivates the run', async t => {
    const { storage } = makeStore(t, 'kovo-b5-delete-')
    const lab: DeleteLabControl = { getTarget: () => null, stopLabTarget: async () => undefined }
    const execWith = (onDispose: (runId: string) => void): DeleteExecutionControl => ({
      wake: () => undefined,
      getLabTargetHandle: () => null,
      isRunTrackedActive: () => false,
      forgetDeletedRun: () => undefined,
      disposeRun: async runId => {
        onDispose(runId)
        return { tasksTimedOut: 0 }
      },
    })

    const { run } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
    })
    storage.updateRun(run.id, { status: 'paused' })
    const resumeDuringDispose = execWith(id => storage.updateRun(id, { status: 'running' }))
    await assert.rejects(
      deleteRunWithActiveGuard(storage, resumeDuringDispose, lab, { runId: run.id }),
      (err: unknown) => err instanceof RunDeleteBusyError && err.activeRunIds[0] === run.id,
    )
    assert.equal(storage.run(run.id).status, 'running', 'rolled-back delete keeps the run row')

    // Running worker claimed during dispose also aborts.
    storage.updateRun(run.id, { status: 'paused' })
    const worker = storage.makeWorker(run, 'verification', run.candidates[0], 'W', 'Obj', {
      sourceOrigins: [ORIGIN],
    })
    const claimDuringDispose = execWith(id => {
      claimAssignment(storage, { runId: id, assignmentId: worker.id })
    })
    await assert.rejects(
      deleteRunWithActiveGuard(storage, claimDuringDispose, lab, { runId: run.id }),
      RunDeleteBusyError,
    )
    assert.equal(storage.worker(worker.id).status, 'running')

    // Clean twin: a quiescent run deletes.
    storage.updateWorker(worker.id, { status: 'canceled', lease: null, leaseExpiresAt: null })
    const quiet = execWith(() => undefined)
    const result = await deleteRunWithActiveGuard(storage, quiet, lab, { runId: run.id })
    assert.equal(result.deleted, true)
  })

  test('stale-scope approval cards are durably canceled despite the deciding tx rolling back', async t => {
    const { storage } = makeStore(t, 'kovo-b5-approval-')
    const { run } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
    })
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'W', 'Obj', {
      sourceOrigins: [ORIGIN],
    })
    const card = (path: string) =>
      storage.createApprovalRequest(storage.run(run.id), worker, {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: path,
        rationale: 'Probe write',
        requestPreview: '{}',
      })
    const viaCommand = card('/api/a')
    const viaDirect = card('/api/b')
    const fresh = storage.run(run.id)
    storage.updateRun(run.id, { scopeRevision: fresh.scopeRevision + 1 })

    // Production path: `command()` wraps the decision in the `operate` transaction.
    assert.throws(
      () =>
        storage.command({
          requestId: randomUUID(),
          runId: run.id,
          action: 'decide_approval',
          approvalId: viaCommand.id,
          decision: 'approved',
        }),
      StaleApprovalScopeError,
    )
    assert.equal(storage.getApprovalRequest(run.id, viaCommand.id).status, 'canceled')

    assert.throws(
      () => storage.decideApproval(storage.run(run.id), viaDirect.id, 'approved'),
      StaleApprovalScopeError,
    )
    assert.equal(storage.getApprovalRequest(run.id, viaDirect.id).status, 'canceled')

    // Clean twin: a current-scope card is decided normally.
    const current = card('/api/c')
    const decided = storage.decideApproval(storage.run(run.id), current.id, 'denied')
    assert.equal(decided.status, 'denied')
  })
})
