/**
 * The Gate-6 retest of a patch is an active job of its run like any other: cleanup leaves its lab and its permission
 * alone on every ended run, a person's stop ends it, it leaves the list however the workflow ends, and it takes none of
 * the run's worker slots. Real `Execution`, `Store` and `LabRunner`; only the model and the Docker CLI are scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import type { Execution } from '../src/server/execution.ts'
import { patchRunWithLab, startHeldPatch } from './helpers/held-patch-run.ts'
import { placeRun } from './helpers/place-run.ts'
import { insertOldWorker } from './helpers/place-worker.ts'

async function cleanupPass(execution: Execution): Promise<void> {
  execution.wake()
  await Promise.all(execution.maintenanceTasks)
}

for (const status of ['stopped', 'failed'] as const)
  test(`cleanup of a ${status} run leaves the lab and permission of a retest in flight alone`, async t => {
    const ctx = await patchRunWithLab(t, { status, phase: 'verification' })
    const { lab, model, execution, runId } = ctx
    const { outcome, retestId } = await startHeldPatch(ctx)
    await cleanupPass(execution)
    await cleanupPass(execution)
    assert.ok(lab.runner.getTarget(runId) && lab.isServing(), 'the lab stays up')
    assert.ok(execution.capabilityVaults.has(runId), "the run's permission stays")
    assert.equal(execution.active.get(retestId)?.controller.signal.aborted, false)

    model.release()
    const { patch, error } = await outcome
    assert.equal(error, null)
    assert.match(patch?.reviewNotes ?? '', /Gate 4 \(caller_compatibility\): PASS/)
    assert.equal(execution.active.size, 0)
    // With the retest over, the next pass cleans the ended run up as before.
    await cleanupPass(execution)
    assert.equal(lab.runner.getTarget(runId), undefined)
    assert.equal(execution.capabilityVaults.has(runId), false)
  })

test("a person's stop ends the retest: its job, its lab and its permission are gone", async t => {
  const ctx = await patchRunWithLab(t, { status: 'paused', phase: 'verification' })
  const { lab, model, store, execution, runId } = ctx
  const { outcome, retestId } = await startHeldPatch(ctx)
  await cleanupPass(execution)
  const job = execution.active.get(retestId)
  assert.equal(job?.controller.signal.aborted, false, 'a pass before the stop leaves it alone')

  store.command({ requestId: randomUUID(), runId, action: 'stop' })
  await cleanupPass(execution)
  assert.equal(job?.controller.signal.aborted, true)
  assert.equal(execution.active.has(retestId), false)
  assert.equal(store.worker(retestId).status, 'canceled')
  assert.equal(lab.runner.getTarget(runId), undefined)
  assert.equal(execution.capabilityVaults.has(runId), false)

  model.release()
  const { patch } = await outcome
  assert.equal(patch?.status, 'withheld')
  assert.equal(patch?.dynamicRetestVerdict, 'skipped')
  assert.deepEqual(lab.launched, [], 'no patched container came up after the stop')
})

test('an aborted retest job starts no patched container, even while the lab is still up', async t => {
  const ctx = await patchRunWithLab(t, { status: 'complete', phase: 'complete' })
  const { lab, model, execution } = ctx
  const { outcome, retestId } = await startHeldPatch(ctx)
  execution.active.get(retestId)!.controller.abort(new Error('retest ended'))
  model.release()
  const { patch } = await outcome
  assert.equal(patch?.dynamicRetestVerdict, 'skipped')
  assert.equal(patch?.status, 'withheld')
  assert.equal(lab.launches[0]?.abortedAtCall ?? true, true)
  assert.equal(execution.active.size, 0)
})

test('a workflow its caller aborts rejects, and its retest is off the list', async t => {
  const ctx = await patchRunWithLab(t, { status: 'complete', phase: 'complete' })
  const caller = new AbortController()
  const { outcome, retestId } = await startHeldPatch(ctx, caller.signal)
  assert.equal(ctx.execution.active.has(retestId), true)
  caller.abort(new Error('caller left'))
  assert.notEqual((await outcome).error, null)
  assert.equal(ctx.execution.active.size, 0)
  assert.notEqual(ctx.store.worker(retestId).status, 'running')
})

test('a scheduled retest that throws is off the list afterwards', async t => {
  const { execution, store, runId, asset } = await patchRunWithLab(t, {
    status: 'complete',
    phase: 'complete',
  })
  // It names no finding, so its work throws.
  const { id } = insertOldWorker(store, store.run(runId), {
    phase: 'retest',
    assetId: asset.id,
    stepId: null,
    title: 'Verify Fix',
    objective: 'No finding',
    sourceOrigins: [asset.origin],
  })
  execution.wake()
  assert.equal(execution.active.has(id), true)
  // Looked at when the job asks for the next pass: a later pass would drop a leftover job itself and hide the leak.
  const listedAtWake = Promise.withResolvers<boolean>()
  execution.scheduleWake = () => listedAtWake.resolve(execution.active.has(id))
  assert.equal(await listedAtWake.promise, false)
  assert.equal(store.worker(id).status, 'failed')
})

/** One scheduler pass over a verifying run with three queued checks and one worker slot. */
async function verifyingPass(t: TestContext, opts: { patchRetest: boolean }) {
  const ctx = await patchRunWithLab(t, { status: 'paused', phase: 'verification' })
  const { model, store, execution, runId, asset, origin } = ctx
  const held = opts.patchRetest ? await startHeldPatch(ctx) : null
  placeRun(store, runId, { status: 'running' })
  for (const title of ['a', 'b', 'c'])
    store.makeWorker(store.run(runId), 'verification', asset, title, title, {
      sourceOrigins: [origin],
    })
  execution.wake()
  if (held) assert.equal(execution.active.has(held.retestId), true)
  const running = store
    .workerList(runId)
    .filter(w => w.phase === 'verification' && w.status === 'running').length
  const { budgetUsd, budgetRequests, spentRequests, workerConcurrency } = store.run(runId)
  const overBudget = store.checkBudgetExceeded(runId)
  model.release()
  await held?.outcome
  return { running, budgetUsd, budgetRequests, spentRequests, workerConcurrency, overBudget }
}

test('a patch retest in flight changes neither the number of workers nor the budget', async t => {
  const alone = await verifyingPass(t, { patchRetest: false })
  assert.equal(alone.running, 1, 'one slot, one worker')
  assert.deepEqual(await verifyingPass(t, { patchRetest: true }), alone)
})
