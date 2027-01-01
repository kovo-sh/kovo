/**
 * The trial of a proposed patch that a pause or a crash cuts off ends there: it never comes back as a Verify Fix nobody asked
 * for. Real `Execution`, `Store`, commands and crash recovery; the model, the target and Docker are scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import { retestRuns } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { patchRunWithLab, startHeldPatch } from './helpers/held-patch-run.ts'
import { startScriptedPatchLab } from './helpers/scripted-patch-lab.ts'

const verdicts = (store: Store) => store.db.select().from(retestRuns).all()

/** Resolves once nothing works on the row, or will. */
function atRest(store: Store, runId: string, id: string): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>()
  const look = () => {
    if (!['queued', 'running'].includes(store.worker(id).status)) resolve()
  }
  store.onRunEvent(runId, look)
  look()
  return promise
}

/** What a crash right now leaves on disk, opened by the next Kovo: the store recovers itself when it opens. */
async function afterCrash(t: TestContext, directory: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-crashed-'))
  const data = join(root, 'data')
  cpSync(directory, data, { recursive: true })
  const store = new Store(data)
  // The next process knows no lab; the target itself still answers.
  const lab = await startScriptedPatchLab(t, { files: {} })
  const execution = new Execution(store, { labRunner: lab.runner })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(root, { recursive: true, force: true })
  })
  return { store, execution }
}

test('a patch trial cut off by a pause is canceled, and a resume runs no Verify Fix for it', async t => {
  const ctx = await patchRunWithLab(t, { status: 'running', phase: 'investigation' })
  const { store, execution, model, runId } = ctx
  store.updateRun(runId, { phase0CompletedAt: Date.now() }) // the run has a finding: its mapping is over
  const { outcome, retestId } = await startHeldPatch(ctx)

  store.command({ requestId: randomUUID(), runId, action: 'pause' })
  execution.wake()
  model.release()
  await outcome
  assert.equal(execution.active.size, 0, 'the trial is over')
  assert.deepEqual(verdicts(store), [])

  store.command({ requestId: randomUUID(), runId, action: 'resume' })
  execution.wake()
  await atRest(store, runId, retestId)
  assert.deepEqual(
    verdicts(store).map(v => v.verdict),
    [],
    'nobody asked for a Verify Fix',
  )
  assert.equal(store.worker(retestId).status, 'canceled')
})

test('a patch trial cut off by a crash is canceled, and the next start runs no Verify Fix for it', async t => {
  const ctx = await patchRunWithLab(t, { status: 'complete', phase: 'complete' })
  const { retestId } = await startHeldPatch(ctx)
  const { store, execution } = await afterCrash(t, ctx.store.directory)
  execution.wake()
  await atRest(store, ctx.runId, retestId)
  assert.deepEqual(
    verdicts(store).map(v => v.verdict),
    [],
    'nobody asked for a Verify Fix',
  )
  assert.equal(store.worker(retestId).status, 'canceled')
})

test('normal: an undisturbed trial stores no verdict, and an asked-for Verify Fix survives a crash', async t => {
  const ctx = await patchRunWithLab(t, { status: 'complete', phase: 'complete' })
  const { outcome, retestId } = await startHeldPatch(ctx)
  ctx.model.release()
  assert.equal((await outcome).error, null)
  assert.equal(ctx.store.worker(retestId).status, 'complete')
  assert.deepEqual(verdicts(ctx.store), [])

  const { runId, findingId } = ctx
  ctx.store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
  const asked = ctx.store.workerList(runId).find(w => w.title.startsWith('Verify Fix'))!
  const { store, execution } = await afterCrash(t, ctx.store.directory)
  execution.wake()
  await atRest(store, runId, asked.id)
  assert.equal(store.worker(asked.id).status, 'complete')
  assert.equal(verdicts(store).length, 1)
})
