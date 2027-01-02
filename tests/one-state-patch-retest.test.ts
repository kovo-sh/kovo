/**
 * Rung 1 (<5s, `$0`, loopback only): what the retest of a proposed patch gives back, for every point at which its set-up can
 * stop and for both ends of the patch itself. Real `Execution`, `Store` and `LabRunner`; the stored rows cause the faults.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { approvedOriginsSet } from '../src/server/orchestration/execution-grants.ts'
import { GATE6_SETUP_FAILED_EVENT } from '../src/server/orchestration/execution-patch-workflow-guards.ts'
import {
  runExecutionPatchWorkflow,
  type PatchWorkflowHost,
} from '../src/server/orchestration/execution-patch-workflow.ts'
import { replaySpecs } from '../src/server/storage/schema.ts'
import { patchRunWithLab } from './helpers/held-patch-run.ts'
import { placeWorker } from './helpers/place-worker.ts'

type Ctx = Awaited<ReturnType<typeof patchRunWithLab>>
const labRun = (t: TestContext) => patchRunWithLab(t, { status: 'complete', phase: 'complete' })
/** A run that has ended cannot be stopped, so here the patch is asked for while the run is still at work. */
const runAtWork = (t: TestContext) =>
  patchRunWithLab(t, { status: 'running', phase: 'investigation' })
const retestsOf = ({ store, runId }: Ctx) =>
  store.workerList(runId).filter(w => w.phase === 'patch_trial')
const setupFailures = ({ store, runId }: Ctx) =>
  store.eventsAfter(runId, 0).filter(e => e.kind === GATE6_SETUP_FAILED_EVENT)

/** Ask for the patch on the real parts and return once its author waits on the model, or the workflow is over. */
async function start(ctx: Ctx, refuseGrant = false) {
  const { execution, model, store, runId, findingId } = ctx
  /** What the disposal of the retest's session clones finds. */
  const clones: { status: string; listed: boolean }[] = []
  const host: PatchWorkflowHost = {
    storage: store,
    broker: execution['broker'],
    backend: execution.backend,
    labRunner: execution.labRunner,
    claimRegistry: execution.claimRegistry,
    active: execution.active,
    projectReposMount: id => execution.projectReposMount(id),
    getLabTargetHandle: id => execution.getLabTargetHandle(id),
    approvedOriginsSet,
    buildGrant: (...args) => {
      if (refuseGrant) throw new Error('no grant for this job')
      return execution['buildGrant'](...args)
    },
    disposeWorkerSessionClones: id =>
      void clones.push({ status: store.worker(id).status, listed: execution.active.has(id) }),
    safeEvent: (...args) => execution.safeEvent(...args),
  }
  const caller = new AbortController()
  const settled = Promise.allSettled([
    runExecutionPatchWorkflow(host, runId, findingId, undefined, caller.signal),
  ])
  await Promise.race([model.asked, settled])
  const finish = async (end: 'made' | 'aborted') => {
    if (end === 'aborted') caller.abort(new Error('caller left'))
    model.release()
    const [result] = await settled
    assert.equal(result.status, end === 'made' ? 'fulfilled' : 'rejected', JSON.stringify(result))
    return result.status === 'fulfilled' ? result.value : null
  }
  return { clones, finish }
}

/** Each point the set-up can stop at: how it is made to, why it says it stopped, and the row it leaves. */
const STOPS = [
  {
    at: 'before anything was taken',
    arrange: ({ store, runId }: Ctx) =>
      void store.db.delete(replaySpecs).where(eq(replaySpecs.runId, runId)).run(),
    ...{ reason: /^Replay spec not found\.$/, row: null, refuseGrant: false, clones: [] },
  },
  {
    at: 'with the assignment queued',
    // Somebody else takes the row before it is claimed.
    arrange: ({ store }: Ctx) => {
      const make = store.makeWorker.bind(store)
      store.makeWorker = (...args) => placeWorker(store, make(...args).id, { status: 'running' })
    },
    ...{ reason: /^could not claim retest assignment /, row: 'canceled', refuseGrant: false },
    clones: [],
  },
  {
    at: 'with the assignment claimed',
    arrange: () => undefined,
    ...{ reason: /^no grant for this job$/, row: 'failed', refuseGrant: true },
    clones: [{ status: 'failed', listed: false }],
  },
] as const

for (const { at, arrange, reason, row, refuseGrant, clones } of STOPS)
  for (const end of ['made', 'aborted'] as const)
    test(`set-up stops ${at}, patch ${end}: everything is given back`, async t => {
      const ctx = await labRun(t)
      arrange(ctx)
      const workflow = await start(ctx, refuseGrant)

      // All of it is given back before the author is asked.
      const [failure, ...more] = setupFailures(ctx)
      assert.equal(more.length, 0)
      const { error, assignmentId } = failure!.detail as { error: string; assignmentId: unknown }
      assert.match(error, reason)
      const left = () => retestsOf(ctx).map(w => [w.id, w.status, w.outcome])
      const outcome = `Patch Gate 6 setup failed: ${error}`
      const expected = row === null ? [] : [[assignmentId, row, outcome]]
      assert.deepEqual(left(), expected)
      if (row === null) assert.equal(assignmentId, null)
      assert.equal(ctx.execution.active.size, 0)
      assert.deepEqual(workflow.clones, clones)

      const patch = await workflow.finish(end)
      if (patch) {
        assert.equal(patch.status, 'withheld')
        assert.equal(patch.dynamicRetestVerdict, 'skipped')
        assert.ok(patch.reviewNotes.startsWith(`Gate 6 setup failed (withheld): ${error}\n`))
      }
      assert.deepEqual(left(), expected, 'the end of the patch changes nothing any more')
      assert.deepEqual(workflow.clones, clones)
    })

test('a spec with an origin nobody approved is no failure: no retest, and the patch stands', async t => {
  const ctx = await labRun(t)
  const sourceOrigins = ['https://elsewhere.example']
  ctx.store.db.update(replaySpecs).set({ sourceOrigins }).run()
  const workflow = await start(ctx)
  const patch = await workflow.finish('made')
  assert.equal(patch?.status, 'approved')
  assert.doesNotMatch(patch.reviewNotes, /Gate 6 setup failed/)
  assert.deepEqual([retestsOf(ctx), setupFailures(ctx), workflow.clones], [[], [], []])
})

for (const stopped of [false, true])
  for (const end of ['made', 'aborted'] as const)
    test(`retest ready, ${stopped ? 'run stopped, then ' : ''}patch ${end}: the row says how it ended`, async t => {
      const ctx = await (stopped ? runAtWork(t) : labRun(t))
      const { execution, store, runId } = ctx
      const workflow = await start(ctx)
      const [retest] = retestsOf(ctx)
      assert.equal(retest?.status, 'running')
      if (stopped) {
        store.command({ requestId: randomUUID(), runId, action: 'stop' })
        assert.equal(store.worker(retest.id).status, 'canceled')
      }
      const before = store.worker(retest.id)
      await workflow.finish(end)
      const [status, outcome] = stopped
        ? [before.status, before.outcome]
        : end === 'made'
          ? ['complete', 'Patch Gate 6 retest finished.']
          : ['failed', 'Patch Gate 6 retest failed: patch generation threw.']
      const after = store.worker(retest.id)
      assert.deepEqual([after.status, after.outcome], [status, outcome])
      assert.deepEqual(workflow.clones, [{ status, listed: false }])
      assert.equal(execution.active.size, 0)
    })
