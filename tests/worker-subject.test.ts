/** What a worker works on: the file handed to it names a plan step, a finding or a stored proof, whichever it is. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import type { WorkerPhase } from '../src/domain.ts'
import { workerSubjectOf, type WorkerSubject } from '../src/shared/worker-subject.ts'
import { patchRunWithLab, startHeldPatch } from './helpers/held-patch-run.ts'

const confirmedRun = (t: TestContext) =>
  patchRunWithLab(t, { status: 'complete', phase: 'complete' })
type Ctx = Awaited<ReturnType<typeof confirmedRun>>

/** The lines of a worker's handed-over file that name its subject. */
function subjectLines({ store, runId }: Ctx, workerId: string): string[] {
  const file = store
    .runDetail(runId)
    .evidence.find(e => e.assignmentId === workerId && e.kind === 'handoff')
  assert.ok(file, 'the worker has a handed-over file')
  return store.artifact(runId, file.id).content.split('\n').filter(line => /^(Chain step|Finding|Stored proof): /.test(line))
}

test('the handed-over file of a Verify Fix and of a patch trial names the finding, not a plan step', async t => {
  const ctx = await confirmedRun(t)
  const { store, runId, findingId, model } = ctx
  store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
  const retest = store.workerList(runId).find(w => w.phase === 'retest')
  assert.ok(retest)
  assert.deepEqual(subjectLines(ctx, retest.id), [`Finding: ${findingId}`])

  const { outcome, retestId } = await startHeldPatch(ctx)
  assert.deepEqual(subjectLines(ctx, retestId), [`Finding: ${findingId}`])
  model.release()
  await outcome
})

test('the handed-over file of a planned worker names its plan step, and of a worker without a subject nothing', async t => {
  const ctx = await confirmedRun(t)
  const { store, runId, asset } = ctx
  const made = (phase: WorkerPhase, stepId: string | null) =>
    subjectLines(ctx, store.makeWorker(store.run(runId), phase, asset, 'W', 'W', { stepId }).id)
  assert.deepEqual(made('investigation', 'step-1'), ['Chain step: step-1'])
  assert.deepEqual(made('verification', null), [])
})

test('the phase of a worker decides what its stored id is, and no id means no subject', () => {
  const stepId = 'id-1'
  const expected: Record<WorkerPhase, WorkerSubject> = {
    discovery: { kind: 'plan_step', stepId },
    threat_model: { kind: 'plan_step', stepId },
    investigation: { kind: 'plan_step', stepId },
    verification: { kind: 'stored_proof', replaySpecId: stepId },
    retest: { kind: 'finding', findingId: stepId },
    patch_trial: { kind: 'finding', findingId: stepId },
  }
  for (const phase of Object.keys(expected) as WorkerPhase[]) {
    assert.deepEqual(workerSubjectOf({ phase, stepId }), expected[phase])
    assert.deepEqual(workerSubjectOf({ phase, stepId: null }), { kind: 'none' })
  }
})
