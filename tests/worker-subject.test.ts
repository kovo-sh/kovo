/** What a worker works on: the file handed to it names a plan step, a finding or a stored proof, whichever it is. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import type { WorkerPhase } from '../src/domain.ts'
import { claimAssignment } from '../src/server/assignment-claim.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { grantStateChangeApprover } from '../src/server/orchestration/execution-grants.ts'
import type { Assignment } from '../src/server/store.ts'
import { workerSubjectOf, type WorkerSubject } from '../src/shared/worker-subject.ts'
import { patchRunWithLab, startHeldPatch } from './helpers/held-patch-run.ts'
import { insertOldWorker } from './helpers/place-worker.ts'

const confirmedRun = (t: TestContext) =>
  patchRunWithLab(t, { status: 'complete', phase: 'complete' })
type Ctx = Awaited<ReturnType<typeof confirmedRun>>

/** The lines of a worker's handed-over file that name its subject. */
function subjectLines({ store, runId }: Ctx, workerId: string): string[] {
  const file = store
    .runDetail(runId)
    .evidence.find(e => e.assignmentId === workerId && e.kind === 'handoff')
  assert.ok(file, 'the worker has a handed-over file')
  return store
    .artifact(runId, file.id)
    .content.split('\n')
    .filter(line => /^(Chain step|Finding|Stored proof): /.test(line))
}

test('the handed-over file of a Verify Fix and of a patch trial names the finding, not a plan step', async t => {
  const ctx = await confirmedRun(t)
  const { store, runId, findingId, model } = ctx
  store.command({ requestId: randomUUID(), runId, action: 'retest_finding', findingId })
  const retest = store.workerList(runId).find(w => w.phase === 'retest')
  assert.ok(retest)
  assert.deepEqual(workerSubjectOf(retest), { kind: 'finding', findingId })
  assert.deepEqual(subjectLines(ctx, retest.id), [`Finding: ${findingId}`])

  const { outcome, retestId } = await startHeldPatch(ctx)
  assert.deepEqual(workerSubjectOf(store.worker(retestId)), { kind: 'finding', findingId })
  assert.deepEqual(subjectLines(ctx, retestId), [`Finding: ${findingId}`])
  model.release()
  await outcome
})

test('the handed-over file of a worker without a subject names none', async t => {
  const ctx = await confirmedRun(t)
  const { store, runId, asset } = ctx
  const { id } = store.makeWorker(store.run(runId), 'verification', asset, 'W', 'W')
  assert.deepEqual(subjectLines(ctx, id), [])
})

test('the audit of a local-lab approval names the finding of a fix check, and the plan step of a planned worker', async t => {
  const { store, execution, runId, asset, origin } = await confirmedRun(t)
  store.updateRun(runId, { capabilityTier: 3 })
  const run = store.run(runId)
  /** What the audit record says after this worker sent one approved state change. */
  const recorded = ({ id }: Assignment) => {
    const claim = claimAssignment(store, { runId, assignmentId: id, leaseKind: 'retest' })
    assert.ok(claim)
    using scope = new DisposableStack()
    scope.defer(() => void claim.release())
    const job = execution.active.admit(scope, claim, [origin], {
      controller: new AbortController(),
      holdsWorkerSlot: false,
    })
    const project = store.project(run.projectId)
    const approve = grantStateChangeApprover(execution, job, run, project, true, () => [])
    const verdict = approve(requireCanonicalOrigin(origin), 'DELETE', '/api/items/9', {
      hopCustody: 'isolated_prove',
    })
    assert.deepEqual(verdict, { kind: 'approved' })
    const audit = store.eventsAfter(runId, 0).filter(e => e.kind === 'approval.auto_approved')
    return audit.at(-1)?.detail.rationale
  }
  const during = 'Local-lab Tier-3 state change during'
  const planned = insertOldWorker(store, run, {
    ...{ phase: 'investigation', assetId: asset.id, stepId: 'step-1' },
    ...{ title: 'W', objective: 'W', sourceOrigins: [origin] },
  })
  assert.equal(recorded(planned), `${during} step "step-1"`)
  const unplanned = store.makeWorker(run, 'investigation', asset, 'W', 'W')
  assert.equal(recorded(unplanned), `${during} step "step"`)
  const subject = { kind: 'finding', findingId: 'f-1' } as const
  for (const phase of ['retest', 'patch_trial'] as const) {
    const check = store.makeWorker(run, phase, asset, 'W', 'W', { subject })
    assert.equal(recorded(check), `${during} the fix check of finding "f-1"`)
  }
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
