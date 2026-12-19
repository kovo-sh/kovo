/**
 * Dispatchable-step dependency contracts on the one live resolution path (`refreshReadyChainSteps`),
 * without network or Docker.
 *
 * Pins the dependency-sanitisation contract: a planner-emitted parent id that does not exist can
 * never be satisfied, so it must not strand a step as permanently `pending`. The scheduler-side
 * funnel predicates (`dispatchableReadySteps` / `permanentlyBlockedStepIds`) and the
 * `circuitBreakAction` export were retired by c87 W2-S1; the breaker policy now lives in
 * `execution-grants.ts`.
 *
 * All fixtures are synthetic: no benchmark/app/route/seed literals.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { stepKillsDependents, type ChainStepStatus } from '../src/step-status.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const origin = 'https://app.example.invalid'

async function planRun(t: TestContext): Promise<{
  storage: Store
  runId: string
  goalRevision: number
  addStep: (index: number, status: ChainStepStatus, dependsOnStepIds?: string[]) => string
}> {
  const { storage } = makeStore(t, 'kovo-v7-dispatch-funnel-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [origin], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const addStep = (index: number, status: ChainStepStatus, dependsOnStepIds: string[] = []) => {
    const step = storage.addChainStep(run, {
      title: `Investigate class ${index} on the object API`,
      hypothesis: 'Probe the named route for a cross-persona differential.',
      category: 'broken-access-control',
      targetAssetIds: [asset.id],
      sourceOrigins: [origin],
    })
    storage.client
      .prepare('update chain_steps set status = ?, depends_on_step_ids = ? where id = ?')
      .run(status, JSON.stringify(dependsOnStepIds), step.id)
    return step.id
  }
  return { storage, runId, goalRevision: run.goalRevision, addStep }
}

function statusesAfterRefresh(
  storage: Store,
  runId: string,
  goalRevision: number,
): Map<string, string> {
  storage.refreshReadyChainSteps(runId, goalRevision)
  return new Map(storage.listChainSteps(runId, goalRevision).map(step => [step.id, step.status]))
}

// ============================================================================
// Dependency sanitisation — unknown ids cannot strand a plan
// ============================================================================

test('a pending step citing an unknown parent step is blocked, never left pending', async t => {
  const { storage, runId, goalRevision, addStep } = await planRun(t)
  const stranded = addStep(1, 'pending', ['step-missing'])
  const statuses = statusesAfterRefresh(storage, runId, goalRevision)
  assert.equal(statuses.get(stranded), 'blocked')
})

test('a canceled parent resolves its child terminal; a completed parent promotes it', async t => {
  const { storage, runId, goalRevision, addStep } = await planRun(t)
  const canceledParent = addStep(1, 'canceled')
  const orphan = addStep(2, 'pending', [canceledParent])
  const doneParent = addStep(3, 'complete')
  const promoted = addStep(4, 'pending', [doneParent])
  const statuses = statusesAfterRefresh(storage, runId, goalRevision)
  assert.equal(
    statuses.get(orphan),
    stepKillsDependents('canceled') ? 'tainted' : 'blocked',
    'a canceled parent must never strand its child pending',
  )
  assert.equal(statuses.get(promoted), 'ready')
})

test('all-ready queue has no dependency loss', async t => {
  const { storage, runId, goalRevision, addStep } = await planRun(t)
  const ids = [addStep(1, 'ready'), addStep(2, 'ready'), addStep(3, 'ready')]
  const statuses = statusesAfterRefresh(storage, runId, goalRevision)
  assert.deepEqual(
    ids.map(id => statuses.get(id)),
    ['ready', 'ready', 'ready'],
  )
})
