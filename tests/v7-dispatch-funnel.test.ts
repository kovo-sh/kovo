/**
 * A step never waits on another step, so no dependency can strand one: it waits for the model from the moment it is stored,
 * whatever became of the steps it names. Without network or Docker.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { OnStep } from '../src/server/storage/step-machine.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const origin = 'https://app.localhost'

async function planRun(t: TestContext) {
  const { storage } = makeStore(t, 'kovo-v7-dispatch-funnel-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [origin], tier: 2 })
  const asset = run.candidates.find(c => run.approved.includes(c.id))!
  const addStep = (index: number, dependsOnStepIds: string[] = []) =>
    storage.addChainStep(run, {
      title: `Investigate class ${index} on the object API`,
      hypothesis: 'Probe the named route for a cross-persona differential.',
      category: 'broken-access-control',
      targetAssetIds: [asset.id],
      sourceOrigins: [origin],
      dependsOnStepIds,
    }).id
  const statuses = () =>
    new Map(storage.listChainSteps(runId, run.goalRevision).map(step => [step.id, step.status]))
  return { storage, addStep, statuses }
}

test('a step citing an unknown parent step is not stranded', async t => {
  const { addStep, statuses } = await planRun(t)
  const id = addStep(1, ['step-missing'])
  assert.equal(statuses().get(id), 'ready')
})

test('neither a canceled nor an answered parent strands its child', async t => {
  const { storage, addStep, statuses } = await planRun(t)
  const [canceled, answered] = [addStep(1), addStep(2)]
  const children = [addStep(3, [canceled]), addStep(4, [answered])]
  assert.ok(storage.sendStep(canceled, OnStep.Cancel()).ok)
  assert.ok(storage.sendStep(answered, OnStep.Answer()).ok)
  children.push(addStep(5, [canceled]), addStep(6, [answered]))
  for (const child of children) assert.equal(statuses().get(child), 'ready')
  assert.deepEqual(
    [canceled, answered].map(id => statuses().get(id)),
    ['canceled', 'complete'],
  )
})

test('all-ready queue has no dependency loss', async t => {
  const { addStep, statuses } = await planRun(t)
  const ids = [addStep(1), addStep(2), addStep(3)]
  assert.deepEqual(
    ids.map(id => statuses().get(id)),
    ['ready', 'ready', 'ready'],
  )
})
