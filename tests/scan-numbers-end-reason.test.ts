/** The reason a scan gives for its end is the first one: stopping its workers never overwrites it. */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { isErr } from '../src/server/core/fx/result.ts'
import { scanOf } from './helpers/scan-numbers.ts'

/**
 * The run uses up its request budget while workers still ask the model. Kovo then pauses the run and ends its work; returns
 * the reason that the scan gives for its end. `isQueued`: one of the workers still waits for money to ask with.
 */
async function endedAtBudget(t: TestContext, isQueued: boolean) {
  const limits = { budgetUsd: 0.3, firstEventTimeoutMs: 10_000 }
  const { asked, store, run, assignmentId, seam, stop, turn } = await scanOf(t, ['silent'], limits)
  const asking = [turn('first')]
  while (asked.length === 0) await new Promise(r => setTimeout(r, 5))
  if (isQueued) asking.push(turn('second'))
  await new Promise(r => setTimeout(r, 50))
  assert.equal(asked.length, 1, 'the budget pays for one call at a time')
  store.updateRun(run.id, { budgetRequests: 1 })
  store.chargeRequest(run.id, assignmentId)
  assert.ok(isErr(await turn('third')), 'no turn starts any more')
  assert.equal(store.run(run.id).status, 'budget_paused')
  assert.equal(seam.getMetrics().terminationReason, 'budget_exhausted')
  stop.abort(new Error('the run is paused'))
  for (const end of await Promise.all(asking)) assert.ok(isErr(end))
  return seam.getMetrics().terminationReason
}

test('a scan that reached its budget says so, also when a worker still waited to ask the model', async t => {
  assert.equal(await endedAtBudget(t, true), 'budget_exhausted')
})

test('works: a scan that reached its budget says so when every worker had asked', async t => {
  assert.equal(await endedAtBudget(t, false), 'budget_exhausted')
})
