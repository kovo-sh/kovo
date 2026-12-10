// Class-level guard: deterministic pre-investigator stages can never exhaust a run's `budgetRequests` before the
// agentic investigator takes a turn (the registered prepass ceiling reserves the agent's share).
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  PREPASS_REQUEST_CEILING_STOP_REASON,
  resolvePrepassRequestCeiling,
  withPrepassRequestCeiling,
} from '../src/server/run-safety-budgets.ts'

const RUN_BUDGET = 800

test('prepass ceiling: half of budgetRequests, the rest always reserved; unlimited budgets have no ceiling', () => {
  assert.deepEqual(resolvePrepassRequestCeiling({ runBudgetRequests: RUN_BUDGET }), {
    ceiling: 400,
    runBudgetRequests: RUN_BUDGET,
    share: 0.5,
    reservedForAgent: 400,
  })
  assert.equal(resolvePrepassRequestCeiling({ runBudgetRequests: 0 }), null)
  assert.equal(resolvePrepassRequestCeiling({ runBudgetRequests: undefined }), null)
  assert.equal(resolvePrepassRequestCeiling({ runBudgetRequests: Number.NaN }), null)
})

test('withPrepassRequestCeiling: host stop wins, trips once at the ceiling with ONE structured event, spreadable when inert', () => {
  let spent = 399
  let hostStop: string | null = null
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const { shouldStop } = withPrepassRequestCeiling({
    stage: 'matrix_sweep',
    runBudgetRequests: RUN_BUDGET,
    spentRequests: () => spent,
    shouldStop: () => hostStop,
    onEvent: (kind, _m, detail) => events.push({ kind, detail }),
  })
  assert.ok(shouldStop)
  assert.equal(shouldStop(), null)
  spent = 400
  assert.equal(shouldStop(), PREPASS_REQUEST_CEILING_STOP_REASON)
  assert.equal(shouldStop(), PREPASS_REQUEST_CEILING_STOP_REASON)
  assert.equal(events.length, 1)
  assert.equal(events[0]!.kind, 'run.prepass_request_ceiling')
  assert.deepEqual(events[0]!.detail, {
    stage: 'matrix_sweep',
    spentRequests: 400,
    ceiling: 400,
    runBudgetRequests: RUN_BUDGET,
    share: 0.5,
    reservedForAgent: 400,
  })
  hostStop = 'budget_exhausted'
  assert.equal(shouldStop(), 'budget_exhausted')
  assert.deepEqual(withPrepassRequestCeiling({ stage: 'x' }), {})
  const upstream = (): string | null => null
  assert.equal(withPrepassRequestCeiling({ stage: 'x', shouldStop: upstream }).shouldStop, upstream)
})
