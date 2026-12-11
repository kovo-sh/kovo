// Class-level guard: deterministic pre-investigator stages (Phase-0) can never exhaust a run's `budgetRequests` before
// the agentic investigator takes a turn.
// Regression shape: org-in-a-box Layer 2 (250 un-deployed monolith `/api/mono/moduleNNN/:id` frames, budget 800).
import assert from 'node:assert/strict'
import test from 'node:test'
import { resolvePrepassRequestCeiling } from '../src/server/run-safety-budgets.ts'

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
