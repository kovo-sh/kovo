/**
 * Arena fairness over the host's typed `runCell` stop (`RunCellStopReason`): the classification is an exhaustive
 * switch, so a deadline stop (`timed_out`) and a host signal (`aborted`) never score `PREMATURE_NON_BUDGET_STOP`,
 * whether recorded directly or attested through an engine `*.stop.<reason>` counter.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RunCellStopReason } from '../src/server/app/run-cell.ts'
import {
  type CellStopAccounting,
  isBudgetOrClockStop,
  isPrematureNonBudgetStop,
  runCellStopFairnessClass,
  stopReasonFromCounters,
  type StopFairnessClass,
} from '../scripts/lib/arena-fairness.ts'

const EXPECTED: Readonly<Record<RunCellStopReason, StopFairnessClass>> = {
  completed: 'non_budget',
  budget_exhausted: 'budget_or_clock',
  timed_out: 'budget_or_clock',
  aborted: 'signal',
  engine_error: 'non_budget',
}

/** A cell that stopped with most of its budget unspent and nothing confirmed (the premature-stop shape). */
const earlyCell = (stopReason: string): CellStopAccounting => ({
  engineId: 'engine-a',
  target: 'app-a',
  stopReason,
  spendUsd: 0.1,
  budgetUsd: 5,
  confirmedCount: 0,
})

describe('arena fairness: RunCellStopReason classification', () => {
  it('classifies every RunCellStopReason exhaustively', () => {
    for (const [reason, cls] of Object.entries(EXPECTED) as [
      RunCellStopReason,
      StopFairnessClass,
    ][])
      assert.equal(runCellStopFairnessClass(reason), cls, reason)
  })

  it('timed_out and aborted early stops are NOT premature', () => {
    for (const reason of ['timed_out', 'aborted'])
      assert.equal(isPrematureNonBudgetStop(earlyCell(reason)), false, reason)
    assert.equal(isBudgetOrClockStop('timed_out'), true)
    assert.equal(isBudgetOrClockStop('aborted'), false)
  })

  it('completed and engine_error early stops stay premature', () => {
    for (const reason of ['completed', 'engine_error'])
      assert.equal(isPrematureNonBudgetStop(earlyCell(reason)), true, reason)
  })

  it('the authoritative timed_out engine counter wins over subordinate stops and is never premature', () => {
    const reason = stopReasonFromCounters({
      'coding_swarm.stop.timed_out': 1,
      'root.stop.run_end': 1,
    })
    assert.equal(reason, 'timed_out')
    assert.equal(isPrematureNonBudgetStop(earlyCell(reason)), false)
  })

  it('an unknown runtime reason fails loudly instead of defaulting', () => {
    assert.throws(
      () => runCellStopFairnessClass('surprise' as RunCellStopReason),
      /unhandled RunCellStopReason/,
    )
  })
})
