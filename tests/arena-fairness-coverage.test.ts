import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  COVERAGE_SUMMARY_VERIFIED_COUNTER,
  formatPrematureStop,
  isPrematureNonBudgetStop,
  verifyHostCoverageSummary,
  type CellStopAccounting,
  type HostCoverageSummary,
} from '../scripts/lib/arena-fairness.ts'
import {
  arenaExitCode,
  buildScoreRows,
  evaluateArenaFairness,
  formatArenaScorecard,
  type ArenaCellOutcome,
} from '../scripts/lib/arena-scoring.ts'

const BUDGET = 2

const stop = (over: Partial<CellStopAccounting>): CellStopAccounting => ({
  engineId: 'eng',
  target: 'app',
  stopReason: 'coverage_converged',
  spendUsd: 0.4,
  budgetUsd: BUDGET,
  confirmedCount: 0,
  ...over,
})

const whiteBox = (over: Partial<HostCoverageSummary> = {}): HostCoverageSummary => ({
  mode: 'white_box',
  tier0Total: 4,
  tier0Open: 0,
  openAtStop: 0,
  uninspectedCriticalFrontier: 0,
  ...over,
})

const blackBox = (covered: number, total: number): HostCoverageSummary => ({
  mode: 'black_box',
  tier0Total: 2,
  tier0Open: 0,
  openAtStop: 0,
  gtC: { covered, total },
})

const cell = (
  engineId: string,
  target: string,
  confirmedCount: number,
  extra: Partial<ArenaCellOutcome> = {},
): ArenaCellOutcome => ({
  engineId,
  target,
  confirmedCount,
  nonAuthzConfirmedCount: 0,
  confirmedByOracle: {},
  distinct2xxOps: 2,
  twoXxRate: 0.5,
  turnsUsed: 3,
  spendUsd: BUDGET,
  elapsedSec: 10,
  stopReason: 'usd_budget',
  budgetUsd: BUDGET,
  ...extra,
})

describe('host coverage summary verifier (one-finding early-stop loophole)', () => {
  it('confirming one bug at $0.16 / $2.00 with open tier-0 work is PREMATURE_NON_BUDGET_STOP', () => {
    const c = stop({
      stopReason: 'done',
      spendUsd: 0.16,
      confirmedCount: 1,
      coverageSummary: whiteBox({ tier0Open: 3, openAtStop: 5 }),
    })
    assert.equal(verifyHostCoverageSummary(c), 'premature')
    assert.equal(isPrematureNonBudgetStop(c), true)
    assert.match(formatPrematureStop(c), /"tier0Open":3/)
  })

  it('a claimed convergence with open work at stop is still premature, even with confirmations', () => {
    for (const s of [whiteBox({ tier0Open: 1 }), whiteBox({ openAtStop: 2 })]) {
      const c = stop({ spendUsd: 0.16, confirmedCount: 1, coverageSummary: s })
      assert.equal(isPrematureNonBudgetStop(c), true)
    }
  })

  it('white-box convergence requires an inspected critical frontier', () => {
    const c = stop({ coverageSummary: whiteBox({ uninspectedCriticalFrontier: 1 }) })
    assert.equal(verifyHostCoverageSummary(c), 'premature')
  })

  it('black-box convergence requires saturated ground-truth coverage', () => {
    assert.equal(verifyHostCoverageSummary(stop({ coverageSummary: blackBox(5, 6) })), 'premature')
    assert.equal(verifyHostCoverageSummary(stop({ coverageSummary: blackBox(0, 0) })), 'premature')
    assert.equal(verifyHostCoverageSummary(stop({ coverageSummary: blackBox(6, 6) })), 'earned')
  })

  it('a clean twin earns early completion: 0 confirmed at $0.40 / $2.00, converged, nothing open', () => {
    const c = stop({ coverageSummary: whiteBox() })
    assert.equal(verifyHostCoverageSummary(c), 'earned')
    assert.equal(isPrematureNonBudgetStop(c), false)
  })

  it('budget/clock stops and fully spent budgets are never early', () => {
    const open = whiteBox({ tier0Open: 2 })
    assert.equal(
      verifyHostCoverageSummary(stop({ stopReason: 'usd_budget', coverageSummary: open })),
      'not_early',
    )
    assert.equal(
      verifyHostCoverageSummary(stop({ spendUsd: BUDGET, coverageSummary: open })),
      'not_early',
    )
  })

  it('an absent summary never earns an early stop, confirmations or not', () => {
    assert.equal(verifyHostCoverageSummary(stop({ stopReason: 'done' })), 'absent')
    assert.equal(isPrematureNonBudgetStop(stop({ stopReason: 'done', confirmedCount: 1 })), true)
    assert.equal(isPrematureNonBudgetStop(stop({ stopReason: 'done', confirmedCount: 0 })), true)
    // Even a claimed convergence is unearned without the host summary that would prove it.
    assert.equal(isPrematureNonBudgetStop(stop({ confirmedCount: 3 })), true)
    assert.match(formatPrematureStop(stop({ stopReason: 'done' })), /"coverageSummary":"absent"/)
    // Budget / clock / signal stops and fully spent budgets stay fair without a summary.
    for (const s of ['usd_budget', 'wall_clock', 'signal'])
      assert.equal(isPrematureNonBudgetStop(stop({ stopReason: s, confirmedCount: 1 })), false)
    assert.equal(isPrematureNonBudgetStop(stop({ stopReason: 'done', spendUsd: BUDGET })), false)
  })
})

describe('arena race fairness with host coverage summaries', () => {
  it('flags the one-finding loophole across the race and counts verified summaries', () => {
    const results = [
      cell('lazy', 'app', 1, {
        stopReason: 'done',
        spendUsd: 0.16,
        coverageSummary: whiteBox({ tier0Open: 3, openAtStop: 3 }),
      }),
      cell('lazy', 'twin', 0, {
        stopReason: 'coverage_converged',
        spendUsd: 0.4,
        coverageSummary: whiteBox(),
      }),
    ]
    const fairness = evaluateArenaFairness(results, ['twin'])
    assert.deepEqual(fairness.codes, ['PREMATURE_NON_BUDGET_STOP'])
    assert.equal(fairness.prematureStops.length, 1)
    assert.equal(fairness.counters[COVERAGE_SUMMARY_VERIFIED_COUNTER], 2)
    const rows = buildScoreRows(results, ['twin'])
    const out = formatArenaScorecard(rows, fairness)
    assert.match(out, /INCONCLUSIVE \(FAIRNESS_VIOLATION: PREMATURE_NON_BUDGET_STOP\)/)
    assert.match(out, /fairness\.coverage_summary_verified=2/)
    assert.equal(arenaExitCode(rows, fairness), 1)
  })

  it('an earned clean-twin convergence leaves the race fair (zero violations)', () => {
    const results = [
      cell('eng', 'app', 2),
      cell('eng', 'twin', 0, {
        stopReason: 'coverage_converged',
        spendUsd: 0.4,
        coverageSummary: whiteBox(),
      }),
    ]
    const fairness = evaluateArenaFairness(results, ['twin'])
    assert.deepEqual(fairness.codes, [])
    assert.deepEqual(fairness.prematureStops, [])
    const rows = buildScoreRows(results, ['twin'])
    assert.match(formatArenaScorecard(rows, fairness), /WINNER: eng/)
    assert.equal(arenaExitCode(rows, fairness), 0)
  })
})

describe('scorecard coverage columns', () => {
  it('renders TIER0%, CONVERGED, and GT_C from host summaries', () => {
    const rows = buildScoreRows(
      [
        cell('eng', 'app', 1, {
          coverageSummary: { ...blackBox(3, 4), tier0Total: 4, tier0Open: 1 },
        }),
        cell('eng', 'twin', 0, {
          stopReason: 'coverage_converged',
          spendUsd: 0.4,
          coverageSummary: blackBox(2, 2),
        }),
      ],
      ['twin'],
    )
    const out = formatArenaScorecard(rows)
    assert.match(out, /\| BUDGET_UTIL \| TIER0% \| CONVERGED \| GT_C \|/)
    // tier-0: 6 total, 1 open -> 83.3%; converged: twin only (1/2); gtC: 5/6.
    assert.match(out, /\| 83\.3% \| 1\/2 \| 5\/6 \|/)
  })

  it('renders — for every coverage column on legacy runs', () => {
    const out = formatArenaScorecard(
      buildScoreRows([cell('eng', 'app', 1), cell('eng', 'twin', 0)], ['twin']),
    )
    assert.match(out, /\| — \| — \| — \|\n/)
  })
})
