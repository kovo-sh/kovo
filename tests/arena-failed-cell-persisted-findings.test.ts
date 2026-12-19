/**
 * A failed arena cell keeps the confirmed findings its run already persisted. Forensic class: wave-3 cells whose root
 * coordinator died `root_failed` (the engine threw `SwarmRunFailedError`) after 1-2 findings were persisted as
 * confirmed in the cell's `kovo.sqlite` were scored through `failedCellResult` with a hard-coded 0. The host's
 * terminal `confirmedPersisted` survives the throw: the failed cell scores it through the same persisted-findings
 * basis as a completed / stopped cell. Unmeasured metrics still fail closed with no credit.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { LiveCellCounters } from '../src/server/app/run-cell.ts'
import { SwarmRunFailedError } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import { ArenaCellFailure, failedCellPersisted } from '../scripts/lib/arena-race-cell.ts'
import { buildScoreRows, failedCellResult } from '../scripts/lib/arena-scoring.ts'

const measured = (confirmedPersisted: number): LiveCellCounters['metrics'] => ({
  kind: 'measured',
  probesSent: 9,
  confirmedPersisted,
  costUsd: 0.4,
  tokens: 1_000,
  elapsedMs: 60_000,
  terminationReason: 'completed',
})

const appStep = { engineId: 'swarm', target: 'app1', role: 'app' as const, budgetUsd: 2 }
const twinStep = { engineId: 'swarm', target: 'app1-twin', role: 'twin' as const, budgetUsd: 2 }

/** The arena's failure path: the cell throws `ArenaCellFailure`, the race scores it via `failedCellResult`. */
function scoreFailedCell(
  step: typeof appStep | typeof twinStep,
  metrics: LiveCellCounters['metrics'] | null,
) {
  const rootFailed = new SwarmRunFailedError(
    [new Error('root_failed')],
    { kind: 'engine_failure' },
    'swarm',
  )
  const failure = new ArenaCellFailure(rootFailed, [], 0.4, failedCellPersisted(metrics, step))
  return failedCellResult(step, 61, failure.spendUsd, failure.persisted)
}

describe('failed arena cell keeps already-persisted confirmed findings', () => {
  it('a root_failed cell with 2 persisted confirmations scores 2, still flagged cellFailed', () => {
    const cell = scoreFailedCell(appStep, measured(2))
    assert.equal(cell.confirmedCount, 2, 'a crash never erases persisted findings to 0')
    assert.equal(cell.confirmationBasis, 'persisted_findings')
    assert.equal(cell.cellFailed, true)
    assert.equal(cell.stopReason, 'cell_failed')
    assert.equal(cell.spendUsd, 0.4)
    const [row] = buildScoreRows([cell])
    assert.equal(row?.confirmed, 2)
    assert.equal(row?.failedCells, 1)
  })

  it('persisted confirmations on a failed twin cell still count as TWIN_FP', () => {
    const [row] = buildScoreRows([scoreFailedCell(twinStep, measured(1))])
    assert.equal(row?.twinFp, 1)
    assert.equal(row?.twinFailedCells, 1)
  })

  it('unmeasured host metrics fail closed with no credit', () => {
    const unavailable = scoreFailedCell(appStep, {
      kind: 'unavailable',
      reason: 'run_cell_live_counters_unbound',
    })
    assert.equal(unavailable.confirmedCount, 0)
    assert.equal(unavailable.confirmationBasis, undefined)
    assert.equal(scoreFailedCell(appStep, null).confirmedCount, 0)
  })
})
