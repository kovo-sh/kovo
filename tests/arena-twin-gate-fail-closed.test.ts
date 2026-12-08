import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  arenaExitCode,
  buildScoreRows,
  failedCellResult,
  formatArenaScorecard,
  type ArenaCellOutcome,
} from '../scripts/lib/arena-scoring.ts'

const cell = (
  engineId: string,
  target: string,
  confirmedCount: number,
  spendUsd = 1,
): ArenaCellOutcome => ({
  engineId,
  target,
  confirmedCount,
  nonAuthzConfirmedCount: 0,
  confirmedByOracle: {},
  distinct2xxOps: 3,
  twoXxRate: 0.5,
  turnsUsed: 2,
  spendUsd,
  elapsedSec: 5,
})

describe('arena clean-twin gate fails closed on failed or skipped cells', () => {
  it('disqualifies an engine whose clean-twin cell crashed, even with the most confirmations', () => {
    const rows = buildScoreRows(
      [
        cell('steady', 'app1', 2),
        cell('steady', 'app1-twin', 0),
        cell('crashy', 'app1', 5),
        failedCellResult({ engineId: 'crashy', target: 'app1-twin' }, 3, 0.75),
      ],
      ['app1-twin'],
    )
    const crashy = rows.find(r => r.engineId === 'crashy')!
    assert.equal(crashy.twinFp, 0)
    assert.equal(crashy.twinFailedCells, 1)
    assert.equal(crashy.failedCells, 1)
    assert.equal(
      crashy.spendUsd,
      1.75,
      'measured spend of the failed cell is preserved, not zeroed',
    )
    const out = formatArenaScorecard(rows)
    assert.match(out, /\| crashy \| 5 \| 0 \| DISQUALIFIED \(twin_cell_failed\) \|/)
    assert.match(out, /disqualified \(clean-twin cell failed or skipped\): crashy/)
    assert.match(out, /winner: steady \(0 twin FP\)/)
    assert.equal(arenaExitCode(rows), 1)
  })

  it('a skipped (preflight-failed) engine on twin + app never wins and fails the race exit code', () => {
    const rows = buildScoreRows(
      [
        failedCellResult({ engineId: 'skipped', target: 'app1' }, 0),
        failedCellResult({ engineId: 'skipped', target: 'app1-twin' }, 0),
      ],
      ['app1-twin'],
    )
    assert.match(
      formatArenaScorecard(rows),
      /winner: none \(no engine cleared the clean-twin gate\)/,
    )
    assert.equal(arenaExitCode(rows), 1)
  })

  it('a failed app cell loses the spend tie-break to an engine with no failed cells', () => {
    const rows = buildScoreRows(
      [
        cell('cheap-but-failed', 'app1', 1, 0.1),
        failedCellResult({ engineId: 'cheap-but-failed', target: 'app2' }, 1),
        cell('cheap-but-failed', 'app1-twin', 0, 0.1),
        cell('complete', 'app1', 1, 2),
        cell('complete', 'app2', 0, 2),
        cell('complete', 'app1-twin', 0, 2),
      ],
      ['app1-twin'],
    )
    assert.match(formatArenaScorecard(rows), /winner: complete \(0 twin FP\)/)
    assert.equal(arenaExitCode(rows), 0)
  })

  it('all twin cells ran clean => exit 0', () => {
    const rows = buildScoreRows([cell('e', 'app1', 1), cell('e', 'app1-twin', 0)], ['app1-twin'])
    assert.equal(arenaExitCode(rows), 0)
    assert.equal(arenaExitCode([]), 1, 'an empty race clears no gate')
  })
})
