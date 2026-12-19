/**
 * Adaptive N growth under interleaved lanes (scripts/lib/merge-train-batch-size.mts). The normal lane settles into
 * `q.batchSize` against the ceiling recorded at claim time (`q.batchCeiling`); a critical claimant probing fewer solo
 * slots (1 slot -> ceiling 2) between the normal claim and its settle must not pin the normal lane's doubling at 2
 * (2026-12-16 consumer log: `BATCH_ADAPT outcome=passed_first_try adaptive=2->2` with ceiling=6 band=4-6).
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { MERGE_STATUS } from '../scripts/lib/merge-status.mts'
import {
  recordBatchOutcome,
  sizeReadyBatch,
  type SettledTicket,
} from '../scripts/lib/merge-train-batch-size.mts'

const NOW = Date.parse('2026-12-16T22:30:00.000Z')
const REST_SLOTS = 3 // ceiling 6
const CRITICAL_SLOTS = 1 // ceiling 2
const BAND = { min: 4, max: 6 }

type Queue = {
  entries: readonly SettledTicket[]
  batchSize?: unknown
  batchCeiling?: unknown
  batchBand?: unknown
}

const claimed = [
  { branch: 'agents/r-1', priority: 'normal', nonKernel: true },
  { branch: 'agents/r-2', priority: 'normal', nonKernel: true },
]
const rows = (status: string, tips: readonly string[]) =>
  claimed.map((c, i) => ({ branch: c.branch, status, sha: tips[i % tips.length] }))
const passed = rows(MERGE_STATUS.MERGED, ['tip-a'])
const failed = rows(MERGE_STATUS.GATE_FAILED, ['tip-a'])

/** One cycle: normal claim, an interleaved critical claim, then the normal batch settles with `result`. */
function cycle(
  qu: Queue,
  result: readonly { branch: string; status: string; sha: string }[],
): string | null {
  sizeReadyBatch(qu, REST_SLOTS, NOW, 'rest')
  const crit = sizeReadyBatch(qu, CRITICAL_SLOTS, NOW, 'critical')
  assert.equal(crit.ceiling, 2, 'the critical claimant still sizes against its own probe')
  return recordBatchOutcome(qu, claimed, result)
}

describe('adaptive batch growth with an interleaved critical lane', () => {
  test('first-try passes reach the band minimum within 2 cycles despite a 1-slot critical claimant', () => {
    const qu: Queue = { entries: [], batchSize: 2, batchBand: BAND }
    assert.equal(cycle(qu, passed), 'BATCH_ADAPT outcome=passed_first_try adaptive=2->4 lane=rest')
    assert.ok((qu.batchSize as number) >= BAND.min, 'band minimum reached')
    assert.equal(cycle(qu, passed), 'BATCH_ADAPT outcome=passed_first_try adaptive=4->6 lane=rest')
    assert.equal(
      cycle(qu, passed),
      'BATCH_ADAPT outcome=passed_first_try adaptive=6->6 lane=rest',
      'capped by the ceiling',
    )
    assert.equal(qu.batchCeiling, REST_SLOTS * 2, 'the sized lane owns the recorded ceiling')
  })

  test('one failure shrinks the adaptive size', () => {
    const qu: Queue = { entries: [], batchSize: 6, batchBand: BAND }
    assert.equal(cycle(qu, failed), 'BATCH_ADAPT outcome=split adaptive=6->3 lane=rest cause=gate')
  })

  test('a critical claim leaves the normal-lane ceiling unrecorded', () => {
    const qu: Queue = { entries: [] }
    sizeReadyBatch(qu, CRITICAL_SLOTS, NOW, 'critical')
    assert.equal(qu.batchCeiling, undefined, 'critical claims never record the normal-lane ceiling')
  })
})
