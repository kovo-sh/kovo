/**
 * P1 candidate 24 proof: a replay child that exits non-zero WITHOUT ledgering an outcome crashed before its review
 * ran (the range child's top-level catch exits 2 before runPostMergeReview writes any row; an uncaught throw or an
 * import failure exits 1). That is a transport fault, so its error row must stay auto-replayable
 * (INFRA_ERROR_CLASS true), never a `review_failed` outcome that leaves the auto-replay work list for good.
 * Clean twin: exit 0 without an outcome stays the replayable REPLAY_CHILD_NO_OUTCOME fault.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { INFRA_ERROR_CLASS } from '../scripts/lib/post-merge-review-auto-replay.mts'
import { noOutcomeError } from '../scripts/lib/post-merge-review-replay-child.mts'

const ID = `rv-${'a'.repeat(40)}-${'b'.repeat(40)}`

test('replay child exit 0 without an outcome stays auto-replayable (clean twin)', () => {
  const r = noOutcomeError(ID, { kind: 'exited', code: 0 })
  assert.equal(r.errorClass, 'transport_failed')
  assert.equal(INFRA_ERROR_CLASS[r.errorClass], true)
})

for (const code of [1, 2]) {
  test(`replay child crash exit ${code} without an outcome stays auto-replayable`, () => {
    const r = noOutcomeError(ID, { kind: 'exited', code })
    assert.equal(
      INFRA_ERROR_CLASS[r.errorClass],
      true,
      `exit ${code} with no ledgered outcome ledgered as ${r.errorClass}`,
    )
  })
}
