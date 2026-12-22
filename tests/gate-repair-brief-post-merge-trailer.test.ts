/**
 * The bounded gate-repair brief for a kernel post-merge fix branch must pass its own dispatch lint. It used to tell
 * the worker to keep a generic `Fixes:` trailer, so DJ_POST_MERGE_TRAILER_DRIFT rejected every orphan repair of a
 * `fix-p0-pmr-*` branch (dispatch_rejected:brief_lint, repair exhausted with no attempt).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { leaseBaselineFindings } from '../scripts/lib/design-jam-brief-gates.mts'
import { renderBoundedRepairBrief } from '../scripts/lib/kovo-dispatch-gate-repair.mts'

test('kernel post-merge repair brief carries no post-merge trailer drift', () => {
  const brief = renderBoundedRepairBrief({
    stream: 'fix-p0-pmr-e1a0033b3e12-w',
    branch: 'agents/fix-p0-pmr-e1a0033b3e12-w',
    lease: ['src/server/kernel/support/tenancy-sibling-write-slot.ts'],
    decision: {
      kind: 'auto_repair',
      maxRounds: 1,
      round: 1,
      failingTests: ['tests/kernel-k6-small-domain-sealer.test.ts'],
      typecheckErrors: [],
      requiresKernelReview: true,
      reason: 'bounded_unit_test_failure',
    },
  })
  assert.match(brief, /R3-05 kernel review/)
  assert.deepEqual(
    leaseBaselineFindings(brief, 'fix-p0-pmr-e1a0033b3e12-w').filter(
      f => f.id === 'DJ_POST_MERGE_TRAILER_DRIFT',
    ),
    [],
  )
})
