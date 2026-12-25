/**
 * Rung-1 (<5s, `$0`, no network) pins for two prove-diagnostic lattice seams:
 *   - a `guard_anchor_<reason>` stage a recorded round carries (its producer is deleted) is a lattice-registered
 *     `premise_gap`, never the unknown-code `refuted` fallback;
 *   - `intervening_share_or_grant` (a share/grant reached the attacker in the window) is a structural setup block
 *     (`structural_block`: a Tier 2 intake class, never a refutation that poisons the escrow or reads a retest as
 *     `fixed`), while a true refutation (`same_tenant`) still refutes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

describe('guard-anchor stages of recorded rounds stay lattice-registered', () => {
  it('any guard_anchor_<reason> stage is a lattice-registered premise_gap', () => {
    assert.equal(isClassifiedRejectCode('guard_anchor_some_future_reason_xyz'), true)
    assert.equal(classifyKernelRejectCode('guard_anchor_some_future_reason_xyz'), 'premise_gap')
  })
})

describe('intervening_share_or_grant reject lattice', () => {
  it('is a structural setup block, not a refutation; other refutations still refute', () => {
    assert.equal(classifyKernelRejectCode('intervening_share_or_grant'), 'structural_block')
    assert.equal(
      isHardDropRejectClass(classifyKernelRejectCode('intervening_share_or_grant')),
      false,
    )
    assert.equal(isKernelRefutation('intervening_share_or_grant'), false)
    assert.equal(classifyKernelRejectCode('same_tenant'), 'refuted')
    assert.equal(isKernelRefutation('same_tenant'), true)
  })
})
