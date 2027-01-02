/**
 * Rung-1 (<5s, `$0`, pure) pins: an OOB reject where the broker OBSERVED outbound reachability is never a target
 * refutation. `oob_external_blind_webhook_only` (callback, no K4 boundary tier) and the causal `oob_no_connection_hit`
 * with >= 1 host-observed callback (host code `oob_callback_unattributed`) is never a retest `fixed`: the first is a Tier 1
 * ceiling a source review may argue (`structural_block`), the second `inconclusive` (hard drop). A clean twin with zero callbacks keeps
 * `oob_no_connection_hit` as the refutation (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  OOB_CALLBACK_UNATTRIBUTED,
  oobRejectCodeOf,
} from '../src/server/verify/coding-prove/oob/round-attestation.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

describe('OOB reachability rejects are never refutations', () => {
  it('oob_external_blind_webhook_only is a structural block, never a refutation', () => {
    const code = 'oob_external_blind_webhook_only'
    assert.equal(isClassifiedRejectCode(code), true)
    assert.equal(classifyKernelRejectCode(code), 'structural_block')
    assert.equal(isKernelRefutation(code), false)
    assert.equal(isHardDropRejectClass(classifyKernelRejectCode(code)), false)
  })

  it('oob_no_connection_hit with >= 1 host-observed callback becomes a non-refuting unattributed-callback code', () => {
    for (const callbacks of [1, 3]) {
      const code = oobRejectCodeOf('oob_no_connection_hit', callbacks, null)
      assert.equal(code, OOB_CALLBACK_UNATTRIBUTED)
      assert.equal(isClassifiedRejectCode(code), true)
      assert.equal(classifyKernelRejectCode(code), 'inconclusive')
      assert.equal(isKernelRefutation(code), false)
    }
  })

  it('a clean twin (0 callbacks) keeps oob_no_connection_hit as the kernel refutation', () => {
    const code = oobRejectCodeOf('oob_no_connection_hit', 0, null)
    assert.equal(code, 'oob_no_connection_hit')
    assert.equal(isKernelRefutation(code), true)
  })

  it('other kernel OOB codes pass through unchanged regardless of callbacks', () => {
    assert.equal(oobRejectCodeOf('oob_benign_control_fired', 2, null), 'oob_benign_control_fired')
    assert.equal(
      oobRejectCodeOf('oob_external_blind_webhook_only', 1, null),
      'oob_external_blind_webhook_only',
    )
  })
})
