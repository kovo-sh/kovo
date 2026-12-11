/**
 * Rung-1 (<5s, `$0`, pure) pins: an OOB reject where the broker OBSERVED outbound reachability is never a target
 * refutation. `oob_external_blind_webhook_only` (callback, no K4 boundary tier) and `oob_no_hit` with >= 1
 * host-observed callback (host code `oob_callback_unattributed`) classify as `integrity` (hard drop, never poisons the
 * lead escrow, never a retest `fixed`) and coach `evidence_gap` iteration, never `target_refuted`. A clean twin with
 * zero callbacks keeps `oob_no_hit` as the refutation (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import {
  OOB_CALLBACK_UNATTRIBUTED,
  oobRejectCodeOf,
} from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const nextMove = (reasonCode: string, status: number) =>
  proveNextMoveOf({ reasonCode, fix: [], visibility: null, probe: { status } })

describe('OOB reachability rejects are never target_refuted', () => {
  it('oob_external_blind_webhook_only is classified integrity and coaches evidence_gap', () => {
    const code = 'oob_external_blind_webhook_only'
    assert.equal(isClassifiedRejectCode(code), true)
    assert.equal(classifyKernelRejectCode(code), 'integrity')
    assert.equal(isKernelRefutation(code), false)
    assert.equal(isHardDropRejectClass(classifyKernelRejectCode(code)), true, 'never a lead either')
    for (const status of [200, 403]) {
      const move = nextMove(code, status)
      assert.equal(move.category, 'evidence_gap', `status ${status}`)
      assert.match(move.line, /outbound reachability is observed/)
      assert.match(move.line, /afterRead/)
    }
  })

  it('oob_no_hit with >= 1 host-observed callback becomes a non-refuting unattributed-callback code', () => {
    for (const callbacks of [1, 3]) {
      const code = oobRejectCodeOf('oob_no_hit', callbacks)
      assert.equal(code, OOB_CALLBACK_UNATTRIBUTED)
      assert.equal(isClassifiedRejectCode(code), true)
      assert.equal(classifyKernelRejectCode(code), 'integrity')
      assert.equal(isKernelRefutation(code), false)
      const move = nextMove(code, 200)
      assert.equal(move.category, 'evidence_gap')
      assert.match(move.line, /role:'probe'/)
    }
  })

  it('a clean twin (0 callbacks) keeps oob_no_hit as the kernel refutation', () => {
    const code = oobRejectCodeOf('oob_no_hit', 0)
    assert.equal(code, 'oob_no_hit')
    assert.equal(isKernelRefutation(code), true)
    assert.equal(nextMove(code, 200).category, 'target_refuted')
  })

  it('other kernel OOB codes pass through unchanged regardless of callbacks', () => {
    assert.equal(oobRejectCodeOf('oob_inert_control_fetched', 2), 'oob_inert_control_fetched')
    assert.equal(
      oobRejectCodeOf('oob_external_blind_webhook_only', 1),
      'oob_external_blind_webhook_only',
    )
  })
})
