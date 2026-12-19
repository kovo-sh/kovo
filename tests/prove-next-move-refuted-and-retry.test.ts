/**
 * Rung-1 (<5s, `$0`, pure) pin: `readback_shape_mismatch` (a deterministic script shape defect) is a hard-drop
 * `integrity` code, never host-resuppliable, and never a refutation.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  classifyKernelRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

describe('readback_shape_mismatch is a deterministic script defect', () => {
  const code = 'readback_shape_mismatch'
  it('is a hard-drop integrity code, never host-resuppliable, never a refutation', () => {
    const cls = classifyKernelRejectCode(code)
    assert.equal(cls, 'integrity')
    assert.notEqual(cls, 'flash_suppliable')
    assert.equal(isHardDropRejectClass(cls), true)
    assert.equal(isKernelRefutation(code), false)
  })
})
