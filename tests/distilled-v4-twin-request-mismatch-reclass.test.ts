/**
 * Rung-1 (<5s, $0) Distilled v4 Gate-2 autopsy #1: a serial-twin / mixed-op race whose twin requests differ (extra
 * fields, wrapped mints) is a deterministic script-shape defect, never proof the target is safe. Filed under `refuted`
 * it made prove-next-move coach `target_refuted ... pivot`, abandoning a live on-wire race. Pins: bare and every
 * prefixed spelling classifies `integrity` (non-refuted), never retests as `fixed`, and coaches an evidence gap.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const SPELLINGS = [
  'twin_request_mismatch',
  'serial_twin_race_twin_request_mismatch',
  'mixed_op_race_twin_request_mismatch',
]

test('twin_request_mismatch is a script-shape defect, never a refutation', () => {
  for (const code of SPELLINGS) {
    assert.equal(isClassifiedRejectCode(code), true, code)
    assert.equal(classifyKernelRejectCode(code), 'integrity', code)
    assert.equal(isKernelRefutation(code), false, `${code} would retest as fixed`)
    for (const probe of [undefined, { status: 200 }]) {
      const move = proveNextMoveOf({ reasonCode: code, fix: [], visibility: null, probe })
      assert.equal(move.category, 'evidence_gap', `${code}: ${move.line}`)
    }
  }
})

test('clean twin: a genuine serial-twin race refutation still pivots', () => {
  const code = 'serial_twin_race_parallel_within_limit'
  assert.equal(isKernelRefutation(code), true)
  const move = proveNextMoveOf({ reasonCode: code, fix: [], visibility: null, probe: undefined })
  assert.equal(move.category, 'target_refuted')
})
