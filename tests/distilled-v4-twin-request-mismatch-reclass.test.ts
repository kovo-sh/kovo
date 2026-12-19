/**
 * Rung-1 (<5s, $0) Distilled v4 Gate-2 autopsy #1: a serial-twin / mixed-op race whose twin requests differ (extra
 * fields, wrapped mints) is a deterministic script-shape defect, never proof the target is safe (filed under `refuted`
 * it abandoned a live on-wire race). Pins: bare and every prefixed spelling classifies `integrity` (non-refuted) and
 * never retests as `fixed`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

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
  }
})

test('clean twin: a genuine serial-twin race refutation still refutes', () => {
  const code = 'serial_twin_race_parallel_within_limit'
  assert.equal(isKernelRefutation(code), true)
})
