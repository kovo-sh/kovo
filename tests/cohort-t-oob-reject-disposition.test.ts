/**
 * Rung-1 (<5s, `$0`, pure) pins: a silent out-of-band round speaks only for its own attempt, and a round whose target has
 * no route to the callback base is a registered evidence gap, never a refutation.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { oobRoundDrainReject } from '../src/server/verify/coding-prove/oob/round-attestation.ts'
import { OOB_REJECT_CODES } from '../src/server/verify/leads/reject-codes/oob.ts'
import {
  classifyKernelRejectCode,
  isAttemptDefect,
  isClassifiedRejectCode,
  isKernelRefutation,
  refutedReadingOf,
} from '../src/server/verify/leads/reject-lattice.ts'

test('oob_no_connection_hit refutes its own attempt, never the object', () => {
  const code = 'oob_no_connection_hit'
  assert.equal(OOB_REJECT_CODES.refuted[code], 'attempt_defect')
  assert.equal(refutedReadingOf(code), 'attempt_defect')
  assert.equal(classifyKernelRejectCode(code), 'refuted')
  assert.equal(isAttemptDefect('refuted', code), true)
  assert.equal(isKernelRefutation(code), true)
})

test('both unroutable drains settle a registered inconclusive code, never a refutation', () => {
  const probeOrigin = 'http://app-a.test:8080'
  const base = 'http://127.0.0.1:9000'
  for (const [code] of [
    oobRoundDrainReject({ kind: 'lab_unrelayed', probeOrigin, bases: [base] }),
    oobRoundDrainReject({ kind: 'unroutable', probeOrigin, loopbackBases: [base] }),
  ]) {
    assert.equal(code, 'oob_callback_base_unroutable')
    assert.equal(OOB_REJECT_CODES.host[code], 'inconclusive')
    assert.equal(isClassifiedRejectCode(code), true)
    assert.equal(classifyKernelRejectCode(code), 'inconclusive')
    assert.equal(isKernelRefutation(code), false)
  }
})
