/** Fast contract guard for proof-script handle placement guidance and rejection feedback. */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type { BooleanOperandsMintRecord } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { resolveQueryDifferentialArms } from '../src/server/verify/coding-prove/prove-query-diff-arms.ts'

describe('proof-script handle guidance', () => {
  it('sends every minted value (ch.expr / ch.benign, boolean arms, operands) verbatim in one slot', () => {
    // One universal rule replaces the per-kind mint prose: handles go verbatim into the same target value slot
    // (never wrapped in delimiters or re-encoded) and every other byte stays identical across arms.
    const note = CODING_SWARM_PROOF_API_PREAMBLE
    assert.match(
      note,
      /Send kovo\.mint values verbatim in the target slot \(never wrap or invent\s+them\)/,
    )
    assert.match(note, /keep other bytes identical across arms/)
  })

  it('names the absent operand handles and the target carrier in rejection feedback', () => {
    const rec: BooleanOperandsMintRecord = {
      challengeId: 'challenge',
      aHandle: 'handle-a',
      bEqualHandle: 'handle-equal',
      bUnequalHandle: 'handle-unequal',
      format: 'numeric',
      aValue: '123',
      bEqualValue: '123',
      bUnequalValue: '456',
      entropyBits: 39,
    }
    const result = resolveQueryDifferentialArms([], [rec], [], 'http://127.0.0.1')
    assert.equal(result.ok, false)
    if (result.ok) return
    assert.equal(result.reasonCode, 'missing_minted_operand_handle')
    assert.match(result.hint, /trueArm needs ops\.a and ops\.bEqual/)
    assert.match(result.hint, /falseArm needs ops\.a and ops\.bUnequal/)
    assert.match(result.hint, /directly in the target query\/JSON value slot/)
  })
})
