/** Fast contract guard for proof-script handle placement guidance and rejection feedback. */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type { BooleanOperandsMintRecord } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { resolveQueryDifferentialArms } from '../src/server/verify/coding-prove/prove-query-diff-arms.ts'

describe('proof-script handle guidance', () => {
  it('documents the already delimited expression and verbatim benign control', () => {
    const note = CODING_SWARM_PROOF_API_PREAMBLE
    assert.match(note, /ch\.expr already includes the configured expression delimiters/)
    assert.match(note, /ch\.benign is a plain delimiter-free literal: pass it\s+verbatim/)
    assert.match(note, /NEVER wrap ch\.benign in expression delimiters/)
  })

  it('places minted boolean handles in one query or JSON value slot with byte-identical envelope', () => {
    const note = CODING_SWARM_PROOF_API_PREAMBLE
    assert.match(note, /booleanPair and\s+booleanOperands/)
    assert.match(note, /query_differential_error, send baseline, trueArm,\s+and falseArm/)
    assert.match(note, /put minted operand handles directly in that\s+slot/)
    assert.match(note, /pair\.base for baseline, ops\.a with ops\.bEqual\/ops\.bUnequal/)
    assert.match(note, /surrounding envelope bytes unchanged/)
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
