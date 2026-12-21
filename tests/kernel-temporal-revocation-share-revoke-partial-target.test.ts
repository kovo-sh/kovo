// @kernel
/**
 * QA-00A3229A9-N12 independent R3-05 review pin: `temporal_revocation` `share_revoke` binds a retained leaf to the
 * revoked target only when the served body and both refusal bodies were observed whole. Runner for
 * `r305-qa-00a3229a9-n12-review-share-revoke-partial-target-fp` (`c23Pins`). 2B-4: every pin settles on the causal
 * kernel (`./helpers/temporal-legacy-causal.ts`), where a `share_revoke` read replay is refused structurally
 * (`read_replay_unrevoked`: the evaluator admits a read replay only as a revoked credential's), so no variant confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { loadTemporalPinCase, settleLegacyTemporalPin } from './helpers/temporal-legacy-causal.ts'

const CASE_ID = 'r305-qa-00a3229a9-n12-review-share-revoke-partial-target-fp'
const pinCase = loadTemporalPinCase(CASE_ID)

describe('temporal_revocation share_revoke partial target body review pins (@kernel)', () => {
  it('the corpus case is a rejecting FP case whose observed clean twin is refused structurally', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 6)
    const tp = pinCase.c23Pins.filter(p => p.side === 'tp')
    assert.ok(tp.length >= 1)
    for (const p of tp) assert.equal(p.expected.rejectedBy, 'read_replay_unrevoked', p.id)
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = settleLegacyTemporalPin(CASE_ID, p.request.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, p.id)
    })
  }
})
