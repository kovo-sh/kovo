// @kernel
/**
 * QA-00A3229A9-N12: `temporal_revocation` grant / share revocations read the revoked target's served body
 * (`revocationEffect.before`) to bind a retained leaf to the grant; a cut or unobservable served body is missing
 * evidence, never a confirmation. Runner for `r305-qa-00a3229a9-temporal-grant-target-unobserved-fp` (`c23Pins`).
 * 2B-4: every pin settles on the causal kernel (`./helpers/temporal-legacy-causal.ts`), where a `grant_revoke` read
 * replay is refused structurally (`read_replay_unrevoked`), so no variant confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  loadTemporalPinCase,
  settleLegacyTemporalPin,
  TEMPORAL_CAUSAL_ADAPTER,
} from './helpers/temporal-legacy-causal.ts'

const CASE_ID = 'r305-qa-00a3229a9-temporal-grant-target-unobserved-fp'
const pinCase = loadTemporalPinCase(CASE_ID)

describe('temporal_revocation grant target unobserved corpus pins (@kernel)', () => {
  it('the corpus case is a rejecting FP case over the causal adapter', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.covers.files.includes(TEMPORAL_CAUSAL_ADAPTER))
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 4)
    for (const p of pinCase.c23Pins.filter(x => x.side === 'tp'))
      assert.equal(p.expected.rejectedBy, 'read_replay_unrevoked', p.id)
  })
  for (const p of pinCase.c23Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = settleLegacyTemporalPin(CASE_ID, p.request.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy}`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, p.id)
    })
  }
})
