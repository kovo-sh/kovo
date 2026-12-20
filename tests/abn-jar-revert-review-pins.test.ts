/**
 * Independent review pin for the `step_up_bypass` `factor_removal` jar-consequence revert: with the two-stage
 * `kovo.jar()` path deleted, a refused cross-operation factorless call re-filed into the `wrongFactorControl` slot, or a
 * same-operation control carrying the omitted-factor tag, must still reject; the one-mutation-away same-operation
 * invalid-factor twin confirms, so each rejection is tied to exactly the mutated control.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'step_up_bypass'
  expectedRejectedBy?: string
  input: unknown
}
const CASE_ID = 'r305-abn-jar-revert-cross-op-guard-refiled-as-wrong-factor-fp'
const CASE = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { side: string; expected: { confirmed: boolean }; c21Pins: Pin[] }

describe('factor_removal jar revert: cross-op guard never stands in for the wrong-factor twin (@kernel)', () => {
  it('the corpus case is a rejecting FP pin with both fp and tp kernel pins', () => {
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    const sides = new Set(CASE.c21Pins.map(p => p.side))
    assert.ok(sides.has('fp') && sides.has('tp'))
  })

  for (const pin of CASE.c21Pins) {
    it(`${pin.side} pin ${pin.id}`, () => {
      const v = evaluateProtocolStateOracle({
        oracle: pin.oracle,
        input: pin.input,
      } as ProtocolStateOracleRequest)
      if (pin.side === 'tp') {
        assert.equal(v.confirmed, true, `${pin.id}: ${String(v.rejectedBy)} ${v.reason}`)
        return
      }
      assert.equal(v.confirmed, false, `FP ${pin.id} confirmed: ${v.reason}`)
      assert.equal(v.rejectedBy, pin.expectedRejectedBy, v.reason)
    })
  }
})
