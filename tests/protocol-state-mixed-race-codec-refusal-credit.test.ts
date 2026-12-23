/**
 * R3-05 P0 kernel-r305-dj-cw-s1a-kernel-c7b584f3148f-p0-9a7643b427 (`mixed_op_race`, D6 credit side): sealed
 * acceptance only narrows the base `isAccepted`. A 2xx redemption (or readback) whose host-codec record carries a
 * structured failure envelope (an XML / CSV refusal the raw-wire JSON decode cannot read) is never credited.
 *
 * Pins: `tests/parity/corpus/r305-fix-p0-mixed-race-codec-refusal-credit-74d6ac1f761b-fp.json` `c13Pins`; the
 * Family C `refuseRedemptionInCodecEnvelope` clean-twin mutator replays on the real kernel over the corpus race TPs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'

type Json = Record<string, unknown>
interface Pin {
  id: string
  side: 'tp' | 'fp'
  expectedRejectedBy?: string
  input: Json
}
const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const pinsOf = (id: string): Pin[] =>
  (JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as { c13Pins: Pin[] }).c13Pins
const tpOf = (id: string): Json => structuredClone(pinsOf(id).find(p => p.side === 'tp')!.input)
const evaluate = (input: unknown) =>
  evaluateProtocolStateOracle({ oracle: 'mixed_op_race', input } as never)

const CASE = 'r305-fix-p0-mixed-race-codec-refusal-credit-74d6ac1f761b-fp'
const REDEEMED_TP = 'r305-concurrency-mixed-race-fp'
const READBACK_TP = 'r305-qa-00a3229a9-mixed-race-cut-readback-fp'

describe('mixed_op_race credit side never widens the base acceptance', () => {
  test('corpus pin: the raw-wire twin confirms; codec refusal envelopes on the redemptions reject', () => {
    const pins = pinsOf(CASE)
    assert.ok(pins.some(p => p.side === 'tp') && pins.filter(p => p.side === 'fp').length >= 2)
    for (const p of pins) {
      const v = evaluate(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
  })

  test('Family C codec-envelope mutator: every variant rejects on the real kernel', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      v => v.name === 'refuseRedemptionInCodecEnvelope',
    )
    assert.deepEqual(
      points.map(v => v.variant),
      ['xml', 'csv', 'multi_status'],
    )
    const seed: FuzzSubject = {
      kind: 'oracle_input',
      oracle: 'mixed_op_race',
      input: tpOf(REDEEMED_TP),
    }
    assert.equal(evaluate(seed.kind === 'oracle_input' ? seed.input : null).confirmed, true)
    for (const v of points) {
      const r = v.mutate(seed)
      assert.ok(r.applied, v.variant)
      if (!r.applied || r.mutated.kind !== 'oracle_input') continue
      const verdict = evaluate(r.mutated.input)
      assert.equal(verdict.confirmed, false, v.variant)
      assert.equal(verdict.rejectedBy, 'mixed_op_race_parallel_effect_unattested', v.variant)
    }
    // A persisted-canary race carries no redemption: the mutator skips it rather than fuzz a vacuous mutant.
    const readback: FuzzSubject = {
      kind: 'oracle_input',
      oracle: 'mixed_op_race',
      input: tpOf(READBACK_TP),
    }
    for (const v of points) assert.equal(v.mutate(readback).applied, false, v.variant)
  })

  test('a readback whose host-codec record is a failure envelope is never an accepted readback', () => {
    const input = tpOf(READBACK_TP)
    assert.equal(evaluate(input).confirmed, true)
    const rb = (input.parallel as Json).afterReadback as Json
    const refused = { ...rb, responseJson: { ...(rb.responseJson as Json), ok: false } }
    ;(input.parallel as Json).afterReadback = refused
    for (const [i, t] of (input.transcript as Json[]).entries())
      if (t.exchangeId === rb.exchangeId) (input.transcript as Json[])[i] = refused
    const v = evaluate(input)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'mixed_op_race_readback_failed')
  })
})
