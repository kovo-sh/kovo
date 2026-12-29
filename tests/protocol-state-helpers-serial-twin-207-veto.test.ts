/**
 * R3-05 P0 kernel-r305-audit11-12-oob-a-eac1cc988889-p0-33d815917f (`serial_twin_race`, veto polarity): Audit 11 #3
 * narrowed the shared credit acceptance to whole-ok (never a `207 Multi-Status`). A serial control twin that admitted every
 * request (one whole 2xx, then per-item-success `207`s) then counted only one serial success and confirmed an
 * idempotent endpoint as racy. A `207` whose items may have succeeded is neither a whole success nor a semantic
 * refusal, and never an explicit denial: the serial twin fails closed.
 *
 * Pins: `tests/parity/corpus/c13-fp-protocol-serial-twin-207-veto-925732f11620-fp.json` `c13Pins`; the Family C
 * `admitSerialTwinInMultiStatus` clean-twin mutator replays on the real kernel over the corpus serial-twin TPs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import { evaluateSerialTwinRace } from '../src/server/kernel/oracles/protocol-state-mixed-race.ts'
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
  evaluateProtocolStateOracle({ oracle: 'serial_twin_race', input } as never)

const CASE = 'c13-fp-protocol-serial-twin-207-veto-925732f11620-fp'
/** R3-05 review near-miss: the 207 repeats carry a top-level failure envelope beside a succeeded item. */
const ENVELOPE_CASE = 'c13-fp-protocol-r305-serial-twin-207-errors-envelope-fp'
const SERIAL_TPS = [CASE, 'c13-fp-protocol-race-idempotent-serial-allowed']
const REJECT = 'serial_twin_race_serial_refusal_not_semantic'

const ex = (status: number, responseJson: unknown): H.ProtocolExchange =>
  ({ exchangeId: 'x', status, responseJson }) as unknown as H.ProtocolExchange
const MULTI = { results: [{ status: 200, ok: true }] }

describe('serial_twin_race veto side never reads a 207 as an enforced refusal', () => {
  test('corpus pins: the 207 serial twin rejects on both entry points; the 409 clean twin confirms', () => {
    for (const id of [CASE, ENVELOPE_CASE]) checkPins(id)
  })

  const checkPins = (id: string) => {
    const pins = pinsOf(id)
    assert.ok(pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp'))
    for (const p of pins) {
      for (const v of [evaluate(p.input), evaluateSerialTwinRace(p.input as never)]) {
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    }
    assert.ok(
      pins.filter(p => p.side === 'fp').every(p => p.expectedRejectedBy === REJECT),
      id,
    )
  }

  test('Family C multi-status mutator: every variant rejects on the real kernel', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      v => v.name === 'admitSerialTwinInMultiStatus',
    )
    assert.deepEqual(
      points.map(v => v.variant),
      [
        'per_item_success',
        'mixed_items',
        'null_slot_batch',
        'metadata_member_batch',
        'wrapped_item_errors',
      ],
    )
    for (const id of SERIAL_TPS) {
      const seed: FuzzSubject = {
        kind: 'oracle_input',
        oracle: 'serial_twin_race',
        input: tpOf(id),
      }
      assert.equal(evaluate(tpOf(id)).confirmed, true, id)
      for (const v of points) {
        const r = v.mutate(seed)
        assert.ok(r.applied, `${id}/${v.variant}`)
        if (!r.applied || r.mutated.kind !== 'oracle_input') continue
        const verdict = evaluate(r.mutated.input)
        assert.equal(verdict.confirmed, false, `${id}/${v.variant}`)
        assert.equal(verdict.rejectedBy, REJECT, `${id}/${v.variant}`)
      }
    }
    // Not a serial-twin input: the mutator skips rather than fuzz a vacuous mutant.
    const other: FuzzSubject = { kind: 'oracle_input', oracle: 'mixed_op_race', input: {} }
    for (const v of points) assert.equal(v.mutate(other).applied, false, v.variant)
  })

  test('helper polarity: a 207 is no credit, no semantic refusal and no explicit denial', () => {
    const multi = ex(207, MULTI)
    assert.equal(H.accepted(multi, 'credit'), false)
    assert.equal(H.isSemanticRefusal(multi), false)
    assert.equal(H.isExplicitDenial(multi), false)
    // R3-05 review: a top-level failure envelope never settles a 207's items (one may have succeeded beside it).
    for (const env of [
      { ok: false, error: 'conflict' },
      { results: [{ status: 200, ok: true }], errors: [{ status: 409 }] },
      { results: [{ status: 200, ok: true }], error: 'partial' },
    ]) {
      const enveloped207 = ex(207, env)
      assert.equal(H.accepted(enveloped207, 'credit'), false)
      assert.equal(H.isSemanticRefusal(enveloped207), false)
      assert.equal(H.isExplicitDenial(enveloped207), false)
    }
    // Whole 2xx successes, 2xx failure envelopes and 4xx refusals keep their readings.
    assert.equal(H.isSemanticRefusal(ex(200, { ok: true })), true)
    assert.equal(H.accepted(ex(200, { ok: true }), 'credit'), true)
    assert.equal(H.isExplicitDenial(ex(200, { ok: false, error: 'x' })), true)
    assert.equal(H.isSemanticRefusal(ex(409, { error: 'x' })), true)
    assert.equal(H.isExplicitDenial(ex(403, null)), true)
    assert.equal(H.isExplicitDenial(ex(200, { ok: true })), false)
  })
})
