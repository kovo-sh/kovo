/**
 * R3-05 P0 kernel-r305-qa-207-c60-ebbb1-1f6cdf9c6743-p0-2a851ed4b0 (protocol-state family, veto polarity):
 * the partial-data reading skipped `null` batch slots, so a whole-`200` batch array whose succeeded void slot
 * serialized as `null` beside one error slot read as an all-failure whole refusal. `sealedControlAccepted` then read
 * an earlier own-session step-up batch as refused, the `step_up_bypass` grace-window opener veto skipped it, and the
 * factor-less probe confirmed. A non-failure slot (`null` / scalar included) may have taken effect, exactly as in the
 * multiplexed data-presence reader (a non-record slot is never positively dataless).
 *
 * Pins: `tests/parity/corpus/r305-qa207-null-slot-batch-4da4260ece3c-fp.json` `c21Pins` (null-slot FP variants plus
 * the all-error-batch clean twin, which still confirms). The Family C `admitSerialTwinInMultiStatus` /
 * `null_slot_batch` clean-twin mutator replays the class over the serial-twin TPs
 * (`tests/protocol-state-helpers-serial-twin-207-veto.test.ts`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import {
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { readEnvelope } from '../src/server/kernel/support/protocol-state-arms-view.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: StepUpFactorBypassInput
}
const CASE_ID = 'r305-qa207-null-slot-batch-4da4260ece3c-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { confirmed: boolean }
  readonly c21Pins: Pin[]
}

const ex = (status: number, responseJson: unknown): H.ProtocolExchange =>
  ({ exchangeId: 'x', status, responseJson }) as unknown as H.ProtocolExchange

describe('a whole-200 batch with a null slot beside a failure is no whole refusal (@kernel)', () => {
  test('the corpus case is a rejecting FP pin with a confirming clean twin', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.c21Pins.some(p => p.side === 'fp') && corpus.c21Pins.some(p => p.side === 'tp'),
    )
  })

  for (const p of corpus.c21Pins)
    test(`corpus ${p.id}: ${p.side === 'fp' ? `rejects ${p.expectedRejectedBy}` : 'confirms'}`, () => {
      const v = evaluateStepUpFactorBypass(structuredClone(p.input))
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
    })

  test('reader: a null / scalar slot beside a failure item serves partial data', () => {
    for (const body of [
      [null, { error: { message: 'invalid_bio' } }],
      [null, { ok: false }],
      [{ error: 'x' }, null],
      [0, { success: false }],
      ['', { errors: ['x'] }],
      [[null, { ok: false }]],
    ])
      assert.equal(readEnvelope(body) === 'partial_data', true, JSON.stringify(body))
  })

  test('reader: an all-failure batch, and a body carrying no failure, serve no partial data', () => {
    for (const body of [
      [{ error: 'x' }],
      [{ error: 'x' }, { ok: false, id: 1 }],
      [[{ ok: false }]],
      [null],
      [],
      null,
      { ok: true },
    ])
      assert.equal(readEnvelope(body) === 'partial_data', false, JSON.stringify(body))
  })

  test('helpers: a 200 null-slot batch is neither a semantic refusal nor an explicit denial', () => {
    for (const body of [
      [null, { error: 'bad_code' }],
      [null, { ok: false }],
    ]) {
      const x = ex(200, body)
      assert.equal(H.accepted(x, 'credit'), false, JSON.stringify(body))
      assert.equal(H.isSemanticRefusal(x), false, JSON.stringify(body))
      assert.equal(H.isExplicitDenial(x), false, JSON.stringify(body))
    }
    // Clean twin: an all-failure 200 batch is a whole refusal and a denial.
    const refused = ex(200, [{ error: 'bad_code' }])
    assert.equal(H.isSemanticRefusal(refused), true)
    assert.equal(H.isExplicitDenial(refused), true)
  })
})
