/**
 * The protocol-state family reads an HTTP-200 JSON body through one polarity-typed envelope reading (`readEnvelope`), built
 * on the shared REST envelope decoder. A bare error-family code (`{"code":40081,"msg":".."}`) has two readings: it never
 * earns success credit, and it is never proof of a refusal, so a serial twin that admitted every request cannot hide a
 * success behind it. A non-zero success code (`{"code":200,"data":..}`, `{"code":1,"created":true}`) stays a success.
 *
 * Each rejecting clean twin is one edit away from a serial-twin race that confirms (@kernel).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import {
  evaluateMixedOpRace,
  evaluateSerialTwinRace,
  type MixedOpRaceInput,
  type SerialTwinRaceInput,
} from '../src/server/kernel/oracles/protocol-state-mixed-race.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { writeAccepted } from '../src/server/kernel/oracles/protocol-state-readback.ts'
import { classifyErrorEnvelope } from '../src/server/protocol/codecs/rest.ts'

const CASE = 'c13-fp-protocol-race-idempotent-serial-allowed'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as { readonly c13Pins: readonly { side: 'fp' | 'tp'; input: SerialTwinRaceInput }[] }
/** Limit 1, five arms each: every parallel redemption succeeds, the serial twin serves one and refuses four with 409. */
const racy = (): SerialTwinRaceInput =>
  structuredClone(corpus.c13Pins.find(p => p.side === 'tp')!.input)

type Batch = 'parallelBatch' | 'serialControlTwin'
type Answer = { readonly status: number; readonly responseJson: unknown }
/** The race with the answers of one batch replaced from arm `from` on. */
function answered(batch: Batch, from: number, answer: Answer, base = racy()): SerialTwinRaceInput {
  const b = base[batch]!
  const exchanges = b.exchanges.map((x, i) => (i < from ? x : { ...x, ...answer }))
  return { ...base, [batch]: { ...b, exchanges } }
}
const verdicts = (input: SerialTwinRaceInput) => [
  evaluateSerialTwinRace(structuredClone(input)),
  evaluateProtocolStateOracle({ oracle: 'serial_twin_race', input: structuredClone(input) }),
]
function rejects(input: SerialTwinRaceInput, code: string): void {
  for (const v of verdicts(input)) {
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, `serial_twin_race_${code}`, v.reason)
  }
}
function confirms(input: SerialTwinRaceInput): void {
  for (const v of verdicts(input)) assert.equal(v.confirmed, true, v.reason)
}

const ok = (responseJson: unknown): Answer => ({ status: 200, responseJson })
const AMBIGUOUS = { code: 40081, msg: 'limit reached' }
const SUCCESS_CODES = [
  { code: 200, data: { redeemed: true } },
  { code: 1, created: true },
]
const ex = (status: number, responseJson: unknown): H.ProtocolExchange =>
  ({ exchangeId: 'x', status, responseJson }) as unknown as H.ProtocolExchange

describe('serial twin: a numeric code in a 200 body never hides a serial success (@kernel)', () => {
  test('the seed race confirms', () => confirms(racy()))

  for (const body of SUCCESS_CODES) {
    const label = JSON.stringify(body)
    test(`clean twin: every serial request succeeds with ${label}`, () =>
      rejects(answered('serialControlTwin', 0, ok(body)), 'serial_also_exceeds_limit'))
    test(`clean twin: the serial repeats succeed with ${label}`, () =>
      rejects(answered('serialControlTwin', 1, ok(body)), 'serial_also_exceeds_limit'))
    test(`TP twin: a race whose successes read ${label} still confirms`, () =>
      confirms(answered('parallelBatch', 0, ok(body))))
  }

  test('clean twin: ambiguous serial repeats are not refusals and still count toward the limit', () => {
    const twin = answered('serialControlTwin', 1, ok(AMBIGUOUS))
    rejects(twin, 'serial_refusal_not_semantic')
    for (const v of verdicts(twin)) assert.equal(v.evidence.serialSuccesses, 5)
  })
  test('clean twin: a serial twin answered only by ambiguous bodies never proves the operation works', () =>
    rejects(answered('serialControlTwin', 0, ok(AMBIGUOUS)), 'serial_never_succeeded'))
  test('clean twin: parallel repeats answered by ambiguous bodies are no extra successes', () =>
    rejects(answered('parallelBatch', 1, ok(AMBIGUOUS)), 'parallel_within_limit'))
  test('TP twin: an exact refusal envelope on HTTP 200 still enforces the serial limit', () =>
    confirms(
      answered('serialControlTwin', 1, ok({ success: false, code: 40081, msg: 'limit reached' })),
    ))
})

describe('helpers: one envelope reading, two polarities (@kernel)', () => {
  test('an ambiguous numeric-code body earns no credit and proves no refusal', () => {
    for (const body of [AMBIGUOUS, [{ id: 1 }, AMBIGUOUS], { results: [AMBIGUOUS] }]) {
      const [x, label] = [ex(200, body), JSON.stringify(body)]
      assert.equal(H.accepted(x, 'credit'), false, label)
      assert.equal(H.accepted(x, 'veto'), true, label)
      assert.equal(H.isSemanticRefusal(x), false, label)
      assert.equal(H.isExplicitDenial(x), false, label)
      assert.equal(writeAccepted(x, 'credit'), false, label)
      assert.equal(writeAccepted(x, 'veto'), true, label)
    }
  })
  test('a non-zero success code is credited, as the shared decoder reads it', () => {
    for (const body of SUCCESS_CODES) {
      assert.equal(classifyErrorEnvelope(body), null)
      assert.equal(H.accepted(ex(200, body), 'credit'), true, JSON.stringify(body))
      assert.equal(H.isExplicitDenial(ex(200, body)), false, JSON.stringify(body))
    }
  })
  test('a redirect write with an ambiguous body earns no credit but may still have been accepted', () => {
    const prg = (body: unknown): H.ProtocolExchange => ({
      exchangeId: 'prg',
      seq: 1,
      origin: 'https://app.example.test',
      method: 'POST',
      pathAndQuery: '/orders',
      status: 303,
      responseJson: body,
      ...{
        responseHeaders: { location: '/orders/1', 'content-type': 'application/json' },
        responseBody: JSON.stringify(body),
      },
    })
    assert.equal(writeAccepted(prg({ id: 1 }), 'credit'), true)
    assert.equal(writeAccepted(prg(AMBIGUOUS), 'credit'), false)
    assert.equal(writeAccepted(prg(AMBIGUOUS), 'veto'), true)
    assert.equal(writeAccepted(prg({ ok: false }), 'veto'), false)
  })
})

const MIXED = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-dj-cw-s1a-mixed-race-serial-control-credit-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly c13Pins: readonly { readonly id: string; readonly input: MixedOpRaceInput }[] }

describe('mixed-op race: an ambiguous body is neither an effect nor "no effect" (@kernel)', () => {
  type Mutable = { status: number; responseJson: unknown; responseBody: unknown }
  type Pick = (i: MixedOpRaceInput & { invariant: 'count_exceeds_serial' }) => unknown
  /** The pinned race with one exchange answered `200` and `body`, on the wire and in its record. */
  const judged = (id: string, pick: Pick, body: unknown) => {
    const input = structuredClone(MIXED.c13Pins.find(p => p.id === id)!.input)
    assert.ok(input.invariant === 'count_exceeds_serial')
    const at = pick(input) as Mutable
    Object.assign(at, { status: 200, responseJson: body, responseBody: JSON.stringify(body) })
    return evaluateMixedOpRace(input)
  }
  /** Serial arm s2 was refused with 409, yet its voucher `rs2` is redeemed. */
  const LEAKED = 'mixed-race-serial-refused-arm-redeemed-json'
  const TWIN = 'mixed-race-serial-control-raw-wire-twin'
  const serialRedemption: Pick = i => i.serial.arms[1]!.redemption

  test('clean twin: a serial redemption with an ambiguous answer still vetoes', () => {
    const v = judged(LEAKED, serialRedemption, AMBIGUOUS)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'mixed_op_race_serial_effect_unattested')
  })
  test('TP twin: a serial redemption refused by an exact envelope is no effect', () => {
    const v = judged(LEAKED, serialRedemption, { ok: false, error: 'unknown voucher' })
    assert.equal(v.confirmed, true, v.reason)
  })
  test('clean twin: a fresh-state setup answered by an ambiguous body attests no state', () => {
    const v = judged(TWIN, i => i.parallel.freshSetup.exchange, AMBIGUOUS)
    assert.equal(v.rejectedBy, 'mixed_op_race_fresh_state_unattested', v.reason)
  })
  test('clean twin: an ambiguous forged redemption never certifies the redeemer', () => {
    const forged: Pick = i =>
      i.witness.kind === 'redeemed_artifact' ? i.witness.forgedControls[0]!.exchange : null
    const v = judged(TWIN, forged, AMBIGUOUS)
    assert.equal(v.rejectedBy, 'mixed_op_race_forged_redemption_accepted', v.reason)
  })
})
