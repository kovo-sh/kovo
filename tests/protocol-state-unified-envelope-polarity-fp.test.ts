/**
 * The protocol-state family reads an HTTP-200 JSON body through one polarity-typed envelope reading (`readEnvelope`). A body
 * with two readings (`{"Success":false,"msg":".."}`) never earns success credit, and it is never proof of a refusal, so a
 * serial twin that admitted every request cannot hide a success behind it.
 *
 * A bare `code` / `status` member is the application's own data, never a second reading: a decision answers
 * `{"status":"rejected"}` and a readback lists a failed step. Where the wire shows the effect, such a body loses no real
 * violation; where a compliant app answers it to a refused repeat, the unmoved state still rejects.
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
import { arm, stepUpInput } from './helpers/step-up-held-round.ts'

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
const AMBIGUOUS = { Success: false, msg: 'limit reached' }
/** Bodies only the application's own vocabulary reads as a failure. */
const OWN_DATA = [{ code: 40081, msg: 'limit reached' }, { status: 'rejected' }]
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
  for (const body of [AMBIGUOUS, ...OWN_DATA]) {
    const label = JSON.stringify(body)
    test(`clean twin: refused parallel repeats answered ${label} moved no extra state`, () => {
      const twin = answered('parallelBatch', 1, ok(body))
      const { stateBefore, stateAfter } = twin.serialControlTwin!
      const parallelBatch = { ...twin.parallelBatch!, stateBefore, stateAfter }
      rejects({ ...twin, parallelBatch }, 'parallel_delta_not_exceeding')
    })
  }
  test('clean twin: parallel repeats refused by an exact envelope are no extra successes', () =>
    rejects(answered('parallelBatch', 1, ok({ ok: false })), 'parallel_within_limit'))
  for (const body of OWN_DATA) {
    const label = JSON.stringify(body)
    test(`clean twin: every serial request answered ${label} counts toward the limit`, () =>
      rejects(answered('serialControlTwin', 0, ok(body)), 'serial_also_exceeds_limit'))
    test(`TP twin: a race whose every success answers ${label} still confirms`, () => {
      const first = racy().serialControlTwin!.exchanges.findIndex(x => x.status === 200)
      const serial = racy()
      Object.assign(serial.serialControlTwin!.exchanges[first]!, ok(body))
      confirms(answered('parallelBatch', 0, ok(body), serial))
    })
  }
  test('TP twin: an exact refusal envelope on HTTP 200 still enforces the serial limit', () =>
    confirms(
      answered('serialControlTwin', 1, ok({ success: false, code: 40081, msg: 'limit reached' })),
    ))
})

describe('helpers: one envelope reading, two polarities (@kernel)', () => {
  test('a two-reading body earns no credit and proves no refusal', () => {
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
  test('a redirect write is credited beside a listed row error, never beside an exact failure', () => {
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
    const listed = { items: [{ id: 1, error: 'late' }] }
    assert.equal(writeAccepted(prg(listed), 'credit'), true)
    assert.equal(writeAccepted(prg({ ok: false, items: [{ id: 1 }] }), 'credit'), false)
    assert.equal(writeAccepted(prg({ ok: false }), 'credit'), false)
    assert.equal(writeAccepted(prg(AMBIGUOUS), 'veto'), true)
    assert.equal(writeAccepted(prg({ ok: false }), 'veto'), false)
    assert.equal(writeAccepted(prg({ ok: false, details: { reason: 'expired' } }), 'veto'), false)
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

  test('clean twin: a serial redemption with an answer that proves no refusal still vetoes', () => {
    for (const body of [AMBIGUOUS, ...OWN_DATA]) {
      const v = judged(LEAKED, serialRedemption, body)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, 'mixed_op_race_serial_effect_unattested', JSON.stringify(body))
    }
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

describe('step-up: an earlier redirect answer opens a grace window only when it was no refusal (@kernel)', () => {
  /** A factor-less removal that confirms, after an earlier verify attempt of the same session answered `303` and `body`. */
  const after = (body: unknown) => {
    const input = stepUpInput(
      {
        effect: 'factor_removal',
        statePath: ['mfaEnabled'],
        readPath: '/api/me',
        before: { id: 1, mfaEnabled: true },
        after: arm(5, 'GET', '/api/me', { id: 1, mfaEnabled: false }),
        probe: { method: 'POST', path: '/api/mfa/disable', body: { confirm: 'yes' } },
        answer: { ok: true },
      },
      [],
    )
    const answer = { responseJson: body, responseBody: JSON.stringify(body) }
    const responseHeaders = { location: '/account/verify', 'content-type': 'application/json' }
    const tried = { exchangeId: 'try', status: 303, responseHeaders, ...answer }
    const attempt = arm(0, 'POST', '/account/verify', { code: '1' }, tried)
    // The whole round starts one step later than the attempt.
    const round = JSON.parse(JSON.stringify(input), (key, value) =>
      key === 'seq' ? value + 1 : /^(started|ended)AtMs$/.test(key) ? value + 10 : value,
    )
    const transcript = [attempt, ...round.transcript]
    return evaluateProtocolStateOracle({
      oracle: 'step_up_bypass',
      input: { ...round, transcript },
    })
  }
  test('TP twin: a refused attempt that explains itself opens nothing', () => {
    const v = after({ ok: false, details: { reason: 'expired' } })
    assert.equal(v.confirmed, true, v.reason)
  })
  test('clean twin: an accepted or two-reading attempt may hold the window open', () => {
    for (const body of [{ ok: true }, AMBIGUOUS])
      assert.equal(after(body).rejectedBy, 'step_up_bypass_grace_window_open')
  })
})

describe('a readback row or a decision naming a failure is data, so no real violation is lost (@kernel)', () => {
  type Rec = Record<string, unknown>
  type Case = { readonly oracle: string; readonly input: Rec }
  const seed = (file: string): Case =>
    (
      JSON.parse(
        readFileSync(new URL(`./parity/corpus/${file}.json`, import.meta.url), 'utf8'),
      ) as { readonly c13Pins: readonly (Case & { readonly side: string })[] }
    ).c13Pins.find(p => p.side === 'tp')!
  /** The case with the JSON answers of `arms` edited, on the wire, in the record and in the transcript copy alike. */
  const judged = (
    c: Case,
    arms: readonly string[],
    edit: (body: unknown, arm: string) => unknown,
  ) => {
    const input = structuredClone(c.input)
    const round = input.transcript as Rec[]
    for (const arm of arms) {
      const x = input[arm] as Rec
      const was = typeof x.responseBody === 'string' ? JSON.parse(x.responseBody) : x.responseJson
      const body = edit(was, arm)
      const answer = { responseJson: body, responseBody: JSON.stringify(body) }
      Object.assign(x, answer)
      for (const t of round) if (t.exchangeId === x.exchangeId) Object.assign(t, answer)
    }
    return evaluateProtocolStateOracle({ oracle: c.oracle, input } as unknown as Parameters<
      typeof evaluateProtocolStateOracle
    >[0])
  }
  const CSRF = seed('tp-backfill-browser-csrf-json-write-tp')
  const MASS = seed('c13-fp-protocol-mass-assign-server-ignored')
  const ROWS = [
    { steps: [{ status: 'rejected' }] },
    { checks: [{ status: 'failed', message: 'disk full' }] },
    { log: [{ code: 404, message: 'Not found', path: '/x' }] },
  ]
  for (const row of ROWS) {
    const label = JSON.stringify(row)
    test(`TP twin: mass-assignment readbacks beside ${label}`, () => {
      const reads = ['beforeReadback', 'cleanTwinReadback', 'afterReadback']
      const v = judged(MASS, reads, b => ({ ...(b as Rec), ...row }))
      assert.equal(v.confirmed, true, v.reason)
    })
    test(`TP twin: CSRF readbacks beside ${label}`, () => {
      const v = judged(CSRF, ['beforeReadback', 'afterReadback'], b => ({ ...(b as Rec), ...row }))
      assert.equal(v.confirmed, true, v.reason)
    })
  }
  const listed = (nested: Rec) =>
    judged(CSRF, ['beforeReadback', 'afterReadback'], (b, arm) => {
      const other = { id: 'set-1', import: nested }
      return arm === 'afterReadback' ? [other, b] : [other]
    })
  test('TP twin: a list readback whose other row nests an errors map', () => {
    const v = listed({ errors: { name: ['blank'] } })
    assert.equal(v.confirmed, true, v.reason)
  })
  test('clean twin: a list readback nesting an exact failure envelope is no credited read', () =>
    assert.equal(listed({ success: false }).rejectedBy, 'csrf_bypass_readback_failed'))
  test('TP twin: a cross-site decision that answers its new state', () => {
    const v = judged(CSRF, ['validCsrfControl', 'crossOriginProbe'], () => ({ status: 'rejected' }))
    assert.equal(v.confirmed, true, v.reason)
  })
  test('clean twin: a write answered by an exact refusal is never credited', () => {
    const v = judged(CSRF, ['crossOriginProbe'], () => ({ ok: false, error: 'refused' }))
    assert.equal(v.rejectedBy, 'csrf_bypass_probe_rejected')
  })
})
