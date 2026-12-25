// @kernel
/**
 * C60-S5B (<1s, $0): the shared `protocol-state` arm adapter (`protocol_state_arms` seal source) and its first consumer,
 * the readback views of `protocol-state-readback.ts`.
 *   - The adapter seals the lossless raw request / response bodies over the host's pre-parsed records and threads the
 *     prove host's `[sentOrder, doneOrder]` stamps into the view (a straddling arm is `overlapping`, a half-stamped
 *     arm `unordered`); the outcome-oracle source never reads stamps.
 *   - The readback views read payloads and operations only through the sealed view: a body cut at the capture boundary
 *     or repeating a JSON key never decodes, and a control whose raw request body repeats a key never binds.
 *   - The host plumbing (`protocolArmWireOf`) hands the kernel the wire request body and the round's host stamps.
 * The rejecting corpus cases `r305-c60-s5b-protocol-state-readback-straddle-fp` and the R3-05 review pin
 * `r305-c60-s5b-protocol-state-record-raw-disagree-fp` (and their s5bPins) are run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type {
  EvidenceView,
  ProtocolStateSealExchange,
  SealCustody,
} from '../src/server/kernel/evidence-view/types.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  armOperation,
  readbackPayloadOf,
  type ProtocolReadArm,
} from '../src/server/kernel/oracles/protocol-state-readback.ts'
import {
  bindEvidence,
  operationBindingSuffix,
} from '../src/server/kernel/support/evidence-binding.ts'
import { protocolArmWireOf } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-s5b-protocol-state-readback-straddle-fp'
/** R3-05 review pin: a pre-parsed record disagreeing with the complete raw readback wire never credits. */
const REVIEW_CASE_ID = 'r305-c60-s5b-protocol-state-record-raw-disagree-fp'
/** R3-05 review pin (round 2): a control whose raw wire body repeats the operation key never binds (csrf_bypass). */
const REVIEW2_CASE_ID = 'r305-c60-s5b-protocol-state-control-raw-repeated-op-fp'
const EPOCH = Object.freeze({ id: 'c60-s5b-test' })
const ORIGIN = 'https://app.example.test'

function arm(id: string, seq: number, over: Partial<ProtocolReadArm> = {}): ProtocolReadArm {
  return {
    exchangeId: id,
    armIdentity: PRE_W1_ARM_IDENTITY,
    seq,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/v1/users/me',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    ...over,
  }
}

function seal(
  arms: readonly ProtocolStateSealExchange[],
  custody: SealCustody = 'live_custody',
): EvidenceView {
  return sealLiveEvidenceView({
    kind: 'protocol_state_arms',
    epoch: EPOCH,
    custody,
    exchanges: arms,
  })
}

function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const r = view.ref(id)
  assert.ok(!('kind' in r), `${id} must seal`)
  return r
}

const RAW_REPEATED = '{"role":"user","role":"admin"}'

test('protocol_state_arms adapter: raw bodies win over pre-parsed records and stay lossless', () => {
  const view = seal([
    arm('w', 1, {
      method: 'PATCH',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: RAW_REPEATED,
      requestJson: { role: 'admin' },
      responseBody: '{"ok":true}',
      responseJson: { ok: true },
    }),
    arm('cut', 2, {
      responseHeaders: { 'content-type': 'application/json', 'content-length': '64' },
      responseBody: '{"role":"admin"}',
      responseJson: { role: 'admin' },
    }),
  ])
  const w = refOf(view, 'w')
  const body = view.rawBodyText(w, 'request')
  assert.ok(!('kind' in body))
  assert.equal(view.read(body), RAW_REPEATED, 'the wire body, never the folded record')
  const walk = view.walkPayload(w, 'request', 'admin')
  assert.ok(
    walk.kind === 'unwalked' && walk.fact.kind === 'contradicted',
    'a repeated key has two readings',
  )
  const cut = refOf(view, 'cut')
  assert.deepEqual(view.rawBodyText(cut, 'response'), {
    kind: 'unobserved',
    suffix: 'envelope_truncated',
  })
  assert.equal(view.envelope(cut).kind, 'truncated')
  // A status-less arm never seals: citing it is an explicit absent envelope, never a ref.
  const none = seal([arm('none', 1, { status: null })])
  assert.deepEqual(none.ref('none'), { kind: 'unobserved', suffix: 'envelope_absent' })
})

test('protocol_state_arms adapter: host [sentOrder, doneOrder] stamps order and place arms (fail closed)', () => {
  const open = arm('open', 1, { sentOrder: 2, doneOrder: 3 })
  const inside = arm('inside', 2, { sentOrder: 4, doneOrder: 5 })
  const straddle = arm('straddle', 3, { sentOrder: 1, doneOrder: 6 })
  const close = arm('close', 4, { sentOrder: 7, doneOrder: 8 })
  const half = arm('half', 5, { sentOrder: 9, doneOrder: null })
  const view = seal([open, inside, straddle, close, half])
  const [o, i, s, c, h] = ['open', 'inside', 'straddle', 'close', 'half'].map(id => refOf(view, id))
  const window = { open: o!, close: c! }
  assert.equal(view.order(o!, i!), 'before')
  assert.equal(view.order(c!, i!), 'after')
  assert.equal(view.order(o!, s!), 'concurrent', 'sent before the open completed, done after it')
  assert.equal(view.placeIn(i!, window), 'inside')
  assert.equal(view.placeIn(s!, window), 'overlapping', 'a straddling arm is never inside')
  assert.equal(view.order(o!, h!), 'unordered', 'a half-stamped arm is never ordered')
  // Unstamped arms: live custody never orders them; the legacy host-window rule keeps the seq fallback only when
  // every compared arm is unstamped (a mixed comparison stays unordered).
  const bare = [arm('a', 1), arm('b', 2), arm('t', 3, { sentOrder: 1, doneOrder: 2 })]
  const live = seal(bare)
  assert.equal(live.order(refOf(live, 'a'), refOf(live, 'b')), 'unordered')
  const legacy = seal(bare, 'legacy_host_window')
  assert.equal(legacy.order(refOf(legacy, 'a'), refOf(legacy, 'b')), 'before')
  assert.equal(legacy.order(refOf(legacy, 'a'), refOf(legacy, 't')), 'unordered')
  // The outcome-oracle source never reads stamps, even when an arm happens to carry them.
  const outcome = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: EPOCH,
    custody: 'live_custody',
    exchanges: [open, inside],
  })
  assert.equal(outcome.order(refOf(outcome, 'open'), refOf(outcome, 'inside')), 'unordered')
})

test('readback views read payloads through the sealed view (truncated / repeated-key bodies never credit)', () => {
  const full = '{"id":"u-7","role":"admin"}'
  const headers = (n: number) => ({
    'content-type': 'application/json',
    'content-length': String(n),
  })
  const complete = arm('ok', 1, {
    responseHeaders: headers(full.length),
    responseBody: full,
    responseJson: { id: 'u-7', role: 'admin' },
  })
  assert.deepEqual(readbackPayloadOf(complete), { id: 'u-7', role: 'admin' })
  const cut = { ...complete, responseHeaders: headers(full.length + 30) }
  assert.equal(
    readbackPayloadOf(cut),
    undefined,
    'a body cut at the capture boundary never decodes',
  )
  const repeated = '{"id":"u-7","role":"user","role":"admin"}'
  const twoReadings = {
    ...complete,
    responseHeaders: headers(repeated.length),
    responseBody: repeated,
  }
  assert.equal(readbackPayloadOf(twoReadings), undefined, 'a repeated JSON key has two readings')
  // A record-only arm (no raw text kept) still reads its record (offline fixtures): it is the record's own encoding.
  const recordOnly = arm('rec', 2, { responseJson: { id: 'u-7', role: 'user' } })
  assert.deepEqual(readbackPayloadOf(recordOnly), { id: 'u-7', role: 'user' })
  // Raw wire text wins over a disagreeing record.
  const disagree = { ...complete, responseJson: { id: 'u-7', role: 'owner' } }
  assert.deepEqual(readbackPayloadOf(disagree), { id: 'u-7', role: 'admin' })
  assert.equal(readbackPayloadOf(arm('none', 3, { status: null, responseBody: full })), undefined)
})

test('armOperation binds the control operation from its sealed raw request body', () => {
  const write = (id: string, seq: number, over: Partial<ProtocolReadArm>) =>
    arm(id, seq, {
      method: 'POST',
      pathAndQuery: '/api/v1/items',
      requestHeaders: { 'content-type': 'application/json' },
      ...over,
    })
  const probe = write('p', 3, { requestBody: '{"name":"a"}', requestJson: { name: 'a' } })
  const same = write('c', 1, { requestBody: '{"name":"b"}', requestJson: { name: 'b' } })
  assert.equal(operationBindingSuffix(bindEvidence([armOperation(probe, same)])), null)
  // The folded record shows one reading; the wire body repeats the key: the operation is unobserved, never bound.
  const folded = write('f', 2, {
    requestBody: '{"name":"b","name":"c"}',
    requestJson: { name: 'c' },
  })
  assert.equal(
    operationBindingSuffix(bindEvidence([armOperation(probe, folded)])),
    'operation_unobserved',
  )
  // Record-only arms (offline fixtures) keep binding through the record's own encoding.
  const recordOnly = write('r', 1, { requestJson: { name: 'b' } })
  assert.equal(operationBindingSuffix(bindEvidence([armOperation(probe, recordOnly)])), null)
  const other = write('o', 1, { pathAndQuery: '/api/v1/other', requestJson: { name: 'b' } })
  assert.equal(
    operationBindingSuffix(bindEvidence([armOperation(probe, other)])),
    'operation_unbound',
  )
})

test('protocolArmWireOf hands the kernel the wire request body and the round host stamps', () => {
  const state = { hostClock: newRoundOrderClock() } as RoundState
  recordHostOrder(state, 'x1', 3, 4)
  assert.deepEqual(protocolArmWireOf(state, { exchangeId: 'x1', requestBody: '{"a":1,"a":2}' }), {
    requestBody: '{"a":1,"a":2}',
    sentOrder: 3,
    doneOrder: 4,
  })
  assert.deepEqual(protocolArmWireOf(state, { exchangeId: 'x2', requestBody: undefined }), {
    sentOrder: null,
    doneOrder: null,
  })
})

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: unknown
}

for (const id of [CASE_ID, REVIEW_CASE_ID, REVIEW2_CASE_ID])
  test(`corpus ${id} s5bPins (real kernel)`, () => {
    const c = JSON.parse(readFileSync(join(ROOT, 'tests/parity/corpus', `${id}.json`), 'utf8')) as {
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly s5bPins: readonly Pin[]
    }
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.s5bPins.some(p => p.side === 'fp') && c.s5bPins.some(p => p.side === 'tp'))
    for (const p of c.s5bPins) {
      const v = evaluateProtocolStateOracle(p as never)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
