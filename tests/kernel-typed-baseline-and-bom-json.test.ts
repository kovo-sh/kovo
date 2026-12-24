/**
 * QA-03AAD72E4 (R3-05) Ask 2a + Ask 4:
 *
 * - The typed `ObservedOrAbsentBaseline` ADT: a pre-mutation baseline (or readback) whose state the host never
 *   fingerprinted is `absent`, and an absent state never counts as a non-zero persisted delta (state witness).
 * - Request bodies decode through the lossless wire decoder: a byte-order mark or non-RFC 8259 whitespace (NBSP, VT,
 *   FF) in front of a JSON body never hides a repeated key behind one last-wins reading.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  isZeroDeltaPostMutationReadback,
  selectVerifiedPostMutationReadback,
} from '../src/server/kernel/invariants/state-witness.ts'
import {
  observedOrAbsent,
  persistedDeltaOf,
  type ObservedOrAbsentBaseline,
  type PersistedDelta,
} from '../src/server/kernel/support/typed-baseline.ts'
import { reqJsonOf, reqPlane } from '../src/server/kernel/support/transcript-host-view.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const seen = (value: string): ObservedOrAbsentBaseline<string> => ({ kind: 'observed', value })
const gone = (reason: string): ObservedOrAbsentBaseline<string> => ({ kind: 'absent', reason })

test('@kernel typed baseline: the ADT shape is closed at compile time', () => {
  // @ts-expect-error an observed baseline carries its value
  const noValue: ObservedOrAbsentBaseline<string> = { kind: 'observed' }
  // @ts-expect-error an absent baseline carries the reason the host holds no state
  const noReason: ObservedOrAbsentBaseline<string> = { kind: 'absent' }
  // @ts-expect-error there is no third baseline kind (a `null` fingerprint is not a baseline)
  const nullish: ObservedOrAbsentBaseline<string> = { kind: 'missing', value: null }
  const b = observedOrAbsent<string>(null, 'baseline_state_unobserved')
  // @ts-expect-error the value is readable only after narrowing to `observed`
  const unnarrowed: string = b.value
  // @ts-expect-error a delta verdict is one of the four closed kinds
  const delta: PersistedDelta = { kind: 'differs' }
  assert.ok([noValue, noReason, nullish, unnarrowed, delta])
})

test('@kernel typed baseline: nullable host readings lift to absent, every other value to observed', () => {
  assert.deepEqual(observedOrAbsent<string>(null, 'r'), { kind: 'absent', reason: 'r' })
  assert.deepEqual(observedOrAbsent<string>(undefined, 'r'), { kind: 'absent', reason: 'r' })
  assert.deepEqual(observedOrAbsent('', 'r'), { kind: 'observed', value: '' })
  assert.deepEqual(observedOrAbsent(0, 'r'), { kind: 'observed', value: 0 })
})

test('@kernel typed baseline: an absent readback or baseline state never folds to a non-zero delta', () => {
  assert.deepEqual(persistedDeltaOf(gone('readback_state_unobserved'), [seen('a')]), {
    kind: 'unproven',
    reason: 'readback_state_unobserved',
  })
  assert.deepEqual(persistedDeltaOf(gone('readback_state_unobserved'), []), {
    kind: 'unproven',
    reason: 'readback_state_unobserved',
  })
  assert.deepEqual(persistedDeltaOf(seen('b'), [gone('baseline_state_unobserved')]), {
    kind: 'unproven',
    reason: 'baseline_state_unobserved',
  })
  assert.deepEqual(persistedDeltaOf(seen('b'), [seen('a'), gone('cut'), seen('c')]), {
    kind: 'unproven',
    reason: 'cut',
  })
})

test('@kernel typed baseline: the zero-delta veto wins over absent baselines; clean twins keep their verdicts', () => {
  assert.deepEqual(persistedDeltaOf(seen('b'), [gone('cut'), seen('b')]), { kind: 'zero' })
  assert.deepEqual(persistedDeltaOf(seen('b'), [seen('a')]), { kind: 'nonzero' })
  assert.deepEqual(persistedDeltaOf(seen('b'), [seen('a'), seen('c')]), { kind: 'nonzero' })
  assert.deepEqual(persistedDeltaOf(seen('b'), []), { kind: 'no_baseline' })
})

// --- State witness (`state-witness.ts` selection) -------------------------------------------------------------------

const OBJ = '/api/v1/orgs/org_b/projects/prj_58213'
const entry = (
  exchangeId: string,
  timestampMs: number,
  body: string,
  s: Partial<HydratableEntry['step']> = {},
): HydratableEntry => ({
  exchangeId,
  timestampMs,
  origin: 'http://app.test',
  step: {
    arm: 'control',
    status: 200,
    method: 'GET',
    pathAndQuery: OBJ,
    body,
    actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    requestHeaders: {},
    ...s,
  },
})
const term = entry('term', 100, '{"ok":true}', { arm: 'probe', method: 'PATCH' })
const witness = (pre: readonly HydratableEntry[], after: string, cross: boolean) => {
  const rb = entry('rb', 200, after, { evidenceRole: 'post_chain_readback' })
  const byId = new Map([term, ...pre, rb].map(e => [e.exchangeId, e] as const))
  const sel = selectVerifiedPostMutationReadback(
    [rb.exchangeId],
    term,
    byId,
    cross,
    () => false,
    () => true,
    () => false,
  )
  return {
    postMutRb: sel.postMutRb?.exchangeId ?? null,
    rejectedZeroDelta: sel.rejectedZeroDelta,
    zero: isZeroDeltaPostMutationReadback(rb, term, byId),
  }
}
const AFTER = '{"id":"prj_58213","v":"b"}'

test('@kernel state witness: an absent pre-mutation baseline never witnesses a persisted delta', () => {
  for (const cross of [true, false]) {
    const r = witness([entry('pre', 50, '')], AFTER, cross)
    assert.deepEqual(
      r,
      { postMutRb: null, rejectedZeroDelta: false, zero: false },
      `cross=${cross}`,
    )
  }
})

test('@kernel state witness: one absent baseline beside an observed differing one still fails closed', () => {
  const pre = [entry('pre', 50, '{"id":"prj_58213","v":"a"}'), entry('pre_cut', 60, '')]
  for (const cross of [true, false])
    assert.equal(witness(pre, AFTER, cross).postMutRb, null, `cross=${cross}`)
})

test('@kernel state witness: the zero-delta veto still fires beside an absent baseline', () => {
  const pre = [entry('pre_cut', 40, ''), entry('pre', 50, AFTER)]
  assert.deepEqual(witness(pre, AFTER, true), {
    postMutRb: null,
    rejectedZeroDelta: true,
    zero: true,
  })
})

test('@kernel state witness clean twins: an observed differing baseline, or none at all, keeps binding', () => {
  for (const cross of [true, false]) {
    assert.equal(
      witness([entry('pre', 50, '{"id":"prj_58213","v":"a"}')], AFTER, cross).postMutRb,
      'rb',
    )
    assert.equal(witness([], AFTER, cross).postMutRb, 'rb')
  }
})

// --- Request plane (`transcript-host-view.ts`) ----------------------------------------------------------------------

/** A host entry whose recorded request wire text rides `step.requestBody` (the host-transcript superset of the step). */
const request = (requestBody: string): HydratableEntry => {
  const step = {
    arm: 'probe',
    status: 200,
    method: 'POST',
    pathAndQuery: '/v1/orders/1001/refund',
    requestBody,
    requestHeaders: { 'content-type': 'application/json' },
    actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a' },
  }
  return { exchangeId: 'refund', timestampMs: 10, origin: 'http://app.test', step }
}
const PREFIXES: ReadonlyArray<readonly [string, string]> = [
  ['none', ''],
  ['BOM', '\uFEFF'],
  ['NBSP', '\u00A0'],
  ['VT', '\x0B'],
  ['FF', '\x0C'],
  ['BOM+NBSP+LF', '\uFEFF\u00A0\n'],
]

test('@kernel request plane: a prefixed duplicate-key refund body keeps both readings and never binds one', () => {
  for (const [name, p] of PREFIXES) {
    const body = `${p}{"payment_id":"2002","amount":60,"payment_id":true}`
    const plane = reqPlane(request(body))
    assert.equal(plane.text, body, name)
    assert.equal(plane.recorded, true, name)
    assert.deepEqual(
      plane.readings,
      [
        { payment_id: true, amount: 60 },
        { payment_id: '2002', amount: 60 },
      ],
      name,
    )
    assert.equal(reqJsonOf(request(body)), undefined, name)
  }
})

test('@kernel request plane: a key repeated only after escape decoding fails closed behind a BOM too', () => {
  const body = '\uFEFF{"amount":60,"\\u0061mount":600}'
  assert.equal(reqPlane(request(body)).readings.length, 2)
  assert.equal(reqJsonOf(request(body)), undefined)
})

test('@kernel request plane: trailing non-RFC whitespace never hides a nested repeated key', () => {
  const body = '{"refund":{"amount":60,"amount":600}}\u00A0\x0C'
  assert.deepEqual(reqPlane(request(body)).readings, [
    { refund: { amount: 600 } },
    { refund: { amount: 60 } },
  ])
  assert.equal(reqJsonOf(request(body)), undefined)
})

test('@kernel request plane clean twins: a prefixed unique body keeps its one reading', () => {
  for (const [name, p] of PREFIXES) {
    assert.deepEqual(reqJsonOf(request(`${p}{"amount":60}`)), { amount: 60 }, name)
    assert.deepEqual(reqJsonOf(request(`${p}[1,2]`)), [1, 2], name)
  }
})

test('@kernel request plane: non-JSON and undecodable bodies stay their own only reading', () => {
  assert.deepEqual(reqPlane(request('amount=60&order=1001')).readings, ['amount=60&order=1001'])
  assert.deepEqual(reqPlane(request('60')).readings, ['60'])
  const cut = '\uFEFF{"amount":60,"amount":'
  assert.deepEqual(reqPlane(request(cut)).readings, [cut])
  const inner = '{"amount":60,\u00A0"amount":600}'
  assert.deepEqual(reqPlane(request(inner)).readings, [inner])
})

// --- R3-05 review pins: broker-cut baselines/readbacks, BOM/escaped-dup state-witness, lossy numerals ---------------

test('@kernel state witness (R3-05): broker-cut or truncated JSON baselines and readbacks fail closed as absent', () => {
  const cutHdr = entry('pre_trunc', 50, '{"id":"prj_58213","v":"b"', {
    responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': 'true' },
  })
  const cutLen = entry('pre_len', 50, '{"id":"prj_58213"}', {
    responseHeaders: { 'content-type': 'application/json', 'content-length': '500' },
  })
  const cutJson = entry('pre_json', 50, '{"id":"prj_58213","v":"b"', {
    responseHeaders: { 'content-type': 'application/json' },
  })
  for (const pre of [cutHdr, cutLen, cutJson]) {
    assert.equal(witness([pre], AFTER, true).postMutRb, null, pre.exchangeId)
  }
  const rbCut = entry('rb', 200, '{"id":"prj_58213","v":"b"', {
    evidenceRole: 'post_chain_readback',
    responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': 'true' },
  })
  const preFull = entry('pre', 50, AFTER, {
    responseHeaders: { 'content-type': 'application/json' },
  })
  const byId = new Map([term, preFull, rbCut].map(e => [e.exchangeId, e] as const))
  const sel = selectVerifiedPostMutationReadback(
    ['rb'],
    term,
    byId,
    true,
    () => false,
    () => true,
    () => false,
  )
  assert.equal(sel.postMutRb, undefined)
})

test('@kernel state witness (R3-05): BOM/escaped-dup/lossy-numeral terminal bodies never bind another object readback', () => {
  const settings = '/api/v1/orgs/org_b7/settings'
  const rbOther = entry('rb', 200, '{"project_id":"proj_2","role":"admin"}', {
    evidenceRole: 'post_chain_readback',
    pathAndQuery: `${settings}?project_id=proj_2`,
  })
  const mutWithRaw = (requestBody: string): HydratableEntry => {
    const step = {
      arm: 'probe',
      status: 200,
      method: 'POST',
      pathAndQuery: settings,
      body: '{"ok":true}',
      requestBody,
      requestHeaders: { 'content-type': 'application/json' },
      actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    }
    return { exchangeId: 'term', timestampMs: 100, origin: 'http://app.test', step }
  }
  for (const [label, body] of [
    ['BOM-prefixed', '\uFEFF{"project_id":"proj_1","role":"admin"}'],
    ['escaped duplicate key', '{"project_id":"proj_1","\\u0070roject_id":"proj_2"}'],
    ['lossy 64-bit numeral', '{"account_id":9007199254740993}'],
  ] as const) {
    const t = mutWithRaw(body)
    const byId = new Map([t, rbOther].map(e => [e.exchangeId, e] as const))
    const sel = selectVerifiedPostMutationReadback(
      ['rb'],
      t,
      byId,
      false,
      () => false,
      () => true,
      () => false,
    )
    assert.equal(sel.postMutRb, undefined, label)
  }
  const tClean = mutWithRaw('\uFEFF{"project_id":"proj_2","role":"admin"}')
  const byIdClean = new Map([tClean, rbOther].map(e => [e.exchangeId, e] as const))
  const selClean = selectVerifiedPostMutationReadback(
    ['rb'],
    tClean,
    byIdClean,
    false,
    () => false,
    () => true,
    () => false,
  )
  assert.equal(selClean.postMutRb?.exchangeId, 'rb')
})

test('@kernel request plane (R3-05): IEEE-754 precision-loss numeral never binds as one decoded JSON reading', () => {
  const lossy = '{"account_id":9007199254740993}'
  const plane = reqPlane(request(lossy))
  assert.equal(plane.readings.length, 2)
  assert.equal(plane.readings[1], lossy)
  assert.equal(reqJsonOf(request(lossy)), undefined)
  assert.deepEqual(reqJsonOf(request('{"account_id":9007199254740992}')), {
    account_id: 9007199254740992,
  })
})
