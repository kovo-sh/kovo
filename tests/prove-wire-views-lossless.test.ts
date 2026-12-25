/**
 * C60 H0a: coding-prove wire views keep raw host facts — ordered repeated query pairs, the raw request body bytes
 * (repeated JSON keys intact, never replaced by the folded `requestJson`), and the recorded `seq` plus real host
 * order stamps.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  kernelBodySourceOf,
  kernelOrderOf,
  kernelWireCoreOf,
  queryPairsOf,
  queryPairsOfPathAndQuery,
  queryRecordOf,
  type RoundOrderAxis,
  toRbacExchange,
  toTenancyExchange,
} from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import {
  newRoundOrderClock,
  afterPreRound,
  recordHostOrder,
  roundHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import { requestTargetsOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const DUP_KEY_BODY = '{"owner":"a","owner":"b"}'

function recorded(over: Partial<RecordedProveExchange> = {}): RecordedProveExchange {
  const url = new URL('http://app.test/items?id=1&id=2&x=y')
  return {
    exchangeId: 'x7',
    seq: 7,
    origin: url.origin,
    method: 'POST',
    path: url.pathname,
    pathAndQuery: `${url.pathname}${url.search}`,
    query: queryRecordOf(url),
    rawRequestUrl: url.href,
    rawRequestHeaders: {},
    rawRequestBody: DUP_KEY_BODY,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: DUP_KEY_BODY,
    requestJson: JSON.parse(DUP_KEY_BODY),
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  }
}

describe('c60 H0a lossless wire views', () => {
  test('repeated query keys keep every value in wire order', () => {
    const url = new URL('http://app.test/items?id=1&id=2&x=y#frag')
    const want = [
      ['id', '1'],
      ['id', '2'],
      ['x', 'y'],
    ]
    assert.deepEqual(queryPairsOf(url), want)
    assert.deepEqual(queryPairsOfPathAndQuery('/items?id=1&id=2&x=y#frag'), want)
    assert.deepEqual(queryPairsOfPathAndQuery('/items'), [])
    // The kernel-facing record stays the documented last-wins projection until H0b.
    assert.deepEqual(queryRecordOf(url), { id: '2', x: 'y' })
    // Request targets read the lossless pairs: the first repeated value is a target too.
    const targets = requestTargetsOf(recorded())
    assert.ok(targets.includes('1') && targets.includes('2'), 'both id values are targets')
  })

  test('raw request body with repeated JSON keys reaches the kernel views verbatim', () => {
    const ex = recorded()
    assert.equal(toTenancyExchange(ex, hopCustody(ex)).requestBody, DUP_KEY_BODY)
    assert.equal(toRbacExchange(ex).requestBody, DUP_KEY_BODY)
    // Host-encoded structure fills in only when no wire bytes exist (e.g. a frame-less WS upgrade).
    const frames = [{ dir: 'out', text: 'hi' }]
    const noWire = recorded({ requestBody: undefined, requestJson: frames })
    assert.deepEqual(toTenancyExchange(noWire, hopCustody(noWire)).requestBody, frames)
  })

  test('recorded seq and real host order stamps are forwarded, never renumbered', () => {
    const state = { hostClock: newRoundOrderClock() } as RoundState
    recordHostOrder(state, 'x7', 3, 9)
    const ex = recorded()
    assert.equal(toTenancyExchange(ex, hopCustody(ex)).seq, 7)
    const view = { ...toRbacExchange(ex), ...roundHostOrder(state, ex.exchangeId) }
    assert.equal(view.seq, 7)
    assert.deepEqual([view.sentOrder, view.doneOrder], [3, 9])
    // Pre-round shift keeps the real stamps' order; an undispatched exchange stays unstamped.
    assert.deepEqual(afterPreRound(roundHostOrder(state, 'x7'), 1), { sentOrder: 4, doneOrder: 10 })
    assert.deepEqual(roundHostOrder(state, 'x8'), { sentOrder: null, doneOrder: null })
  })

  test('the wire core reads the fact log raw wire when recorded, else the masked recording', () => {
    const ex = recorded({ requestBody: '{"t":"<masked>"}', responseBody: '<masked>' })
    const masked = kernelWireCoreOf(ex, kernelBodySourceOf(undefined))
    assert.deepEqual([masked.requestBody, masked.responseBody], ['{"t":"<masked>"}', '<masked>'])
    const fact = {
      requestHeaders: { 'x-raw': '1' },
      responseHeaders: { 'x-raw': '2' },
      rawRequestBody: '',
      rawResponseBody: null,
    } as unknown as Parameters<typeof kernelBodySourceOf>[0]
    const raw = kernelWireCoreOf(ex, kernelBodySourceOf(fact))
    assert.deepEqual(
      [raw.requestHeaders, raw.responseHeaders],
      [{ 'x-raw': '1' }, { 'x-raw': '2' }],
    )
    // An empty raw body is a real recording; only an absent plane falls back to the recorded exchange.
    assert.deepEqual([raw.requestBody, raw.responseBody], ['', '<masked>'])
    assert.deepEqual([raw.exchangeId, raw.seq, raw.status], ['x7', 7, 200])
  })

  test('each order axis yields its own stamps and an undispatched hop stays unstamped', () => {
    const state = { hostClock: newRoundOrderClock() } as RoundState
    recordHostOrder(state, 'x7', 3, 9)
    const unstamped = { sentOrder: null, doneOrder: null }
    const shifted = (id: string) =>
      kernelOrderOf({ kind: 'shifted_witness', order: roundHostOrder(state, id), shift: 5 }, id)
    assert.deepEqual(kernelOrderOf({ kind: 'round_tick', state }, 'x7'), {
      sentOrder: 3,
      doneOrder: 9,
    })
    assert.deepEqual(kernelOrderOf({ kind: 'round_tick', state }, 'x8'), unstamped)
    assert.deepEqual(shifted('x7'), { sentOrder: 8, doneOrder: 14 })
    assert.deepEqual(shifted('x8'), unstamped)
    const stamps = {
      seq: 100,
      factLogSeq: 100,
      sentOrder: 399,
      doneOrder: 400,
      stateUniverse: { kind: 'unattested' },
    } as const
    assert.deepEqual(kernelOrderOf({ kind: 'run_axis', stamps }, 'x7'), stamps)
    // @ts-expect-error a run-wide stamp never enters a single-round fact view
    const roundAxis: RoundOrderAxis = { kind: 'run_axis', stamps }
    assert.deepEqual(kernelOrderOf(roundAxis, 'x7'), stamps)
  })
})
