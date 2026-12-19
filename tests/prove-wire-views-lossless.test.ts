/**
 * C60 H0a: coding-prove wire views keep raw host facts — ordered repeated query pairs, the raw request body bytes
 * (repeated JSON keys intact, never replaced by the folded `requestJson`), and the recorded `seq` plus real host
 * order stamps.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  queryPairsOf,
  queryPairsOfPathAndQuery,
  queryRecordOf,
  toRbacExchange,
  toTenancyExchange,
} from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import {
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
    const state = {} as RoundState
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
})
