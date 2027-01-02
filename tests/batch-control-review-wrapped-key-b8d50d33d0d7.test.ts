// @kernel @fixes pmr-b8d50d33d0d7
/**
 * Independent R3-05 review: the key a keyed control shares with an earlier refused request counts whichever side wraps
 * it (the control's own header, or the earlier answer), and also when a JSON number spells it past double precision.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Exchange = CorpusCase['exchanges'][number]
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const PINS = ['control-parameterised-key', 'answered-wrapped-key', 'rounded-numeral-key'].map(
  n => `r305-review-batch-${n}-b8d50d33d0d7-fp`,
)
const PIN = byId(PINS[0]!)
const NUMERAL = byId(PINS[2]!)
const named = (key: string) => ({ 'idempotency-key': key })

/** `pin` with its earlier delete and its single-record control patched. */
const confirms = (
  pin: CorpusCase,
  earlier: (x: Exchange) => Partial<Exchange>,
  control: (x: Exchange) => Partial<Exchange> = () => ({}),
): boolean =>
  replayCase({
    ...pin,
    exchanges: pin.exchanges.map((x, i) => {
      if (i === 0) return { ...x, ...earlier(x) }
      return i === 1 ? { ...x, ...control(x) } : x
    }),
  }).confirmed
/** The earlier delete sent `first`; the control sent, and its answer echoes, `then`. */
const afterKey = (first: string, then: string): boolean =>
  confirms(
    PIN,
    x => ({ requestHeaders: { ...x.requestHeaders, ...named(first) } }),
    x => ({
      requestHeaders: { ...x.requestHeaders, ...named(then) },
      responseHeaders: { ...x.responseHeaders, ...named(then) },
    }),
  )

test('FP: every pinned round rejects', () => {
  for (const id of PINS) assert.equal(replayCase(byId(id)).confirmed, false, id)
})

test('a control that wraps an earlier key refuses; one that wraps another key confirms', () => {
  const wraps: readonly ((k: string) => string)[] = [
    k => `"${k}";v=1`,
    k => `${k};v=1`,
    k => `token ${k}`,
    k => k.replace('-', '%2D'),
  ]
  for (const wrap of wraps) {
    for (const first of ['op-7f31c2', '"OP-7F31C2"', '"op-7f31c2";v=2'])
      assert.equal(afterKey(first, wrap('op-7f31c2')), false, `${first} ${wrap('op-7f31c2')}`)
    assert.equal(afterKey('op-19ab44', wrap('op-7f31c2')), true, wrap('op-7f31c2'))
  }
  assert.equal(afterKey('token op-7f31c2', '"op-7f31c2";v=1'), false)
  assert.equal(afterKey('order:1:read', 'order:2:read'), true, 'scoped keys that differ')
})

test('an earlier answer that wraps the control key refuses; one naming another key confirms', () => {
  const pin = byId(PINS[1]!)
  const answered = (key: string): boolean =>
    confirms(pin, x => ({ responseHeaders: { ...x.responseHeaders, ...named(key) } }))
  for (const key of ['op-7f31c2', 'token op-7f31c2', 'org-a:delete:op-7f31c2'])
    assert.equal(answered(key), false, key)
  for (const key of ['op-19ab44', '"op-19ab44";v=1', 'op-7f31c2-delete'])
    assert.equal(answered(key), true, key)
})

test('a numeral key compares by its wire digits', () => {
  const body = (n: string) => ({ requestJson: `{"action":"delete","idempotency_key":${n}}` })
  assert.equal(
    confirms(NUMERAL, () => body('12345678901234567891')),
    false,
  )
  assert.equal(
    confirms(NUMERAL, () => body('12345678901234567892')),
    true,
  )
})
