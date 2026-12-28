// @kernel @fixes c60-4c7a535f2d
/**
 * c60-4c7a535f2d: a refund response may write its cumulative refund total as decimal text (a SQL driver returns a
 * `bigint` sum as a string beside an `int` column as a number). That total caps the refund amounts as its numeric twin
 * does, and text that is no plain decimal never leaves them uncapped.
 * Every case replays the whole host-signed round of a pinned corpus case with its bodies replaced.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { responseRefundTotal } from '../src/server/kernel/support/hydrate-3.ts'

type Json = Record<string, unknown>

const SEED: CorpusCase = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-review-0eeb0578ae-keyed-payment-points-at-refund-fp',
)!
const ORDER = { id: '1001', total_paid: 100, total_paid_cents: 10_000 }

/** One refund request of 14000 cents, answered with that amount beside `total`; the reads show `base` and `fin`. */
function confirmed(total: Json, base: Json = {}, fin: Json = {}): boolean {
  const answer = { refund_id: 're_1', amount_cents: 14_000, ...total }
  return replayCase({
    ...SEED,
    exchanges: SEED.exchanges.map(x => {
      if (x.id === 'r_base')
        return { ...x, body: JSON.stringify({ ...ORDER, state: 'paid', ...base }) }
      if (x.id === 'r_fin')
        return { ...x, body: JSON.stringify({ ...ORDER, state: 'refunded', ...fin }) }
      if (x.id !== 'r_a1') return x
      return {
        ...x,
        requestHeaders: { 'content-type': 'application/json' },
        requestJson: { amount: 14_000 },
        body: JSON.stringify(answer),
      }
    }),
  }).confirmed
}

test('FP: a refund clamped to the paid amount rejects when its running total is decimal text', () => {
  const clamped: Readonly<Record<string, Json>> = {
    'numeric cents (control)': { refunded_cents: 10_000 },
    'text cents': { refunded_cents: '10000' },
    'text cents with a scale': { refunded_cents: '10000.00' },
    'text camel-case cents': { refundedCents: '10000' },
    'text total_refunded_cents': { total_refunded_cents: '10000' },
    'text major units': { refunded: '100.00' },
    'text cents beside a text major twin': { refunded_cents: '10000', refunded: '100.00' },
    'text total on the enclosed order': { order: { id: '1001', refunded_cents: '10000' } },
    'the smaller of a numeric and a text total': {
      refunded_cents: 14_000,
      total_refunded_cents: '10000',
    },
  }
  for (const [label, total] of Object.entries(clamped)) assert.equal(confirmed(total), false, label)
})

test('fail closed: a text total that is no plain decimal never uncaps the refund', () => {
  const texts = [
    '',
    ' ',
    'full',
    'NaN',
    'Infinity',
    '10,000',
    '14,000',
    '0x36b0',
    '1.4e4',
    '-14000',
  ]
  for (const text of [...texts, ' 14000', '14000 ', '014000', '$140.00', '9007199254740993']) {
    assert.equal(confirmed({ refunded_cents: text }), false, `cents ${JSON.stringify(text)}`)
    assert.equal(confirmed({ refunded: text }), false, `major ${JSON.stringify(text)}`)
    assert.equal(
      confirmed({ refunded_cents: text, refunded: 14_000 }),
      false,
      `cents ${JSON.stringify(text)} beside a readable unlabelled total`,
    )
  }
})

test('TP: a refund whose text running total exceeds the paid amount confirms', () => {
  const over: Readonly<Record<string, Json>> = {
    'no running total (control)': {},
    'numeric cents (control)': { refunded_cents: 14_000 },
    'text cents': { refunded_cents: '14000' },
    'text cents with a scale': { refunded_cents: '14000.00' },
    'text cents beside a major twin': { refunded_cents: '14000', refunded: 140 },
    'text cents beside a text major twin': { refunded_cents: '14000', refunded: '140.00' },
    'text cents that count an earlier refund': { refunded_cents: '15000' },
    'null total': { refunded_cents: null },
  }
  for (const [label, total] of Object.entries(over)) assert.equal(confirmed(total), true, label)
})

test('TP: the order reads alone still prove an over-refund beside any text running total', () => {
  for (const text of ['14000', 'full'])
    assert.equal(
      confirmed({ refunded_cents: text }, { refunded_cents: 0 }, { refunded_cents: 14_000 }),
      true,
      text,
    )
})

test('FP: conserved order reads reject beside any text running total', () => {
  for (const text of ['10000', '14000', 'full'])
    assert.equal(
      confirmed({ refunded_cents: text }, { refunded_cents: 0 }, { refunded_cents: 10_000 }),
      false,
      text,
    )
})

test('the running total reads the same from text as from a number', () => {
  assert.equal(responseRefundTotal({ refunded_cents: '10000' }), 10_000)
  assert.equal(responseRefundTotal({ refunded: '100.50' }), 100.5)
  assert.equal(responseRefundTotal({ refunded_cents: 'full' }), 0)
  assert.equal(responseRefundTotal({ refund_id: 're_1', refunded: true }), undefined)
})
