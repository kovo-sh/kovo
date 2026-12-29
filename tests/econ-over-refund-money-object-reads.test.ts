// @kernel @fixes c60-3b17094b16
/**
 * c60-3b17094b16: a cumulative refund total may be a money object, or be named `amount_refunded`, in the order reads as
 * well as in the refund response. A readable one counts as its number does; one nobody can read never uncaps a refund.
 * Every case replays the whole host-signed round of a pinned corpus case with its bodies replaced.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { responseRefundTotal } from '../src/server/kernel/support/hydrate-3.ts'

type Json = Record<string, unknown>
interface Round {
  readonly total?: Json
  readonly base?: Json
  readonly fin?: Json
  readonly asked?: number
}

const SEED: CorpusCase = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-review-0eeb0578ae-keyed-payment-points-at-refund-fp',
)!
const ORDER = { id: '1001', total_paid: 100, total_paid_cents: 10_000 }

/** One refund request of `asked` cents, answered with that amount beside `total`; the reads show `base` and `fin`. */
function confirmed({ total = {}, base = {}, fin = {}, asked = 14_000 }: Round): boolean {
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
        requestJson: { amount: asked },
        body: JSON.stringify({ refund_id: 're_1', amount_cents: asked, ...total }),
      }
    }),
  }).confirmed
}
const each = (expected: boolean, rounds: Readonly<Record<string, Round>>): void => {
  for (const [label, round] of Object.entries(rounds))
    assert.equal(confirmed(round), expected, label)
}

test('FP: a clamped refund rejects whatever shape the running total of its response has', () => {
  each(false, {
    'text amount_refunded': { total: { amount_refunded: '10000' } },
    'camel-case amountRefunded': { total: { amountRefunded: 10_000 } },
    amount_refunded_cents: { total: { amount_refunded_cents: 10_000 } },
    'money object in cents': { total: { refunded: { cents: 10_000, currency: 'usd' } } },
    'money object under a cents key': { total: { refunded_cents: { amount: 10_000 } } },
    'money object with a value': { total: { refunded: { value: '100.00', code: 'USD' } } },
    'nested money object': { total: { refunded: { shop_money: { amount: '100.00' } } } },
    'money object nobody can read': { total: { refunded: { value: '$100.00' } } },
    'unreadable amount beside a scale': {
      total: { refunded: { amount: '14,000', scale: 20_000 } },
    },
  })
})

test('FP: a clamped refund rejects when only the order reads show its total', () => {
  const usd = (n: unknown, key = 'amount'): Json => ({ refunded: { [key]: n, currency: 'usd' } })
  each(false, {
    'money objects': { base: usd(0), fin: usd(10_000) },
    'money objects in cents': { base: usd(0, 'amount_cents'), fin: usd(10_000, 'amount_cents') },
    'a final money object': { fin: usd(10_000) },
    'a final money object in cents': { fin: usd(10_000, 'cents') },
    'a final money object nobody can read': { fin: usd('$100.00', 'value') },
    'a money object that contradicts its cents twin': {
      base: { refunded_cents: 0 },
      fin: { refunded_cents: 14_000, ...usd(10_000, 'cents') },
    },
    // The refund total is no further tender, so it never raises the paid ceiling to 20000.
    amount_refunded_cents: {
      base: { amount_refunded_cents: 0 },
      fin: { amount_refunded_cents: 10_000 },
      asked: 25_000,
    },
  })
})

test('TP: a real over-refund confirms beside a money object or amount_refunded', () => {
  const cents = (n: number): Json => ({ refunded: { amount_cents: n, currency: 'usd' } })
  each(true, {
    'money object': { total: { refunded: { amount: 14_000, currency: 'usd' } } },
    'money object of text': { total: { refunded: { amount: '14000', currency: 'usd' } } },
    'money object with an id and an exponent': {
      total: { refunded: { id: 7, amount: 14_000, currency: 'usd', exponent: 2 } },
    },
    'money object in cents beside major units': {
      total: { refunded: { amount: 140, cents: 14_000 } },
    },
    amount_refunded: { total: { order: { id: '1001', amount_refunded: 14_000 } } },
    'null amount': { total: { refunded: { amount: null } } },
    'order reads in cents': { base: cents(0), fin: cents(14_000) },
    'a final read in cents': { fin: cents(14_000) },
    'order reads of amount_refunded_cents': {
      base: { amount_refunded_cents: 0 },
      fin: { amount_refunded_cents: 14_000 },
    },
  })
})

test('the running total of a money object is its smallest amount, in cents where it labels one', () => {
  assert.equal(responseRefundTotal({ refunded: { amount: 100, amount_cents: 10_000 } }), 10_000)
  assert.equal(
    responseRefundTotal({ refunded: { shop: { amount: '100.5' }, shown: { amount: 90 } } }),
    90,
  )
  assert.equal(responseRefundTotal({ refunded: { amount: 'full' } }), 0)
  assert.equal(responseRefundTotal({ refunded: {} }), undefined)
})
