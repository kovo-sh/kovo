// @kernel @fixes kernel-r305-qa-recall-b1efc6-98c6fa2c7942-p0-86159ec65f
/**
 * R3-05 review of d4b14548f16a: cents labels that only the order reads show (refund rows, a running total of the
 * customer, a remaining amount) also bound the growth of an unlabelled order total. Labels both reads show alike (prices
 * of order lines) say nothing about the growth, and labels that explain it in major units still confirm.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'

const PIN = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-review-37f6e887539-read-rows-both-units-fp',
)!
type Json = Record<string, unknown>

/** The pinned round with its order reads replaced; each of its two refunds echoes `amount` and 100 is paid. */
const confirmed = (amount: number, base: Json, fin: Json): boolean => {
  const order = { id: '1001', total_paid: 100 }
  const bodies: Record<string, Json> = {
    r_base: { ...order, ...base },
    r_a1: { refund_id: 're_1', amount },
    r_a2: { refund_id: 're_2', amount },
    r_fin: { ...order, ...fin },
  }
  return replayCase({
    ...PIN,
    exchanges: PIN.exchanges.map(x => ({
      ...x,
      ...(x.requestJson === undefined ? {} : { requestJson: { amount } }),
      body: JSON.stringify(bodies[x.id]),
    })),
  }).confirmed
}
const cents = (...ns: readonly number[]): Json[] => ns.map(n => ({ amount_cents: n }))
const both = (...ns: readonly number[]): Json[] =>
  ns.map(n => ({ amount: n / 100, amount_cents: n }))
type Rounds = Readonly<Record<string, readonly [Json, Json]>>
const verdicts = (amount: number, rounds: Rounds, want: boolean): readonly string[] =>
  Object.entries(rounds).flatMap(([name, r]) => (confirmed(amount, ...r) === want ? [] : [name]))

test('FP: the pinned round rejects', () => {
  assert.equal(replayCase(PIN).confirmed, false)
})

test('FP: a conserved total in cents rejects when only the order reads label it', () => {
  const customer = (n: number): Json => ({ customer: { refunded_cents: n } })
  const rounds: Rounds = {
    'rows in both units': [{ refunded: 0 }, { refunded: 4000, refunds: both(2000, 2000) }],
    'rows net of a fee': [{ refunded: 0 }, { refunded: 4000, refunds: cents(1900, 1900) }],
    'label as text': [{ refunded: 0 }, { refunded: 4000, refunds: [{ amount_cents: '3900' }] }],
    'newest rows first': [
      { refunded: 1500, refunds: both(1500) },
      { refunded: 5500, refunds: both(2000, 2000, 1500) },
    ],
    'summary in both units': [{ refunded: 0 }, { refunded: 4000, refund: both(4000)[0] }],
    'running total of the customer': [
      { refunded: 0, ...customer(900000) },
      { refunded: 4000, ...customer(904000) },
    ],
    'remaining amount': [
      { refunded: 0, amount_cents: 10000 },
      { refunded: 4000, amount_cents: 6000 },
    ],
    'refunded lines in both units': [
      { refunded: 0, lines: both(2000) },
      { refunded: 4000, lines: both(2000) },
    ],
    'nested total on the final read only': [{}, { refund: { refunded: 4000, amount_cents: 3900 } }],
    'no total on any read': [{}, { refunds: cents(1900, 1900) }],
  }
  assert.deepEqual(verdicts(2000, rounds, false), [])
})

test('TP twin: two refunds of 70.00 confirm beside read labels that agree with them', () => {
  const lines = both(10000)
  const rounds: Rounds = {
    'no label': [{ refunded: 0 }, { refunded: 140 }],
    'rows in cents': [{ refunded: 0 }, { refunded: 140, refunds: cents(7000, 7000) }],
    'rows in both units': [{ refunded: 0 }, { refunded: 140, refunds: both(7000, 7000) }],
    'newest rows first': [
      { refunded: 10, refunds: both(1000) },
      { refunded: 150, refunds: both(7000, 7000, 1000) },
    ],
    'running total of the customer': [
      { refunded: 0, customer: { refunded_cents: 900000 } },
      { refunded: 140, customer: { refunded_cents: 914000 } },
    ],
    'prices of order lines': [
      { refunded: 0, lines },
      { refunded: 140, lines },
    ],
    'no total on any read': [{}, { refunds: both(7000, 7000) }],
  }
  assert.deepEqual(verdicts(70, rounds, true), [])
})
