// @kernel @fixes pmr-613d94f63893 pmr-c97bd7c0848d
/**
 * c60-7638b12f54: `over_refund` confirms only from the order's own refund total in cents. Both reads show it, it grows past
 * a paid ceiling that did not move, and a 2xx action of the claim ran between them. No amount a refund response echoes and
 * no money object is ever read. Every case replays the whole host-signed round of a pinned corpus case.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

type Json = Record<string, unknown>
const SEED: CorpusCase = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-c60-23d9a73d48-prewindow-cents-refund-tp',
)!
const PAID = { id: '1001', paid_cents: 10_000 }
const order = (refunded_cents: number, beside: Json = {}): Json => ({
  ...PAID,
  refunded_cents,
  ...beside,
})
/** The refund response echoes 140.00, whatever the order shows. */
const ECHO = { refund_id: 're_1', amount_cents: 14_000 }

type Exchange = CorpusCase['exchanges'][number]
const confirmed = (base: Json, fin: Json, action: Partial<Exchange> = {}): boolean =>
  replayCase({
    ...SEED,
    exchanges: SEED.exchanges.map(x => {
      if (x.id === 'r_base') return { ...x, body: JSON.stringify(base) }
      if (x.id === 'r_fin') return { ...x, body: JSON.stringify(fin) }
      return { ...x, body: JSON.stringify(ECHO), ...action }
    }),
  }).confirmed

test('TP: a total that both reads show in cents, grown past the steady paid amount, confirms', () => {
  assert.equal(confirmed(order(0), order(14_000)), true)
  assert.equal(confirmed(order(6000), order(14_000)), true, '60.00 went back before the window')
  assert.equal(confirmed(order(0), order(14_000), { body: '{"ok":true}' }), true, 'no echo')
})

test('TP: a sibling total that agrees, as a number or as decimal text in major units, still confirms', () => {
  for (const [before, after] of [
    [{ refunded: 0 }, { refunded: 140 }],
    [{ total_refunded: '0.00' }, { total_refunded: '140.00' }],
    [{ total_refunded_cents: 0 }, { total_refunded_cents: 14_000 }],
  ] as const)
    assert.equal(confirmed(order(0, before), order(14_000, after)), true, JSON.stringify(after))
})

test('FP: an echoed refund amount without the order total in both reads rejects', () => {
  assert.equal(confirmed(PAID, PAID), false, 'no total')
  assert.equal(confirmed(PAID, order(14_000)), false, 'final read only')
  assert.equal(confirmed(order(0), PAID), false, 'baseline read only')
})

test('FP: a sibling total that nobody can read, or that disagrees, rejects', () => {
  for (const refunded of [
    { cents: 10_000 },
    { amount: 140, currency: 'usd' },
    [{ amount: 10_000 }],
    [],
    '$100.00',
    '100.00',
    '140,00',
    'full',
    '',
    true,
    false,
    null,
    100,
    10_000,
  ]) {
    const label = JSON.stringify(refunded)
    assert.equal(confirmed(order(0), order(14_000, { refunded })), false, `final ${label}`)
    assert.equal(confirmed(order(0, { refunded }), order(14_000)), false, `baseline ${label}`)
  }
  assert.equal(confirmed(order(0), order(14_000, { total_refunded_cents: '10000' })), false)
})

test('FP: the same sibling on the record around a nested payment rejects', () => {
  const nested = (refunded_cents: number, beside: Json = {}): Json => ({
    id: '1001',
    ...beside,
    payment: { paid_cents: 10_000, refunded_cents },
  })
  assert.equal(confirmed(nested(0), nested(14_000)), true, 'TP twin')
  for (const refunded of [{ cents: 10_000 }, [{ amount: 10_000 }], '$100.00'])
    assert.equal(
      confirmed(nested(0), nested(14_000, { refunded })),
      false,
      JSON.stringify(refunded),
    )
})

test('FP: reads that name more than one currency reject', () => {
  const eur = { payment: { currency: 'EUR' } }
  const usd = { refund: { currency: 'USD' } }
  assert.equal(confirmed(order(0, eur), order(14_000, { ...eur, ...usd })), false)
  assert.equal(confirmed(order(0, { currency: 'EUR' }), order(14_000, { currency: 'USD' })), false)
  const same = { currency: 'EUR', refund: { currency: 'eur' } }
  assert.equal(confirmed(order(0, same), order(14_000, same)), true, 'TP twin: one currency')
})

test('FP: a window without a 2xx mutating action of the claim rejects', () => {
  const read = { method: 'GET', requestJson: undefined, requestHeaders: undefined }
  assert.equal(confirmed(order(0), order(14_000), read), false, 'read only')
  assert.equal(confirmed(order(0), order(14_000), { status: 409 }), false, 'refused refund')
})

test('FP: a total that stays, falls, or stays within the paid amount rejects', () => {
  assert.equal(confirmed(order(14_000), order(14_000)), false, 'unchanged')
  assert.equal(confirmed(order(16_000), order(14_000)), false, 'decreasing')
  assert.equal(confirmed(order(0), order(10_000)), false, 'a full refund')
})

test('FP: a paid amount that moved between the reads rejects', () => {
  assert.equal(confirmed(order(6000), order(14_000, { paid_cents: 2000 })), false)
})
