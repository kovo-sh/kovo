/**
 * c60-a2ea31a322: a balance or ledger read whose rows do not share one unit sums no total, so `balance_minting` has
 * nothing to compare. The composite verdicts are pinned in `tests/parity/corpus/c60-a2ea31a322-balance-minting-*.json`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  extractBalanceMap,
  extractLedgerBalanceMap,
} from '../src/server/kernel/support/hydrate-3.ts'

type Rec = NonNullable<Parameters<typeof extractBalanceMap>[0]>
const read = (json: unknown) => {
  const map = extractBalanceMap({ id: 'r', body: JSON.stringify(json) } as unknown as Rec)
  return map && { ...map }
}

test('wallet rows read from two balance fields sum no total; one field does', () => {
  assert.equal(
    read({
      wallets: [
        { id: 'w1', balance: 100 },
        { id: 'w2', balance_cents: 5000 },
      ],
    }),
    undefined,
  )
  assert.deepEqual(
    read({
      wallets: [
        { id: 'w1', balance_cents: 100 },
        { id: 'w2', balance_cents: 50 },
      ],
    }),
    { w1: 100, w2: 50 },
  )
  // Every row shows both twins: each is read from the same field.
  assert.deepEqual(
    read({
      wallets: [
        { id: 'w1', balance: 1, balance_cents: 100 },
        { id: 'w2', balance: 2, balance_cents: 200 },
      ],
    }),
    { w1: 1, w2: 2 },
  )
})

test('ledger rows mixing cents and major-unit amounts sum no total; one unit does', () => {
  const w1 = { account_id: 'w1' },
    w2 = { account_id: 'w2' }
  assert.equal(
    extractLedgerBalanceMap({
      entries: [
        { ...w1, amount: 100 },
        { ...w2, amount_cents: 5000 },
      ],
    }),
    undefined,
  )
  assert.equal(
    extractLedgerBalanceMap([
      { ...w1, amountCents: 100 },
      { ...w2, delta: 5 },
    ]),
    undefined,
  )
  assert.deepEqual(
    {
      ...extractLedgerBalanceMap({
        entries: [
          { ...w1, amount_cents: 100 },
          { ...w2, amount_cents: 50 },
        ],
      }),
    },
    { w1: 100, w2: 50 },
  )
})

test('rows of which only some name a currency sum no total', () => {
  const partly = [
    { id: 'w1', balance: 100 },
    { id: 'w2', balance: 1000, currency: 'JPY' },
  ]
  for (const key of ['wallets', 'accounts', 'balances'])
    assert.equal(read({ [key]: partly }), undefined, key)
  assert.equal(
    extractLedgerBalanceMap([
      { account_id: 'w1', amount: 1 },
      { account_id: 'w2', amount: 2, currency: 'JPY' },
    ]),
    undefined,
  )
  // The label of a row may sit in a nested object.
  assert.deepEqual(
    read({
      wallets: [
        { id: 'w1', balance: 1, currency: 'USD' },
        { id: 'w2', balance: 2, meta: { currency: 'usd' } },
      ],
    }),
    { w1: 1, w2: 2 },
  )
})

test('a currency label beside the list covers the rows that name none', () => {
  const rows = [
    { id: 'w1', balance: 1, currency: 'USD' },
    { id: 'w2', balance: 2 },
  ]
  assert.deepEqual(read({ currency: 'USD', wallets: rows }), { w1: 1, w2: 2 })
  assert.equal(read({ currency: 'JPY', wallets: rows }), undefined)
})
