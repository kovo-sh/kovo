// @kernel
/**
 * QA 1fcb55c19 n6 (c60-a0eefb4d4d): numeric ledger / balance account ids keep their own balance-map keys.
 * A numeric `account_id` used to fold into the `'default'` placeholder, so a ledger gaining an account inside the
 * window still read the same account set and BH87 binding (`balanceSnapshotSums`) never rejected it.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  evaluateLegacyEquationConservation,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'
import {
  extractBalanceMap,
  extractLedgerBalanceMap,
} from '../src/server/kernel/support/hydrate-3.ts'
import { balanceSnapshotSums } from '../src/server/kernel/support/v8-family-evidence.ts'

const SIG = 'host-sig-0123456789abcdef'
const rec = (id: string, ts: number, json: unknown): HostSignedRecord => ({
  id,
  hostSignature: SIG,
  timestampMs: ts,
  status: 200,
  method: 'GET',
  route: '/v1/ledger',
  actorId: 'member_a',
  json,
})
const mintingVerdict = (before: unknown, after: unknown, authorizedDeposits = 0) =>
  evaluateLegacyEquationConservation({
    equation: 'balance_minting',
    baselineReadback: rec('l-base', 1000, {}),
    actions: [
      {
        ...rec('l-act', 1100, { ok: true }),
        method: 'POST',
        route: '/v1/ledger/credits',
        status: 201,
      },
    ],
    finalReadback: rec('l-fin', 1200, {}),
    balancesBefore: before,
    balancesAfter: after,
    authorizedDeposits,
  } as never)

test('@kernel n6: numeric ledger account ids stay distinct keys; a gained account is an unbound account set', () => {
  const before = extractLedgerBalanceMap({ entries: [{ account_id: 101, amount: 100 }] })
  const after = extractLedgerBalanceMap({
    entries: [
      { account_id: 101, amount: 100 },
      { account_id: 102, amount: 50 },
    ],
  })
  assert.deepEqual({ ...before }, { '101': 100 })
  assert.deepEqual({ ...after }, { '101': 100, '102': 50 })
  assert.equal(balanceSnapshotSums(before, after), 'balance_account_set_unbound')
  const v = mintingVerdict(before, after)
  assert.equal(v.satisfied, false, 'clean twin: a new account in the window is never minted value')
  assert.equal(v.reason, 'balance_account_set_unbound')
  // the same for wallet ids and the single-balance read shape
  const wb = extractBalanceMap(rec('s-base', 1000, { account_id: 101, balance: 100 })),
    wa = extractBalanceMap(rec('s-fin', 1200, { account_id: 102, balance: 150 }))
  assert.deepEqual({ ...wb }, { '101': 100 })
  assert.equal(mintingVerdict(wb, wa).reason, 'balance_account_set_unbound')
  assert.deepEqual(
    {
      ...extractLedgerBalanceMap({
        entries: [
          { wallet_id: 7, amount: 5 },
          { wallet_id: '8', amount: 1 },
        ],
      }),
    },
    { '7': 5, '8': 1 },
  )
})

test('@kernel n6: an account id no key can name fails closed, never the placeholder account', () => {
  for (const bad of [null, Number.NaN, 1.5, 2 ** 53, true, { id: 1 }, [101]]) {
    assert.equal(
      extractLedgerBalanceMap({ entries: [{ account_id: bad, amount: 100 }] }),
      undefined,
      String(bad),
    )
    assert.equal(
      extractBalanceMap(rec('s', 1000, { account_id: bad, balance: 100 })),
      undefined,
      String(bad),
    )
  }
  // a blank id is still no id (the placeholder), and the placeholder never sits beside a named account
  assert.deepEqual(
    { ...extractLedgerBalanceMap({ entries: [{ account_id: ' ', amount: 3 }] }) },
    { default: 3 },
  )
  assert.equal(
    extractLedgerBalanceMap({ entries: [{ amount: 3 }, { account_id: 101, amount: 1 }] }),
    undefined,
  )
})

test('@kernel n6: the same numeric accounts on both reads still bind and confirm a real conservation break', () => {
  const before = extractLedgerBalanceMap({
    entries: [
      { account_id: 101, amount: 100 },
      { account_id: 102, amount: 50 },
    ],
  })
  const after = extractLedgerBalanceMap({
    entries: [
      { account_id: 101, amount: 100 },
      { account_id: 102, amount: 50 },
      { account_id: 102, amount: 500 },
    ],
  })
  assert.deepEqual(balanceSnapshotSums(before, after), [150, 650])
  const minted = mintingVerdict(before, after, 50)
  assert.equal(minted.satisfied, true, minted.reason)
  assert.equal(minted.reason, 'balance_conservation_violated_value_minted')
  const conserved = mintingVerdict(before, after, 500)
  assert.equal(conserved.satisfied, false)
  assert.equal(conserved.reason, 'balance_ledger_conserved')
})

test('@kernel n6 review: a numeric org id never keys an account a transfer leg can name', () => {
  // rows naming their own account group by it, whichever group key comes first
  assert.deepEqual(
    {
      ...extractLedgerBalanceMap({
        entries: [
          { org_id: 1, account_id: 11, amount: 100 },
          { org_id: 2, account_id: 12, amount: 10 },
        ],
      }),
    },
    { '11': 100, '12': 10 },
  )
  // a row keyed only by a numeric org id is no read (never the placeholder, never an account key)
  assert.equal(extractLedgerBalanceMap({ entries: [{ org_id: 2, amount: 10 }] }), undefined)
  assert.equal(
    extractLedgerBalanceMap({ entries: [{ tenant_id: 1, account_id: null, amount: 10 }] }),
    undefined,
  )
  // the same accounts on both reads still confirm a real conservation break
  const before = extractLedgerBalanceMap({ entries: [{ org_id: 1, account_id: 11, amount: 100 }] })
  const after = extractLedgerBalanceMap({
    entries: [
      { org_id: 1, account_id: 11, amount: 100 },
      { org_id: 1, account_id: 11, amount: 500 },
    ],
  })
  assert.equal(
    mintingVerdict(before, after, 0).reason,
    'balance_conservation_violated_value_minted',
  )
})
