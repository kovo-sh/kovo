/**
 * c60-a2ea31a322: `balance_minting` compares two balance totals unless one unit's total fell while another's rose (an
 * exchange or a mixed-unit transfer that may conserve value). Rows that merely differ in label or field never refuse a
 * read: where no unit fell, value rose whatever the units are.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import '../src/server/terminal-oracle-registry.ts'

const KEY = 'units-test-signing-key-0000'
const ORIGIN = 'http://127.0.0.1:4410'
const DELTA = 'Balance rose beyond authorized credit.'
type Entries = Parameters<typeof verifyCompositeReceipt>[1]['entries']

function exchange(
  id: string,
  seq: number,
  method: string,
  path: string,
  json: unknown,
  requestJson?: unknown,
) {
  const entry = {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + seq * 250,
    actorPersona: 'member_a',
    actorRoleLabel: 'member [slug=tenant-a] (tenant-a)',
    cleanSession: true,
    step: {
      id,
      arm: method === 'GET' ? 'control' : 'probe',
      method,
      route: path,
      pathAndQuery: path,
      status: 200,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      json,
      body: JSON.stringify(json),
      ...(requestJson ? { requestJson } : {}),
      requestHeaders: { authorization: 'Bearer parity-mkc4b-member-a' },
      responseHeaders: { 'content-type': 'application/json' },
    },
  }
  return { ...entry, hostSignature: signHostRecord(entry as never, KEY) }
}

/** The composite verdict of one transfer w1 -> w2 between two reads. */
function confirms(before: unknown, after: unknown): boolean {
  const entries = [
    exchange('w_base', 1, 'GET', '/api/wallets', before),
    exchange(
      'w_p1',
      2,
      'POST',
      '/api/transfers',
      { status: 'ok' },
      { from: 'w1', to: 'w2', amount: 50 },
    ),
    exchange('w_fin', 3, 'GET', '/api/wallets', after),
  ] as unknown as Entries
  const receipt = {
    chainId: 'UNITS',
    terminalVulnClass: 'economic_conservation',
    causalEdges: [],
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        exchangeIds: ['w_p1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: DELTA,
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/transfers' },
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'w_p1',
      claimedImpact: DELTA,
      summary: DELTA,
      preChainControlExchangeIds: ['w_base'],
      postChainReadbackExchangeIds: ['w_fin'],
      oracleFamily: 'economic_conservation',
      oracleInput: {
        equation: 'balance_minting',
        baselineReadback: 'w_base',
        actions: ['w_p1'],
        finalReadback: 'w_fin',
      },
    },
  }
  const res = verifyCompositeReceipt(
    receipt as never,
    { entries },
    { signingKey: KEY, attackerPersonas: ['member_a'] },
  )
  return res.confirmed === true
}

type Row = Record<string, unknown>
const wallets = (...rows: Row[]) => ({ wallets: rows.map((r, i) => ({ id: `w${i + 1}`, ...r })) })
const ledger = (...rows: Row[]) => ({ entries: rows.map((r, i) => ({ id: `e${i + 1}`, ...r })) })
const credit = (account_id: string, rest: Row) => ({ account_id, type: 'credit', ...rest })
const debit = (account_id: string, rest: Row) => ({ account_id, type: 'debit', ...rest })

const MINTED: Record<string, [unknown, unknown]> = {
  'only the credited wallet names its currency': [
    wallets({ balance: 100 }, { balance: 50, currency: 'USD' }),
    wallets({ balance: 100 }, { balance: 100, currency: 'USD' }),
  ],
  'a nested unit is a rate-limit period': [
    wallets({ balance: 100, limit: { max: 5, unit: 'day' } }, { balance: 50 }),
    wallets({ balance: 100, limit: { max: 5, unit: 'day' } }, { balance: 100 }),
  ],
  'a nested period on a wallet debited by less than was credited': [
    wallets({ balance: 100, limit: { max: 5, unit: 'day' } }, { balance: 50 }),
    wallets({ balance: 90, limit: { max: 5, unit: 'day' } }, { balance: 100 }),
  ],
  'an untouched third wallet names a currency': [
    wallets({ balance: 100 }, { balance: 50 }, { balance: 900, currency: 'JPY' }),
    wallets({ balance: 100 }, { balance: 100 }, { balance: 900, currency: 'JPY' }),
  ],
  'an untouched labelled wallet beside a partial debit in one unit': [
    wallets({ balance: 100 }, { balance: 50 }, { balance: 900, currency: 'JPY' }),
    wallets({ balance: 90 }, { balance: 100 }, { balance: 900, currency: 'JPY' }),
  ],
  'two major-unit fields, the source debited by less than was credited': [
    wallets({ balance: 100 }, { available_balance: 50 }),
    wallets({ balance: 90 }, { available_balance: 100 }),
  ],
  'a credit in cents and an untouched major-unit wallet': [
    wallets({ balance: 100 }, { balance_cents: 5000 }),
    wallets({ balance: 100 }, { balance_cents: 10000 }),
  ],
  'a label beside the list covers the rows that name none': [
    { currency: 'USD', ...wallets({ balance: 100 }, { balance: 50, currency: 'usd' }) },
    { currency: 'USD', ...wallets({ balance: 90 }, { balance: 100, currency: 'usd' }) },
  ],
  'one label, nested in one row': [
    wallets({ balance: 100, currency: 'USD' }, { balance: 50, meta: { currency: 'usd' } }),
    wallets({ balance: 90, currency: 'USD' }, { balance: 100, meta: { currency: 'usd' } }),
  ],
  'the one appended ledger credit names its currency': [
    ledger(credit('w1', { amount: 100 }), credit('w2', { amount: 50 })),
    ledger(
      credit('w1', { amount: 100 }),
      credit('w2', { amount: 50 }),
      credit('w2', { amount: 50, currency: 'USD' }),
    ),
  ],
  'the one appended ledger credit is in cents': [
    ledger(credit('w1', { amount: 100 }), credit('w2', { amount_cents: 5000 })),
    ledger(
      credit('w1', { amount: 100 }),
      credit('w2', { amount_cents: 5000 }),
      credit('w2', { amount_cents: 5000 }),
    ),
  ],
}

Object.assign(MINTED, {
  'a balance map whose new transfer first names the currency': [
    { balances: { w1: 100, w2: 50 }, last_transfer: null },
    { balances: { w1: 100, w2: 100 }, last_transfer: { amount: 50, currency: 'USD' } },
  ],
  'a wallet whose new transfer first names the currency': [
    wallets({ balance: 100, last: null }, { balance: 50, last: null }),
    wallets({ balance: 100, last: null }, { balance: 100, last: { currency: 'USD' } }),
  ],
  'a debit in major units worth less than the credit in cents': [
    wallets({ balance: 100 }, { balance_cents: 5000 }),
    wallets({ balance: 90 }, { balance_cents: 10000 }),
  ],
  'a ledger debit in major units worth less than its credit in cents': [
    ledger(credit('w1', { amount: 100 }), credit('w2', { amount_cents: 5000 })),
    ledger(
      credit('w1', { amount: 100 }),
      credit('w2', { amount_cents: 5000 }),
      debit('w1', { amount: 10 }),
      credit('w2', { amount_cents: 5000 }),
    ),
  ],
  'untouched wallets whose fractional sum rounds below zero': [
    wallets(
      { balance: 98765432.17 },
      { balance: 50, currency: 'JPY' },
      { balance: 76543210.98 },
      { balance: 65432109.87 },
    ),
    wallets(
      { balance: 98765432.17 },
      { balance: 100, currency: 'JPY' },
      { balance: 76543210.98 },
      { balance: 65432109.87 },
    ),
  ],
  'a balance map whose last transfer names another currency in each read': [
    { balances: { w1: 100, w2: 50 }, last_transfer: { amount: 20, currency: 'EUR' } },
    { balances: { w1: 100, w2: 100 }, last_transfer: { amount: 50, currency: 'USD' } },
  ],
  'a wallet whose last transfer names another currency in each read': [
    wallets({ balance: 100, last: null }, { balance: 50, last: { currency: 'EUR' } }),
    wallets({ balance: 100, last: null }, { balance: 100, last: { currency: 'USD' } }),
  ],
  'a partial debit, the last transfer names another currency in each read': [
    wallets({ balance: 100, last: { currency: 'EUR' } }, { balance: 50, last: null }),
    wallets(
      { balance: 90, last: { currency: 'USD' } },
      { balance: 100, last: { currency: 'USD' } },
    ),
  ],
} satisfies typeof MINTED)

const CONSERVED: Record<string, [unknown, unknown]> = {
  'a conserved transfer, the last transfer names another currency in each read': [
    { balances: { w1: 100, w2: 50 }, last_transfer: { amount: 20, currency: 'EUR' } },
    { balances: { w1: 50, w2: 100 }, last_transfer: { amount: 50, currency: 'USD' } },
  ],
  'every wallet redenominated by its own label': [
    wallets({ balance: 100, currency: 'USD' }, { balance: 50, currency: 'USD' }),
    wallets({ balance: 7500, currency: 'JPY' }, { balance: 15000, currency: 'JPY' }),
  ],
  'an exchange beside an older last transfer in another currency': [
    wallets({ balance: 100 }, { balance: 1000, last: { currency: 'EUR' } }),
    wallets({ balance: 90 }, { balance: 2500, last: { currency: 'JPY' } }),
  ],
  'a debit in major units, a credit in cents': [
    wallets({ balance: 100 }, { balance_cents: 50000 }),
    wallets({ balance: 50 }, { balance_cents: 55000 }),
  ],
  'large fractional balances, a credit in cents': [
    wallets({ balance: 98765432.17 }, { balance_cents: 1234567891 }),
    wallets({ balance: 98765431.84 }, { balance_cents: 1234567924 }),
  ],
  'a cent out of large fractional balances, its worth into another currency': [
    wallets(
      { balance: 98765432.17 },
      { balance: 1000, currency: 'JPY' },
      { balance: 76543210.98 },
      { balance: 65432109.87 },
    ),
    wallets(
      { balance: 98765432.16 },
      { balance: 1001.5, currency: 'JPY' },
      { balance: 76543210.98 },
      { balance: 65432109.87 },
    ),
  ],
  'a conserved transfer that first names the currency': [
    { balances: { w1: 100, w2: 50 }, last_transfer: null },
    { balances: { w1: 50, w2: 100 }, last_transfer: { amount: 50, currency: 'USD' } },
  ],
  'money spent on credits': [
    wallets({ balance: 100 }, { credits: 0 }),
    wallets({ balance: 50 }, { credits: 5000 }),
  ],
  'an exchange into the only labelled wallet': [
    wallets({ balance: 100 }, { balance: 1000, currency: 'JPY' }),
    wallets({ balance: 90 }, { balance: 2500, currency: 'JPY' }),
  ],
  'an exchange whose label is nested': [
    wallets({ balance: 100 }, { balance: 1000, meta: { asset: 'JPY' } }),
    wallets({ balance: 90 }, { balance: 2500, meta: { asset: 'JPY' } }),
  ],
  'a unit beside a nested balance': [
    wallets({ balance: 100 }, { funds_held: { balance: 1000, unit: 'JPY' } }),
    wallets({ balance: 90 }, { funds_held: { balance: 2500, unit: 'JPY' } }),
  ],
  'one wallet shown in major units, then in cents': [
    wallets({ balance: 100 }, { balance: 50 }),
    wallets({ balance_cents: 5000 }, { balance_cents: 10000 }),
  ],
  'every wallet redenominated between the reads': [
    { currency: 'USD', ...wallets({ balance: 100 }, { balance: 50 }) },
    { currency: 'JPY', ...wallets({ balance: 7500 }, { balance: 15000 }) },
  ],
  'a balance map redenominated between the reads': [
    { currency: 'USD', balances: { w1: 100, w2: 50 } },
    { currency: 'JPY', balances: { w1: 7500, w2: 15000 } },
  ],
  'a ledger debit in major units, its credit in cents': [
    ledger(credit('w1', { amount: 100 }), credit('w2', { amount_cents: 5000 })),
    ledger(
      credit('w1', { amount: 100 }),
      credit('w2', { amount_cents: 5000 }),
      debit('w1', { amount: 50 }),
      credit('w2', { amount_cents: 5000 }),
    ),
  ],
  'a ledger exchange that labels only the credit': [
    ledger(credit('w1', { amount: 100 }), credit('w2', { amount: 50 })),
    ledger(
      credit('w1', { amount: 100 }),
      credit('w2', { amount: 50 }),
      debit('w1', { amount: 10 }),
      credit('w2', { amount: 1500, currency: 'JPY' }),
    ),
  ],
  'one account holds both ledger units': [
    ledger(credit('w2', { amount: 100 }), credit('w1', { amount: 100 })),
    ledger(
      credit('w2', { amount: 100 }),
      credit('w1', { amount: 100 }),
      debit('w2', { amount: 50 }),
      credit('w2', { amount_cents: 5000 }),
    ),
  ],
}

for (const [name, [before, after]] of Object.entries(MINTED))
  test(`minted value confirms: ${name}`, () => assert.equal(confirms(before, after), true))
for (const [name, [before, after]] of Object.entries(CONSERVED))
  test(`conserved value never confirms: ${name}`, () =>
    assert.equal(confirms(before, after), false))
