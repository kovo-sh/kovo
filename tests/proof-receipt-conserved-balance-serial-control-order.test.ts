/**
 * CONSERVED-BALANCE-SERIAL-CONTROL-ORDER: a serial control that ran before the baseline and burst may consume a
 * one-shot / idempotent operation. Its debit then says nothing about what each burst request should debit, so it must
 * not calibrate the burst's expected debit. Readbacks come from a small ledger model, never hand-written balances.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import {
  buildRaceConservationReceipt,
  factLogFromScriptExchanges,
} from './helpers/agent-script-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4521'
const CITE = {
  baselineExchangeId: 'base',
  burstExchangeIds: ['b1', 'b2'],
  postExchangeId: 'post',
  serialPreExchangeId: 'spre',
  serialExchangeIds: ['s1'],
  serialPostExchangeId: 'spost',
}
const SERIAL = ['spre', 's1', 'spost']
const BURST = ['base', 'b1', 'b2', 'post']

/**
 * `once`: correct server; the operation debits 1 once per user, and identical repeats get the same 200 with no debit.
 * `lost_update`: racy server; every request should debit 1, but the overlapping pair commits a single debit.
 */
type Server = 'once' | 'lost_update'

function run(server: Server, order: readonly string[], requestBody: string) {
  let balance = 10
  let applied = false
  const exchanges = order.map((id, i): ScriptProofExchange => {
    const write = id === 's1' || id === 'b1' || id === 'b2'
    const burst = id === 'b1' || id === 'b2'
    if (write && (server === 'once' ? !applied : id !== 'b2')) balance -= 1
    if (write) applied = true
    const startedAt = 10_000 + (id === 'b2' ? i - 1 : i) * 100 + (id === 'b2' ? 5 : 0)
    return {
      exchangeId: id,
      seq: i + 1,
      op: burst ? 'race' : 'http',
      ...(burst ? { raceBatchId: 'race_batch_serial_order_1' } : {}),
      startedAt,
      endedAt: startedAt + 50,
      method: write ? 'POST' : 'GET',
      pathAndQuery: write ? '/api/redeem' : '/api/wallet',
      origin: ORIGIN,
      status: 200,
      personaHandle: 'member_a',
      requestHeaders: { 'content-type': 'application/json' },
      ...(write ? { requestBody } : {}),
      body: JSON.stringify(write ? { ok: true } : { balance }),
    }
  })
  const built = buildRaceConservationReceipt(
    { exchangeIds: [], vulnClass: 'race_double_spend', balanceField: 'balance', ...CITE },
    factLogFromScriptExchanges(exchanges),
    ORIGIN,
    'redeem burst',
  )
  assert.ok(built, 'host builder accepts the cited exchanges')
  return verifyReceipt(built.receipt, built.transcript)
}

const BODIES = {
  'no recorded amount': JSON.stringify({ code: 'welcome' }),
  'recorded amount': JSON.stringify({ code: 'welcome', amount: 1 }),
}

for (const [label, body] of Object.entries(BODIES)) {
  test(`conserved_balance clean twin (${label}): a lost update with the serial control after the burst confirms`, () => {
    const v = run('lost_update', [...BURST, ...SERIAL], body)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.violationKind, 'under_debit')
  })

  test(`conserved_balance (${label}): a once-per-user server with the serial control after the burst rejects`, () => {
    const v = run('once', [...BURST, ...SERIAL], body)
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, /Serial control under-debited/)
  })

  test(`conserved_balance (${label}): a serial control before the burst that consumed a once-per-user operation rejects`, () => {
    const v = run('once', [...SERIAL, ...BURST], body)
    assert.equal(v.confirmed, false, `${v.reason} ${JSON.stringify(v.evidence)}`)
    assert.match(v.reason, /may have used up a one-shot operation/)
  })

  test(`conserved_balance TP twin (${label}): a serial control before a burst that still debits once confirms`, () => {
    const v = run('lost_update', [...SERIAL, ...BURST], body)
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence?.violationKind, 'under_debit')
  })
}
