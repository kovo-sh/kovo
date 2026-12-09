/**
 * Regression suite for `wf-fix-trpc-crossfile-and-race-receipt`: confirmed `race_state` (`economic_conservation`)
 * adjudication attaches a valid `ReplayProofReceiptRow` (and clean-twin race transcripts stay unconfirmed with no
 * `receiptRow`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { adjudicateTranscript } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'

const SIGNING_KEY = 'wf-race-receipt-test-signing-key-32bytes'
const ORIGIN = 'http://127.0.0.1:4199'

function buildOverRefundFactLog(opts: { vulnerable: boolean }): HostFactLog {
  const factLog = new HostFactLog({ signingKey: SIGNING_KEY })
  factLog.recordExchange({
    seq: 1,
    exchangeId: 'ex_base',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/orders/ord-1',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ id: 'ord-1', paidAmount: 100, refundedAmount: 0 }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    arm: 'control',
    timestampMs: 1000,
    startedAt: 1000,
  })
  factLog.recordExchange({
    seq: 2,
    exchangeId: 'ex_race_1',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/orders/ord-1/refund',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ amount: 80 }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ ok: true, refundAmount: 80 }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    arm: 'probe',
    raceBatchId: 'race_batch_1',
    timestampMs: 2000,
    startedAt: 2000,
  })
  factLog.recordExchange({
    seq: 3,
    exchangeId: 'ex_race_2',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/orders/ord-1/refund',
    status: opts.vulnerable ? 200 : 409,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ amount: 80 }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify(opts.vulnerable ? { ok: true, refundAmount: 80 } : { error: 'already_refunded' }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    arm: 'probe',
    raceBatchId: 'race_batch_1',
    timestampMs: 2001,
    startedAt: 2001,
  })
  factLog.recordExchange({
    seq: 4,
    exchangeId: 'ex_final',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/orders/ord-1',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ id: 'ord-1', paidAmount: 100, refundedAmount: opts.vulnerable ? 160 : 80 }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    arm: 'control',
    timestampMs: 3000,
    startedAt: 3000,
  })
  return factLog
}

test('confirmed race_state (economic_conservation) adjudication attaches a valid ReplayProofReceiptRow and clean twin stays unconfirmed', () => {
  const vulnLog = buildOverRefundFactLog({ vulnerable: true })
  const tp = adjudicateTranscript({
    bugClass: 'race_state',
    factLog: vulnLog,
    policyContext: { signingKey: SIGNING_KEY },
  })
  assert.equal(tp.confirmed, true, `expected confirmed race_state verdict, got: ${tp.reason}`)
  assert.equal(tp.adjudicatorPath, 'v8_family_kernel')
  assert.equal(tp.oracleId, 'economic_conservation')
  assert.ok(tp.receiptRow, 'confirmed race_state adjudication must attach a non-null receiptRow')
  assert.equal(tp.receiptRow.receipt.vulnClass, 'economic_conservation')
  assert.equal(tp.receiptRow.receipt.target.origin, ORIGIN)
  assert.equal(tp.receiptRow.receipt.target.method, 'POST')
  assert.equal(tp.receiptRow.receipt.target.pathAndQuery, '/api/orders/ord-1/refund')
  assert.deepEqual(tp.receiptRow.receipt.exchangeIds, ['ex_base', 'ex_race_1', 'ex_race_2', 'ex_final'])
  assert.equal(tp.receiptRow.verification.confirmed, true)
  assert.equal(tp.receiptRow.verification.rule, 'economic_conservation')
  assert.equal(tp.receiptRow.verification.reason, tp.reason)

  // Hydrated hostTranscript + exchangeOrigins backfill must also populate receiptRow.receipt.target.origin
  const signed = vulnLog.toHostSignedTranscript()
  const viaSigned = adjudicateTranscript({
    bugClass: 'race_state',
    hostTranscript: signed,
    exchangeOrigins: new Map([['ex_race_2', ORIGIN]]),
    policyContext: { signingKey: SIGNING_KEY },
  })
  assert.equal(viaSigned.confirmed, true, `expected confirmed race_state via signed transcript, got: ${viaSigned.reason}`)
  assert.ok(viaSigned.receiptRow, 'confirmed race_state via signed transcript must attach receiptRow')
  assert.equal(viaSigned.receiptRow.receipt.target.origin, ORIGIN)

  // Clean twin (0 FP): conserved refund stays rejected with no receiptRow
  const cleanLog = buildOverRefundFactLog({ vulnerable: false })
  const fp = adjudicateTranscript({
    bugClass: 'race_state',
    factLog: cleanLog,
    policyContext: { signingKey: SIGNING_KEY },
  })
  assert.equal(fp.confirmed, false, 'clean twin must not confirm')
  assert.equal(fp.receiptRow, undefined, 'unconfirmed race_state must not attach a receiptRow')
})
