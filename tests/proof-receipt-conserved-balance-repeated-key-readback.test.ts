/**
 * Proof (P1 candidate, lossy-adapter): a readback whose response repeats a JSON key has no single reading. The host
 * projection (`HostFactLog.toImpactStep` via `decodeRawWireJson` -> `json_duplicate_key`) leaves `step.json`
 * undefined and keeps the raw text in `step.body`; conserved_balance and the request-debit binding must then fail
 * closed instead of re-parsing the body last-wins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { hostRequestDebitOf } from '../src/server/kernel/receipts/proof-receipt-2.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { withHostCarrier } from './helpers/host-carrier.ts'

const ORIGIN = 'http://127.0.0.1:4500'
const TP_CASE = 'tests/parity/corpus/bh82-conserved-balance-sibling-leaf-under-debit-tp.json'

interface CorpusExchange {
  id: string
  arm: 'control' | 'probe'
  op?: string
  evidenceRole: string
  raceBatchId?: string
  method: string
  pathAndQuery: string
  requestJson?: unknown
  startedAtOffsetMs: number
  endedAtOffsetMs: number
  status: number
  body: string
}

const exchanges = (): CorpusExchange[] =>
  (JSON.parse(readFileSync(TP_CASE, 'utf8')) as { exchanges: CorpusExchange[] }).exchanges

/** `repeated` ids mirror the host projection: a body with a repeated JSON key carries no `json` reading. */
function verdict(bodies: Record<string, string>, repeated: ReadonlySet<string> = new Set()) {
  const entries: ReceiptTranscriptEntry[] = exchanges().map((ex, idx) => {
    const body = bodies[ex.id] ?? ex.body
    const json = repeated.has(ex.id) ? undefined : (JSON.parse(body) as unknown)
    return {
      exchangeId: ex.id,
      seq: idx + 1,
      op: ex.op ?? 'http',
      origin: ORIGIN,
      startedAt: 1_000 + ex.startedAtOffsetMs,
      endedAt: 1_000 + ex.endedAtOffsetMs,
      evidenceRole: ex.evidenceRole,
      ...(ex.raceBatchId ? { raceBatchId: ex.raceBatchId } : {}),
      step: {
        id: ex.id,
        arm: ex.arm,
        method: ex.method,
        route: ex.pathAndQuery.split('?')[0]!,
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        actor: {
          handle: 'member_a',
          role: 'member',
          tenant: 'tenant-a',
          auth: 'bearer',
          sameSite: null,
        },
        ...(json !== undefined ? { json } : {}),
        body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      },
    }
  })
  const receipt = buildProofReceipt({
    vulnClass: 'race_double_spend',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/account/debit' },
    exchangeIds: entries.map(e => e.exchangeId),
    claimedDelta:
      'Three acknowledged concurrent debits of 1 violated the conserved wallet balance.',
  })
  return verifyReceipt(receipt, { entries: entries.map(withHostCarrier) })
}

test('clean twin: a single-reading post-burst readback still confirms the under_debit race', () => {
  const v = verdict({})
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.rule, 'conserved_balance')
})

test('clean twin: a correctly debited single-reading readback (100 -> 97) does not confirm', () => {
  const v = verdict({
    post_bal: '{"hold":null,"wallet":{"balance":97}}',
    serial_pre: '{"hold":null,"wallet":{"balance":97}}',
    serial_post: '{"hold":null,"wallet":{"balance":96}}',
  })
  assert.equal(v.confirmed, false, v.reason)
})

test('a post-burst readback with a repeated key (first reading 97, last reading 99) fails closed', () => {
  // A first-wins client reads wallet.balance=97: all 3 debits landed, no race. Last-wins reads 99 (under_debit).
  const v = verdict(
    { post_bal: '{"hold":null,"wallet":{"balance":97},"wallet":{"balance":99}}' },
    new Set(['post_bal']),
  )
  assert.equal(v.confirmed, false, `repeated-key readback must not confirm: ${v.reason}`)
})

test('a served debit with a repeated key binds no request debit', () => {
  const step = {
    id: 'burst_1',
    arm: 'probe' as const,
    method: 'POST',
    route: '/api/account/debit',
    pathAndQuery: '/api/account/debit',
    status: 200,
    actor: {
      handle: 'member_a',
      role: 'member',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    },
    requestJson: { amount: 5 },
    body: '{"amount":10,"amount":5}',
  } satisfies ImpactStep
  assert.equal(hostRequestDebitOf({ ...step, body: '{"amount":5}', json: { amount: 5 } }), 5)
  assert.equal(hostRequestDebitOf(step), null, 'a conflicting repeated served debit must bind none')
})
