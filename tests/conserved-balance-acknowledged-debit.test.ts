/**
 * @kernel QA c60-caffd14c34: a conserved_balance burst writer counts as an acknowledged debit only when its 2xx body states
 * no failure, and a missing debit is no race loss when an idempotency key may have replayed the answer.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { verifyReceipt } from '../src/server/proof-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const BASE_TS = 1_700_000_000_000
const OK = { ok: true }

interface Wire {
  /** The balance at the serial pre-read, the baseline (after one serial spend of 6) and the post-burst read. */
  readonly balances: readonly [pre: number, baseline: number, post: number]
  /** One response body per overlapping spend. */
  readonly burst: readonly unknown[]
  readonly headers?: Readonly<Record<string, string>>
  readonly request?: unknown
}

/** A serial spend read back before the burst, then the burst between two reads. Every answer is HTTP 200. */
function verdict({ balances, burst, headers = {}, request = { amount: 6 } }: Wire) {
  const auth = { authorization: 'Bearer member-a-token' }
  const exchange = (id: string, role: string, at: number, body: unknown) => {
    const read = role.endsWith('_read')
    const race = role.startsWith('burst')
    const method = read ? 'GET' : 'POST'
    const pathAndQuery = read ? '/api/wallet' : '/api/wallet/spend'
    const requestHeaders: Record<string, string> = read ? auth : { ...auth, ...headers }
    return {
      exchangeId: id,
      origin: ORIGIN,
      op: race ? ('race' as const) : ('http' as const),
      evidenceRole: role,
      startedAt: BASE_TS + at,
      endedAt: BASE_TS + at + (race ? 60 : 15),
      ...(race ? { raceBatchId: 'batch-1' } : {}),
      carrierText: [
        `${method} ${pathAndQuery}`,
        ...Object.entries(requestHeaders).map(([k, v]) => `${k}: ${v}`),
        ...(read ? [] : [JSON.stringify(request)]),
      ].join('\n'),
      step: {
        id,
        arm: race ? ('probe' as const) : ('control' as const),
        method,
        route: pathAndQuery,
        pathAndQuery,
        status: 200,
        actor: {
          handle: 'member_a',
          roleLabel: 'member',
          role: 'member' as const,
          tenant: null,
          auth: 'bearer' as const,
          sameSite: null,
        },
        requestHeaders,
        ...(read ? {} : { requestJson: request }),
        responseHeaders: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        json: body,
      },
    }
  }
  const [pre, baseline, post] = balances
  const entries = [
    exchange('serial_pre', 'serial_pre_read', 20, { balance: pre }),
    exchange('serial_1', 'serial_mutation_1', 50, OK),
    exchange('serial_post', 'serial_post_read', 90, { balance: baseline }),
    exchange('baseline', 'baseline_read', 130, { balance: baseline }),
    ...burst.map((b, i) => exchange(`burst_${i + 1}`, `burst_mutation_${i + 1}`, 200 + 5 * i, b)),
    exchange('post', 'post_burst_read', 340, { balance: post }),
  ]
  return verifyReceipt(
    {
      vulnClass: 'race_double_spend',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/wallet/spend' },
      exchangeIds: entries.map(e => e.exchangeId),
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: 'Overlapping spends of 6 answered 200 while the balance moved less.',
    },
    { entries },
  )
}

/** A wallet holding 10 takes one spend of 6; the second writer's answer decides what the missing debit means. */
const secondWriterAnswers = (answer: unknown): Wire => ({
  balances: [16, 10, 4],
  burst: [OK, answer],
})

test('@kernel a burst writer refused in its 2xx body is no acknowledged debit', () => {
  for (const refusal of [
    { ok: false, error: 'insufficient_funds' },
    { success: false },
    { errors: [{ message: 'insufficient funds' }], data: null },
    { data: { spend: null }, errors: [{ message: 'insufficient funds' }] },
    { data: { spend: { ok: false } } },
    [{ jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'insufficient funds' } }],
  ]) {
    const v = verdict(secondWriterAnswers(refusal))
    assert.equal(v.confirmed, false, JSON.stringify(refusal))
    assert.match(v.reason, /Only 1 concurrent mutation was acknowledged/, JSON.stringify(refusal))
  }
})

test('@kernel TP twin: the same wire with every writer acknowledged is a lost debit', () => {
  for (const ack of [
    OK,
    { ok: true, error: null, errors: [] },
    { data: { spend: { ok: true } } },
    { data: { spend: null } },
  ]) {
    const v = verdict(secondWriterAnswers(ack))
    assert.equal(v.confirmed, true, `${JSON.stringify(ack)}: ${v.reason}`)
    assert.equal(v.evidence?.violationKind, 'under_debit')
  }
})

test('@kernel a refused writer beside two acknowledged ones: a lost debit confirms, a full one does not', () => {
  const burst = [OK, OK, { ok: false, error: 'wallet_busy' }]
  const lost = verdict({ balances: [36, 30, 24], burst })
  assert.equal(lost.confirmed, true, lost.reason)
  assert.equal(lost.evidence?.violationKind, 'under_debit')
  assert.equal(lost.evidence?.ackedBurstCount, 2)
  assert.equal(lost.evidence?.expectedBurstDebit, 12)
  const conserved = verdict({ balances: [36, 30, 18], burst })
  assert.equal(conserved.confirmed, false)
  assert.match(conserved.reason, /show no conservation violation/)
})

/** The serial spend ran; both burst spends were answered 200 and moved nothing, as a stored answer would. */
const REPLAYED: Wire = { balances: [100, 94, 94], burst: [OK, OK] }

test('@kernel a missing debit under a shared idempotency key is unproven; an unkeyed partial debit confirms', () => {
  for (const keyed of [
    { headers: { 'idempotency-key': 'k-1' } },
    { request: { amount: 6, idempotency_key: 'k-1' } },
    {
      request: { query: 'mutation { spend(amount: 6, idempotencyKey: "k-1") { ok } }' },
      burst: [{ data: { spend: OK } }, { data: { spend: OK } }],
    },
  ]) {
    const v = verdict({ ...REPLAYED, ...keyed })
    assert.equal(v.confirmed, false, JSON.stringify(keyed))
    assert.match(v.reason, /may carry an idempotency key/)
    // Unproven, never "the balance is conserved": a retest must not read it as a fix.
    assert.equal(v.failureCode, 'oracle_disagreement')
  }
  // c60-64858300c4: unkeyed, a one-shot operation the serial spend used up leaves this same wire.
  const still = verdict(REPLAYED)
  assert.equal(still.confirmed, false, still.reason)
  assert.match(still.reason, /may have used up a one-shot operation/)
  assert.equal(still.failureCode, 'oracle_disagreement')
  // One of the two spends landed, so the operation still debited after the serial spend.
  const v = verdict({ ...REPLAYED, balances: [100, 94, 88] })
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'under_debit')
})

test('@kernel TP twin: a keyed burst that drives the balance negative still confirms', () => {
  const v = verdict({
    balances: [12, 6, -6],
    burst: [OK, OK],
    headers: { 'idempotency-key': 'k-1' },
  })
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'negative_balance')
})

test('@kernel TP twin: an error member beside a committed write hides no overdraft', () => {
  const v = verdict({
    balances: [18, 12, -6],
    burst: [OK, OK, { id: 'w-3', error: 'receipt_email_failed' }],
  })
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'negative_balance')
  const pair = verdict({ balances: [12, 6, -6], burst: [OK, { id: 'w-2', error: 'email_failed' }] })
  assert.equal(pair.confirmed, true, pair.reason)
  assert.equal(pair.evidence?.violationKind, 'negative_balance')
})
