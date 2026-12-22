/**
 * BH32-CONSERVED-BALANCE-QUERY-BINDING: conserved_balance readbacks (baseline, post-burst, serial pre/post), burst
 * exchanges and serial control mutations must bind the exact resource: path + decoded, order-insensitive query multiset
 * (duplicate keys kept) + actor. Readbacks of different query-selected resources never compare as one balance.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  verifyReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { withHostCarrier } from './helpers/host-carrier.ts'

const ORIGIN = 'http://127.0.0.1:4500'
const FP_CASE = 'tests/parity/corpus/bh32-conserved-balance-cross-query-readback-fp.json'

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

const fpExchanges = (): CorpusExchange[] =>
  (JSON.parse(readFileSync(FP_CASE, 'utf8')) as { exchanges: CorpusExchange[] }).exchanges

/** Host stamping as the race runner records it (op, raceBatchId, host timestamps, seq). */
function verdict(exchanges: readonly CorpusExchange[]) {
  const entries: ReceiptTranscriptEntry[] = exchanges.map((ex, idx) => ({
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
      json: JSON.parse(ex.body) as unknown,
      body: ex.body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
    },
  }))
  const receipt = buildProofReceipt({
    vulnClass: 'race_double_spend',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/transfer' },
    exchangeIds: entries.map(e => e.exchangeId),
    claimedDelta: 'Two acknowledged concurrent transfers of 10 under-debited the account balance.',
  })
  return verifyReceipt(receipt, { entries: entries.map(withHostCarrier) })
}

/** Rewrites one exchange's request target and/or balance on a copy of the FP corpus exchanges. */
function variant(
  edits: Record<string, { pathAndQuery?: string; balance?: number }>,
): CorpusExchange[] {
  return fpExchanges().map(ex => {
    const e = edits[ex.id]
    if (!e) return ex
    const body =
      e.balance === undefined
        ? ex.body
        : JSON.stringify({ ...JSON.parse(ex.body), balance: e.balance })
    return { ...ex, ...(e.pathAndQuery ? { pathAndQuery: e.pathAndQuery } : {}), body }
  })
}

/** Clean twin: every readback selects account A; the burst debits A only 100 -> 95; serial debits exactly 10. */
const cleanTwin = (post = '/api/balance?account=A', extra: Parameters<typeof variant>[0] = {}) =>
  variant({
    post_bal: { pathAndQuery: post },
    serial_pre: { balance: 95 },
    serial_post: { balance: 85 },
    ...extra,
  })

test('conserved_balance rejects baseline and post-burst readbacks that select different resources by query', () => {
  const v = verdict(fpExchanges())
  assert.equal(v.confirmed, false, 'the cross-account readback pair must not confirm under_debit')
  assert.equal(v.rule, 'conserved_balance')
  assert.match(
    v.reason,
    /Baseline and post-burst readbacks must read the exact same resource \(path \+ query\)/,
  )
})

test('conserved_balance still confirms a genuine under-debit when every readback reads the same query-selected account', () => {
  const v = verdict(cleanTwin())
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'under_debit')
  assert.equal(v.evidence?.actualBurstDebit, 5)
  assert.equal(v.evidence?.expectedBurstDebit, 20)
})

test('conserved_balance resource identity is decoded and key-order-insensitive, keeps duplicate-key values in order, keeps path bytes, and fails closed to verbatim', () => {
  const withBase = (base: string, post: string) =>
    verdict(
      cleanTwin(post, {
        baseline_bal: { pathAndQuery: base },
        serial_pre: { pathAndQuery: base, balance: 95 },
        serial_post: { pathAndQuery: base, balance: 85 },
      }),
    )
  assert.equal(
    withBase('/api/balance?account=A&currency=usd', '/api/balance?currency=usd&account=A')
      .confirmed,
    true,
  )
  assert.equal(withBase('/api/balance?account=A', '/api/balance?account=%41#frag').confirmed, true)
  assert.equal(
    withBase('/api/balance?account=A&account=B&x=1', '/api/balance?x=1&account=A&account=B')
      .confirmed,
    true,
  )
  // R3-05 review: first-/last-value frameworks read different accounts when duplicate-key values reorder.
  assert.equal(
    withBase('/api/balance?account=A&account=B', '/api/balance?account=B&account=A').confirmed,
    false,
  )
  // R3-05 round 2: parameters a parser may merge (bracket / dotted / case variants) never reorder into equality.
  const merged = (a: string, b: string) =>
    withBase(`/api/balance?${a}`, `/api/balance?${b}`).confirmed
  assert.equal(merged('account=A&account[]=B', 'account[]=B&account=A'), false)
  assert.equal(merged('account=A&account%5B%5D=B', 'account%5B%5D=B&account=A'), false)
  assert.equal(merged('account_id=A&account.id=B', 'account.id=B&account_id=A'), false)
  assert.equal(merged('Account=A&account=B', 'account=B&Account=A'), false)
  // `;` is an alternate pair separator in some parsers: no reordering when present.
  assert.equal(merged('account=A&z=1;account=B', 'z=1;account=B&account=A'), false)
  // Lossy decoding (invalid UTF-8) falls back to the verbatim query, so distinct raw IDs stay distinct.
  assert.equal(merged('account=%FF', 'account=%FE'), false)
  assert.equal(merged('account=%FF&currency=usd', 'currency=usd&account=%FF'), false)
  assert.equal(merged('account=%FF&currency=usd', 'account=%FF&currency=usd'), true)
  // R3-05 round 3: decoded `%3B` never equals a raw `;` separator; prefix-stripped key aliases stay verbatim.
  assert.equal(merged('account=7;account=8', 'account=7%3Baccount=8'), false)
  assert.equal(merged('account=B&%20account=A', '%20account=A&account=B'), false)
  assert.equal(merged('account=B&[account]=A', '[account]=A&account=B'), false)
  assert.equal(merged('account', 'account='), false)
  // R3-05 round 4: malformed `%` escapes (dropped by some parsers, literal in others) compare verbatim.
  assert.equal(merged('account=%zz&account=7', 'account=%25zz&account=7'), false)
  assert.equal(merged('account=%u0037', 'account=%25u0037'), false)
  assert.equal(merged('account=%zz&currency=usd', 'account=%zz&currency=usd'), true)
  assert.equal(merged('account=A&&currency=usd', 'account=A&currency=usd'), false)
  // R3-05 round 5: `+` (space for form decoders, literal for RFC 3986 decoders) stays verbatim, and camel/snake/kebab
  // alias keys share one order group so their duplicate values never reorder into equality.
  assert.equal(merged('account=A+1', 'account=A%201'), false)
  assert.equal(merged('account=A+1&currency=usd', 'account=A+1&currency=usd'), true)
  assert.equal(merged('accountId=A&account_id=B', 'account_id=B&accountId=A'), false)
  assert.equal(merged('account-id=A&account_id=B', 'account_id=B&account-id=A'), false)
  assert.equal(merged('account_id=A&currency=usd', 'currency=usd&account_id=A'), true)
  // Path segments carrying case-sensitive object IDs are not case-folded.
  assert.equal(withBase('/api/accounts/Ab/balance', '/api/accounts/aB/balance').confirmed, false)
  assert.equal(withBase('/api/accounts/Ab/balance', '/api/accounts/Ab/balance/').confirmed, false)
  assert.equal(withBase('/api/accounts/Ab/balance', '/api/accounts/Ab/balance#x').confirmed, true)
  assert.equal(
    withBase('/api/balance?account=A', '/api/balance?account=A&account=B').confirmed,
    false,
  )
  assert.equal(withBase('/api/balance?account=A', '/api/balance?account=a').confirmed, false)
  assert.equal(withBase('/api/balance?account=A', '/api/balance').confirmed, false)
})

test('conserved_balance rejects serial readbacks, bursts, and serial mutations bound to a different query-selected resource', () => {
  const serialPre = verdict(
    cleanTwin(undefined, { serial_pre: { pathAndQuery: '/api/balance?account=B', balance: 95 } }),
  )
  assert.equal(serialPre.confirmed, false)
  assert.match(serialPre.reason, /Serial pre-readback must match the baseline readback resource/)
  const serialPost = verdict(
    cleanTwin(undefined, { serial_post: { pathAndQuery: '/api/balance?account=B', balance: 85 } }),
  )
  assert.equal(serialPost.confirmed, false)
  assert.match(serialPost.reason, /Serial post-readback must match the baseline readback resource/)
  const burst = verdict(
    cleanTwin(undefined, { burst_2: { pathAndQuery: '/api/transfer?account=B' } }),
  )
  assert.equal(burst.confirmed, false)
  assert.match(burst.reason, /exact same HTTP method and resource \(path \+ query\)/)
  const serial = verdict(
    cleanTwin(undefined, { serial_1: { pathAndQuery: '/api/transfer?account=B' } }),
  )
  assert.equal(serial.confirmed, false)
  assert.match(serial.reason, /does not match the burst mutation/)
})
