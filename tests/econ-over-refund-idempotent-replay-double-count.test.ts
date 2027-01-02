// @kernel
/**
 * c60-6d2c7e45e1: an idempotent refund endpoint answers a replayed `$60` refund with the same 2xx body, so two
 * responses on a `$100` order never read as `$120` refunded. c60-7638b12f54: refund responses are never summed at all;
 * only the order's own refund total, observed in both reads, confirms. Every case runs the whole
 * terminal oracle (hydration and verdict) over host-signed exchanges.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'econ-over-refund-replay-signing-key-01'
const T0 = 1_700_000_000_000
const ORDER = '/v1/orders/1001'

interface Refund {
  readonly res: unknown
  readonly headers?: Record<string, string>
  /** The requested amount (default 60). */
  readonly amount?: number
}
interface Reads {
  readonly base?: Record<string, unknown>
  readonly fin?: Record<string, unknown>
}

function exchange(
  id: string,
  seq: number,
  method: 'GET' | 'POST',
  json: unknown,
  headers: Record<string, string> = {},
  amount = 60,
): HostTranscriptEntry {
  const path = method === 'GET' ? ORDER : `${ORDER}/refund`
  const unsigned: Omit<HostTranscriptEntry, 'hostSignature'> = {
    exchangeId: id,
    seq,
    timestampMs: T0 + 100 * seq,
    actorPersona: 'member_a',
    step: {
      id,
      arm: method === 'GET' ? 'control' : 'probe',
      method,
      route: path,
      pathAndQuery: path,
      status: 200,
      json,
      body: JSON.stringify(json),
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      requestHeaders: { authorization: 'Bearer member-a', ...headers },
      ...(method === 'POST' ? { requestJson: { amount } } : {}),
    },
  }
  return { ...unsigned, hostSignature: signHostRecord(unsigned, KEY) }
}

function verdict(refunds: readonly Refund[], reads: Reads = {}) {
  const order = { id: '1001', paid_cents: 100 }
  const actions = refunds.map((r, i) =>
    exchange(`r_a${i + 1}`, i + 2, 'POST', r.res, r.headers, r.amount),
  )
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({
      entries: [
        exchange('r_base', 1, 'GET', { ...order, state: 'paid', ...reads.base }),
        ...actions,
        exchange('r_fin', refunds.length + 2, 'GET', { ...order, state: 'part', ...reads.fin }),
      ],
    }),
    {
      kind: 'v8_family',
      family: 'economic_conservation',
      rawInput: {
        equation: 'over_refund',
        baselineReadback: 'r_base',
        actions: actions.map(a => a.exchangeId),
        finalReadback: 'r_fin',
      },
    },
    { signingKey: KEY },
  )
}
const same = (res: unknown): Refund[] => [{ res }, { res }]
const pair = (a: unknown, b: unknown): Refund[] => [{ res: a }, { res: b }]

function rejects(label: string, refunds: readonly Refund[], reads?: Reads): void {
  test(`@kernel over_refund rejects: ${label}`, () => {
    const v = verdict(refunds, reads)
    assert.equal(v.confirmed, false, v.reason)
  })
}
function confirms(label: string, refunds: readonly Refund[], reads?: Reads): void {
  test(`@kernel over_refund confirms: ${label}`, () => {
    const v = verdict(refunds, reads)
    assert.equal(v.confirmed, true, v.reason)
  })
}

rejects('one refund id answered twice', same({ id: 're_1', amount_cents: 60 }))
rejects('one refund_id answered twice', same({ refund_id: 're_1', amount_cents: 60 }))
rejects('one numeric refund id answered twice', same({ id: 7, amount_cents: 60 }))
rejects('a replay that names no refund', same({ amount_cents: 60 }))
rejects(
  'one refund without an id beside a named one',
  pair({ id: 're_1', amount_cents: 60 }, { amount_cents: 60 }),
)
rejects('the order id echoed as the id', same({ id: '1001', amount_cents: 60 }))
rejects(
  'an id the baseline already showed',
  pair({ id: 're_1', amount_cents: 60 }, { id: 're_2', amount_cents: 60 }),
  { base: { last_refund: { id: 're_1' } } },
)
rejects('a caller-sent key echoed as the id', [
  { res: { id: 'key-a1', amount_cents: 60 }, headers: { 'idempotency-key': 'key-a1' } },
  { res: { id: 'key-a1', amount_cents: 60 }, headers: { 'idempotency-key': 'key-a1' } },
])
rejects('distinct caller-sent request ids echoed as the id', [
  { res: { id: 'rq-a1', amount_cents: 60 }, headers: { 'x-request-id': 'rq-a1' } },
  { res: { id: 'rq-b2', amount_cents: 60 }, headers: { 'x-request-id': 'rq-b2' } },
])
rejects(
  'a fresh request_id on each replay',
  pair({ request_id: 'q_1', amount_cents: 60 }, { request_id: 'q_2', amount_cents: 60 }),
)
rejects(
  'a fresh envelope id around one refund',
  pair(
    { id: 'evt_1', amount_cents: 60, refund: { id: 're_1' } },
    { id: 'evt_2', amount_cents: 60, refund: { id: 're_1' } },
  ),
)
rejects(
  'a fresh meta id and no refund id',
  pair({ meta: { id: 'q_1' }, amount: 60 }, { meta: { id: 'q_2' }, amount: 60 }),
)
rejects('one refund replayed against an observed total', same({ id: 're_1', amount_cents: 60 }), {
  base: { refunded_total_cents: 0 },
  fin: { refunded_total_cents: 60 },
})
rejects(
  'distinct refunds within the paid amount',
  pair({ id: 're_1', amount_cents: 40 }, { id: 're_2', amount_cents: 60 }),
)

rejects(
  'a fresh envelope id around one scalar refund',
  pair(
    { id: 'evt_1', amount_cents: 60, refund: 're_1' },
    { id: 'evt_2', amount_cents: 60, refund: 're_1' },
  ),
)
rejects(
  'a fresh envelope id around a refund_id the baseline already showed',
  pair(
    { id: 'evt_1', amount_cents: 60, refund_id: 're_1' },
    { id: 'evt_2', amount_cents: 60, refund_id: 're_1' },
  ),
  { base: { last_refund: { id: 're_1' } } },
)

// c60-7638b12f54: only the order's own refund total in both reads proves a refund, so an echoed amount never confirms.
rejects(
  'distinct server-minted refund ids',
  pair({ id: 're_1', amount_cents: 60 }, { id: 're_2', amount_cents: 60 }),
)
rejects(
  'distinct numeric refund ids beside the order id',
  pair(
    { id: 7, order_id: '1001', amount_cents: 60 },
    { id: 8, order_id: '1001', amount_cents: 60 },
  ),
)
rejects(
  'distinct refund_id values beside the echoed order id',
  pair(
    { id: '1001', refund_id: 're_1', amount_cents: 60 },
    { id: '1001', refund_id: 're_2', amount_cents: 60 },
  ),
)
rejects(
  'distinct ids of a nested refund record',
  pair({ refund: { id: 're_1', amount_cents: 60 } }, { refund: { id: 're_2', amount_cents: 60 } }),
)
rejects('one refund above the paid amount, without an id', [
  { res: { amount_cents: 160 }, amount: 160 },
])
confirms('an observed total above the paid amount, without ids', same({ amount_cents: 60 }), {
  base: { refunded_total_cents: 0 },
  fin: { refunded_total_cents: 120 },
})
