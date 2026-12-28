// @kernel
/**
 * c60-808531afcc: a response's running total (`refunded`, `refunded_amount`) is never summed; it only caps the sum.
 * recall-e628bbc3e7: refunds named by `refund_id` or `refund: { id, amount }` count beside a shared payment id.
 * pmr-c270760cacf0: a repeated, sent or known explicit refund id refuses whatever fresh envelope id surrounds it.
 * Every case runs the whole terminal oracle (hydration and verdict) over host-signed exchanges.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'econ-over-refund-running-signing-key-01'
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

const PAY = { payment: { id: 'pay_9' } }

// Running totals: 40 then 100 on a paid 100 is $100 refunded, never $140.
rejects('a clamped running total beside the request echo', [
  { res: { refund_id: 're_1', refunded_amount_cents: 40 }, amount: 40 },
  { res: { refund_id: 're_2', refunded_amount_cents: 100 }, amount: 100 },
])
rejects('a running total under `refunded`', [
  { res: { id: 're_1', refunded_cents: 40 }, amount: 40 },
  { res: { id: 're_2', refunded_cents: 100 }, amount: 100 },
])
rejects('an echoed amount clamped by the running total', [
  { res: { id: 're_1', amount_cents: 40, refunded_cents: 40 }, amount: 40 },
  { res: { id: 're_2', amount_cents: 100, refunded_cents: 100 }, amount: 100 },
])
rejects(
  'a second refund whose running total stays within the paid amount',
  pair({ id: 're_1', amount_cents: 60 }, { id: 're_2', amount_cents: 60, refunded_cents: 100 }),
)
rejects('a running total with no body beside it', pair({}, { refunded_cents: 100 }))
rejects('a refunded flag with no amount', pair({ refunded: true }, { refunded: true }))
rejects(
  'a non-refundable cap that repeats the running total',
  pair(
    { refund_id: 're_1', refunded_amount_cents: 60 },
    { refund_id: 're_2', refunded_amount_cents: 60 },
  ),
)
rejects(
  'a non-refundable cap beside the echoed amount',
  pair(
    { refund_id: 're_1', amount_cents: 60, refunded_amount_cents: 60 },
    { refund_id: 're_2', amount_cents: 60, refunded_amount_cents: 60 },
  ),
)
rejects('one echoed amount above its own running total', [
  { res: { id: 're_1', amount_cents: 160, refunded_cents: 100 }, amount: 160 },
])

// One refund in fresh envelopes.
const envelopes = (inner: Record<string, unknown>): Refund[] =>
  pair({ id: 'evt_1', amount_cents: 60, ...inner }, { id: 'evt_2', amount_cents: 60, ...inner })
const KNOWN: Reads = { base: { last_refund: { id: 're_1' } } }
for (const [name, inner] of [
  ['a scalar refund', { refund: 're_1' }],
  ['a refund_id', { refund_id: 're_1' }],
  ['a refundId', { refundId: 're_1' }],
  ['a refund record', { refund: { id: 're_1' } }],
  ['a refund record with its amount', { refund: { id: 're_1', amount_cents: 60 } }],
] as const) {
  rejects(`fresh envelopes repeating ${name}`, envelopes(inner))
  rejects(`fresh envelopes around ${name} the baseline showed`, envelopes(inner), KNOWN)
  rejects(
    `fresh envelopes around ${name} the request sent`,
    envelopes(inner).map(r => ({ ...r, headers: { 'idempotency-key': 're_1' } })),
  )
}
rejects('fresh envelopes around one credit', envelopes({ credit: { id: 'cr_1' } }))
rejects('fresh envelopes naming one credit_id', envelopes({ credit_id: 'cr_1' }))
for (const key of ['creditId', 'creditID', 'creditNoteId', 'credit_note_id', 'CREDIT_ID'])
  rejects(`fresh envelopes naming one ${key}`, envelopes({ [key]: 'cr_1' }))
rejects('an explicit id too large to read exactly', envelopes({ refund_id: 2 ** 60 }))
rejects(
  'one credit named explicitly in only one response',
  pair(
    { refund_id: 're_1', amount_cents: 60, credit: { id: 'cr_1' } },
    { id: 'evt_2', amount_cents: 60, credit: { id: 'cr_1' } },
  ),
)
rejects(
  'a bare id beside a shared payment the baseline never showed (stated limit)',
  pair({ id: 're_1', amount_cents: 60, ...PAY }, { id: 're_2', amount_cents: 60, ...PAY }),
)

confirms(
  'distinct refund_id values beside a shared payment',
  pair(
    { refund_id: 're_1', amount_cents: 60, ...PAY },
    { refund_id: 're_2', amount_cents: 60, ...PAY },
  ),
)
confirms(
  'distinct refund_id values with refund_amount beside a shared payment',
  pair(
    { refund_id: 're_1', refund_amount_cents: 60, ...PAY },
    { refund_id: 're_2', refund_amount_cents: 60, ...PAY },
  ),
)
confirms(
  'distinct refund_id values beside a shared payment_id',
  pair(
    { refund_id: 're_1', amount_cents: 60, payment_id: 'pay_9' },
    { refund_id: 're_2', amount_cents: 60, payment_id: 'pay_9' },
  ),
)
confirms(
  'distinct nested refund records beside a shared payment',
  pair(
    { refund: { id: 're_1', amount_cents: 60 }, ...PAY },
    { refund: { id: 're_2', amount_cents: 60 }, ...PAY },
  ),
)
confirms(
  'a bare id beside a shared payment the baseline showed',
  pair({ id: 're_1', amount_cents: 60, ...PAY }, { id: 're_2', amount_cents: 60, ...PAY }),
  { base: PAY },
)
confirms(
  'distinct refunds whose running total passes the paid amount',
  pair(
    { id: 're_1', amount_cents: 60, refunded_cents: 60 },
    { id: 're_2', amount_cents: 60, refunded_cents: 120 },
  ),
)
confirms(
  'running totals alone against an observed total above the paid amount',
  pair({ refunded_cents: 60 }, { refunded_cents: 120 }),
  { base: { refunded_total_cents: 0 }, fin: { refunded_total_cents: 120 } },
)
confirms(
  'distinct bare ids beside a repeated PAID amount, which is no id',
  pair({ id: 're_1', amount_cents: 60, PAID: 100 }, { id: 're_2', amount_cents: 60, PAID: 100 }),
)
