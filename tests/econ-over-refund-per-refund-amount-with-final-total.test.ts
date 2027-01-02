// @kernel
/**
 * A response field `refunded_amount` may be a refund's own amount or a running total. c60-7638b12f54: neither is read. A
 * total that only the final read shows may count earlier refunds, so it proves nothing without the baseline's.
 * Every case runs the whole terminal oracle (hydration and verdict) over host-signed exchanges.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'econ-over-refund-per-refund-amount-key-01'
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

const own = (id: string, amount = 60): Record<string, unknown> => ({
  refund_id: id,
  amount_cents: amount,
  refunded_amount_cents: amount,
})
const two = pair(own('re_1'), own('re_2'))
const fin = (refunded_total_cents: number): Reads => ({ fin: { refunded_total_cents } })
const both = (total: number): Reads => ({ base: { refunded_total_cents: 0 }, ...fin(total) })

confirms('two distinct refunds the total of both reads adds up', two, both(120))
rejects('two distinct refunds a total of the final read alone adds up', two, fin(120))
confirms(
  'two distinct refunds, only one repeating its own amount',
  pair(own('re_1'), { refund_id: 're_2', amount_cents: 60 }),
  both(120),
)

rejects('a final total of one refund', two, fin(60))
rejects('a total of one refund in both reads', two, both(60))
rejects('no final total', two)
rejects('a final total above the summed amounts', two, fin(180))
rejects('a final total in another unit', two, fin(12000))
rejects(
  'one clamped refund whose final total repeats the asked amount',
  [{ res: { refund_id: 're_1', amount_cents: 160, refunded_amount_cents: 100 }, amount: 160 }],
  fin(160),
)
rejects(
  'a second refund whose running total differs from its amount',
  pair(own('re_1'), { refund_id: 're_2', amount_cents: 60, refunded_amount_cents: 100 }),
  fin(120),
)
rejects(
  'another 2xx response with a running total and no amount',
  [
    { res: { refund_id: 're_1', amount_cents: 60 } },
    { res: { refund_id: 're_2', amount_cents: 60 } },
    { res: { refunded_amount_cents: 60 } },
  ],
  fin(120),
)
rejects('a replayed refund id', pair(own('re_1'), own('re_1')), fin(120))
rejects('refunds without ids', pair({ ...own('x'), refund_id: undefined }, own('re_2')), fin(120))
