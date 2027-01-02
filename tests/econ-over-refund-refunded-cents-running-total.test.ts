// @kernel
/**
 * c60-286dc4e112: a cumulative `refundedCents` / `refunded_cents` total in a response is never summed as separate
 * refunds. An observed total above the paid amount, in both order reads, confirms.
 * Every case runs the whole terminal oracle (hydration and verdict) over host-signed exchanges.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'econ-over-refund-refunded-cents-key-01'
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
  const order = { id: '1001', paidCents: 10000 }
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

const cents = (amount: number, res: Record<string, unknown>): Refund => ({ res, amount })

// Cumulative 4000 then 10000 on a paid 10000 is 10000 refunded, never 14000.
for (const key of ['refundedCents', 'refunded_cents']) {
  const running = [
    cents(4000, { refund_id: 're_1', [key]: 4000 }),
    cents(6000, { refund_id: 're_2', [key]: 10000 }),
  ]
  rejects(`a cumulative ${key} the final read repeats`, running, { fin: { [key]: 10000 } })
  rejects(`a cumulative ${key} with no final total`, running)
  rejects(`a cumulative ${key} against an observed zero baseline`, running, {
    base: { [key]: 0 },
    fin: { [key]: 10000 },
  })
  rejects(
    `echoed amounts capped by a cumulative ${key}`,
    [
      cents(4000, { refund_id: 're_1', amount: 4000, [key]: 4000 }),
      cents(10000, { refund_id: 're_2', amount: 10000, [key]: 10000 }),
    ],
    { fin: { [key]: 10000 } },
  )
  confirms(
    `an observed ${key} rising from 0 to 14000`,
    [cents(4000, { [key]: 4000 }), cents(10000, { [key]: 14000 })],
    { base: { [key]: 0 }, fin: { [key]: 14000 } },
  )
  confirms(
    `distinct refund amounts beside a cumulative ${key} of 14000`,
    [
      cents(4000, { refund_id: 're_1', amount: 4000, [key]: 4000 }),
      cents(10000, { refund_id: 're_2', amount: 10000, [key]: 14000 }),
    ],
    { base: { [key]: 0 }, fin: { [key]: 14000 } },
  )
  confirms(
    `distinct refunds whose ${key} repeats each own amount, with a final total of 14000`,
    [
      cents(4000, { refund_id: 're_1', amount: 4000, [key]: 4000 }),
      cents(10000, { refund_id: 're_2', amount: 10000, [key]: 10000 }),
    ],
    { base: { [key]: 0 }, fin: { [key]: 14000 } },
  )
  rejects(
    `refund amounts beside a cumulative ${key} of 14000 the baseline never showed`,
    [
      cents(4000, { refund_id: 're_1', amount: 4000, [key]: 4000 }),
      cents(10000, { refund_id: 're_2', amount: 10000, [key]: 14000 }),
    ],
    { fin: { [key]: 14000 } },
  )
}
