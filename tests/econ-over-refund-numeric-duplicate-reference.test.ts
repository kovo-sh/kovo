// @kernel
/**
 * `over_refund` with numeric refund ids and no observed total: a second response marked as a duplicate of the first by a
 * joined reference is one refund, whatever joins the parts. A dot or a colon reads like a decimal or a clock, but is a
 * mention all the same. An ordinary date or price beside two distinct refunds keeps confirming.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'econ-over-refund-cumulative-signing-key-01'
const T0 = 1_700_000_000_000
const ORDER = '/v1/orders/1001'

interface Refund {
  /** The sent JSON body; `undefined` = no request body. */
  readonly req: Record<string, unknown> | undefined
  readonly res: Record<string, unknown>
}

function exchange(
  id: string,
  seq: number,
  method: 'GET' | 'POST',
  json: unknown,
  requestJson?: Record<string, unknown>,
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
      requestHeaders: { authorization: 'Bearer member-a' },
      ...(requestJson === undefined ? {} : { requestJson }),
    },
  }
  return { ...unsigned, hostSignature: signHostRecord(unsigned, KEY) }
}

function verdict(refunds: readonly Refund[]) {
  const order = { id: '1001', paid_cents: 100 }
  const actions = refunds.map((r, i) => exchange(`r_a${i + 1}`, i + 2, 'POST', r.res, r.req))
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({
      entries: [
        exchange('r_base', 1, 'GET', { ...order, state: 'paid' }),
        ...actions,
        exchange('r_fin', refunds.length + 2, 'GET', { ...order, state: 'refunded' }),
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

function rejects(label: string, refunds: readonly Refund[]): void {
  test(`@kernel over_refund rejects: ${label}`, () => {
    const v = verdict(refunds)
    assert.equal(v.confirmed, false, v.reason)
  })
}
function confirms(label: string, refunds: readonly Refund[]): void {
  test(`@kernel over_refund confirms: ${label}`, () => {
    const v = verdict(refunds)
    assert.equal(v.confirmed, true, v.reason)
  })
}

const two = (extra: object, a: unknown = 41, b: unknown = 42): readonly Refund[] => [
  { req: { amount_cents: 60 }, res: { refund_id: a, amount_cents: 60 } },
  { req: { amount_cents: 60 }, res: { refund_id: b, amount_cents: 60, ...extra } },
]
confirms('reference: two numeric refund ids', two({}))
confirms(
  'two refunds beside an ordinary date and price',
  two({ created_at: '2026-12-28T08:41:42Z', fee: '1.41' }),
)
confirms('two refunds that show the running total too', [
  { req: { amount_cents: 60 }, res: { refund_id: 're_1', amount_cents: 60, refunded_amount: 60 } },
  { req: { amount_cents: 60 }, res: { refund_id: 're_2', amount_cents: 60, refunded_amount: 120 } },
])
rejects('a duplicate marked with a hyphen', two({ duplicate_of: '1001-41' }))
rejects('a duplicate marked with a dot', two({ duplicate_of: '1001.41' }))
rejects('a duplicate marked like a clock', two({ duplicate_of: '10:41' }))
