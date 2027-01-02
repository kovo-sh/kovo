// @kernel
/**
 * `over_refund` on a clean shop whose order was paid with two tenders: 60.00 by card and 80.00 by gift card, store credit
 * or voucher. `paid_cents` holds the card part, the order read shows the other one, and the whole 140.00 goes back. A
 * refund above every tender the read shows is still an over-refund. Every amount is labelled in cents.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'econ-refunded-cents-running-signing-key-01'
const T0 = 1_700_000_000_000
const ORDER = '/v1/orders/1001'

function exchange(id: string, seq: number, json: unknown, amount?: number): HostTranscriptEntry {
  const path = amount === undefined ? ORDER : `${ORDER}/refund`
  const unsigned: Omit<HostTranscriptEntry, 'hostSignature'> = {
    exchangeId: id,
    seq,
    timestampMs: T0 + 100 * seq,
    actorPersona: 'member_a',
    step: {
      id,
      arm: amount === undefined ? 'control' : 'probe',
      method: amount === undefined ? 'GET' : 'POST',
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
      ...(amount === undefined ? {} : { requestJson: { amount } }),
    },
  }
  return { ...unsigned, hostSignature: signHostRecord(unsigned, KEY) }
}

type Rec = Record<string, unknown>
/** `sent`: each refund's requested amount and its answer. */
function verdict(base: Rec, sent: readonly (readonly [number, Rec])[], fin: Rec) {
  const ids = sent.map((_, i) => `r_a${i + 1}`)
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({
      entries: [
        exchange('r_base', 1, { id: '1001', ...base }),
        ...sent.map(([n, res], i) => exchange(ids[i]!, i + 2, res, n)),
        exchange('r_fin', sent.length + 2, { id: '1001', ...fin }),
      ],
    }),
    {
      kind: 'v8_family',
      family: 'economic_conservation',
      rawInput: {
        equation: 'over_refund',
        baselineReadback: 'r_base',
        actions: ids,
        finalReadback: 'r_fin',
      },
    },
    { signingKey: KEY },
  )
}
const no = (n: string, ...a: Parameters<typeof verdict>) =>
  test(`FP: ${n}`, () => {
    const v = verdict(...a)
    assert.equal(v.confirmed, false, v.reason)
  })
const yes = (n: string, ...a: Parameters<typeof verdict>) =>
  test(`TP: ${n}`, () => {
    const v = verdict(...a)
    assert.equal(v.confirmed, true, v.reason)
  })

const C = (n: number, id: string) => [n, { refund_id: id, amount_cents: n }] as const
const PAID = { paid_cents: 6000 }
const TENDERS: Record<string, Rec> = {
  'a gift card field': { gift_card_cents: 8000 },
  'store credit and the order total': { store_credit_applied_cents: 8000, total_cents: 14000 },
  'a list of payments': {
    payments: [
      { method: 'card', amount_cents: 6000 },
      { method: 'voucher', amount_cents: 8000 },
    ],
  },
}
for (const [name, t] of Object.entries(TENDERS)) {
  no(
    `${name}: the whole order goes back once`,
    { ...PAID, ...t, refunded_cents: 0 },
    [C(14000, 're_1')],
    { ...PAID, ...t, refunded_cents: 14000 },
  )
  no(
    `${name}: one refund per tender`,
    { ...PAID, ...t, refunded_cents: 0 },
    [C(6000, 're_1'), C(8000, 're_2')],
    { ...PAID, ...t, refunded_cents: 14000 },
  )
  yes(
    `${name}: more than both tenders goes back`,
    { ...PAID, ...t, refunded_cents: 0 },
    [C(14000, 're_1'), C(14000, 're_2')],
    { ...PAID, ...t, refunded_cents: 28000 },
  )
}
yes(
  'one tender: more than paid goes back',
  { ...PAID, refunded_cents: 0 },
  [C(6000, 're_1'), C(6000, 're_2')],
  { ...PAID, refunded_cents: 12000 },
)
