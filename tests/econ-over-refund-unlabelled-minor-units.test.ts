// @kernel @fixes pmr-e49efb34cd8b
/**
 * c60-23d9a73d48: `over_refund` on a clean shop that shows an order in dollars and its refunds in cents, with no unit
 * label: 4.00 goes back on 100.00, and every number the wire shows is 100 and 400. The same bytes are a real over-refund
 * in a one-unit shop, so only amounts labelled in cents on both sides ever prove one. pmr-e49efb34cd8b: once they are, an
 * unrelated amount in cents (a fee, a line price) never blocks the proof.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'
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
/** Each refund's requested amount and its answer. */
type Sent = readonly (readonly [number, Rec])[]
function verdict(base: Rec, sent: Sent, fin: Rec) {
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
const no = (n: string, base: Rec, sent: Sent, fin: Rec) =>
  test(`FP: ${n}`, () => {
    const v = verdict(base, sent, fin)
    assert.equal(v.confirmed, false, v.reason)
  })
const yes = (n: string, base: Rec, sent: Sent, fin: Rec) =>
  test(`TP: ${n}`, () => {
    const v = verdict(base, sent, fin)
    assert.equal(v.confirmed, true, v.reason)
  })

// A clean shop: order amounts in dollars, refund amounts in cents, no unit label. $4.00 goes back on $100.
const FOUR: Sent = [[400, { refund_id: 're_1', amount: 400 }]]
const paid = { paid: 100 }
const order = (refunded: number): Rec => ({ ...paid, refunded })
no('$4 back, unlabelled cents, nested total', paid, FOUR, { ...paid, refund: { refunded: 400 } })
no('$4 back, unlabelled cents, total at the root', paid, FOUR, order(400))
no('$4 back, unlabelled cents, no total', paid, FOUR, paid)
no('$4 back, unlabelled cents, observed 0 before', order(0), FOUR, order(400))
no('$4 back beside a customer lifetime total in cents', order(0), FOUR, {
  ...order(400),
  customer: { id: 'c1', refunded_cents: 900_000 },
})
// The refund side alone labelled, or the paid side alone labelled, proves no more.
no('the refund in labelled cents, the order in dollars', paid, [[400, { amount_cents: 400 }]], paid)
const paidCents = { paid_cents: 10_000 }
no(
  'the order in cents, the refund unlabelled',
  paidCents,
  [[14_000, { amount: 14_000 }]],
  paidCents,
)

// pmr-e49efb34cd8b: $140 back on $100 beside an unrelated amount in cents.
const fee = { fee: { amount_cents: 30 } }
const line = { line: { amount_cents: 10_000 } }
const orderCents = (refunded_cents: number): Rec => ({ ...paidCents, refunded_cents })
const plain = (amount: number): Sent => [[amount, { refund_id: 're_1', amount }]]
const cents: Sent = [[14_000, { refund_id: 're_1', amount_cents: 14_000 }]]
for (const [n, before, after] of [
  ['a new processing fee', {}, fee],
  ['an unchanged line price', line, line],
] as const) {
  const [base, fin] = [
    { ...orderCents(0), ...before },
    { ...orderCents(14_000), ...after },
  ]
  yes(`$140 back beside ${n}, every total in cents`, base, plain(14_000), fin)
  yes(`$140 back beside ${n}, amount in cents`, { ...paidCents, ...before }, cents, {
    ...paidCents,
    ...after,
  })
  no(`$100 back beside ${n}`, base, plain(10_000), { ...orderCents(10_000), ...after })
  no(`$140 back beside ${n}, nothing labelled`, { ...order(0), ...before }, plain(140), {
    ...order(140),
    ...after,
  })
}
yes(
  'a fee inside the refund response',
  paidCents,
  [[14_000, { ...cents[0]![1], ...fee }]],
  paidCents,
)

// The second refund of a fully refunded order was clamped to nothing; each answer shows the payment, not the refund.
const twice = (sent: number, answer: (id: string) => Rec): Sent => [
  [sent, answer('re_1')],
  [sent, answer('re_2')],
]
const PAYMENT = { amount_cents: 10_000 }
no(
  'the amount of the payment, beside each refund id',
  paidCents,
  twice(10_000, refund_id => ({ refund_id, payment: PAYMENT })),
  paidCents,
)
no(
  'the amount of the payment, beside each refund record',
  paidCents,
  twice(10_000, id => ({ payment: PAYMENT, refund: { id } })),
  paidCents,
)
for (const [n, answer] of Object.entries({
  'a refund record': (id: string) => ({ payment: PAYMENT, refund: { id, amount_cents: 6000 } }),
  'an envelope': (refund_id: string) => ({
    payment: PAYMENT,
    data: { refund_id, amount_cents: 6000 },
  }),
}))
  yes(`two refunds that show their own amount in ${n}`, paidCents, twice(6000, answer), paidCents)

// $60 went back before the window. One more refund counts together with it only through the order's own total in cents.
const one = (amount_cents: number): Sent => [[amount_cents, { refund_id: 're_1', amount_cents }]]
const again = (sent: number): Sent =>
  ['re_1', 're_2'].map(refund_id => [sent, { refund_id, amount_cents: sent }] as const)
yes('$80 back after $60, every amount in cents', orderCents(6000), one(8000), orderCents(14_000))
yes('$80 back after $60, unlabelled answer', orderCents(6000), plain(8000), orderCents(14_000))
yes('$40 back twice after $60', orderCents(6000), again(4000), orderCents(14_000))
no('$40 back after $60', orderCents(6000), one(4000), orderCents(10_000))
no('$80 asked after $60, clamped to $40', orderCents(6000), one(8000), orderCents(10_000))
no('$40 back after $60, sent twice, paid once', orderCents(6000), again(4000), orderCents(10_000))
no('$80 back after $60, no total afterwards', orderCents(6000), one(8000), paidCents)
no(
  '$40 back after $60, a total it does not explain',
  orderCents(6000),
  one(4000),
  orderCents(14_000),
)
no('$80 back after $60 of $160, paid shown net of refunds', orderCents(6000), one(8000), {
  paid_cents: 2000,
  refunded_cents: 14_000,
})
no('$80 back after $60, the order unlabelled', order(60), one(8000), order(140))
no('$0.80 back after $0.60, the order in dollars', order(60), one(80), order(140))
no(
  '$80 back after $60, only the paid amount unlabelled',
  { ...paid, refunded_cents: 6000 },
  one(8000),
  { ...paid, refunded_cents: 14_000 },
)

test('the corpus pins hold: the unlabelled refund rejects and refunds in cents confirm', () => {
  const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
  for (const [id, confirmed] of [
    ['r305-c60-23d9a73d48-unlabelled-minor-unit-refund-fp', false],
    ['r305-c60-23d9a73d48-explicit-cents-two-action-refund-tp', true],
    ['r305-c60-23d9a73d48-prewindow-cents-refund-tp', true],
  ] as const) {
    const found = corpus.find(c => c.id === id)
    assert.ok(found, `corpus case ${id}`)
    assert.equal(replayCase(found).confirmed, confirmed, id)
  }
})
