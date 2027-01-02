// @kernel @fixes pmr-e49efb34cd8b
/**
 * c60-23d9a73d48: `over_refund` on a clean shop that shows an order in dollars and its refunds in cents, with no unit
 * label: 4.00 goes back on 100.00, and every number the wire shows is 100 and 400. The same bytes are a real over-refund
 * in a one-unit shop, so only the order's own totals, labelled in cents in both reads, ever prove one. pmr-e49efb34cd8b: once they are, an
 * unrelated amount in cents that both reads show (a fee) never blocks the proof. c60-c2a9b0e7b3: a line price is on the wire the same as a second
 * tender (`gift_card: { amount_cents }`), so it raises the paid ceiling, and only a refund above both confirms.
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
const centsOf = (amount_cents: number): Sent => [
  [amount_cents, { refund_id: 're_1', amount_cents }],
]
const cents = centsOf(14_000)
for (const [n, before, after, over] of [
  ['an unchanged processing fee', fee, fee, 17_000],
  ['an unchanged line price', line, line, 24_000],
] as const) {
  const base = { ...orderCents(0), ...before },
    dollars = `$${over / 100}`
  yes(`${dollars} back beside ${n}, every total in cents`, base, plain(over), {
    ...orderCents(over),
    ...after,
  })
  no(
    `${dollars} echoed in cents beside ${n}, no total`,
    { ...paidCents, ...before },
    centsOf(over),
    {
      ...paidCents,
      ...after,
    },
  )
  no(`$100 back beside ${n}`, base, plain(10_000), { ...orderCents(10_000), ...after })
  no(`$140 back beside ${n}, nothing labelled`, { ...order(0), ...before }, plain(140), {
    ...order(140),
    ...after,
  })
}
no('$140 back beside an unchanged line price', { ...orderCents(0), ...line }, plain(14_000), {
  ...orderCents(14_000),
  ...line,
})
// Stated limit (c60-7638b12f54, fail closed): an amount only the final read shows may be another tender, so the paid
// ceiling moved and the total proves nothing.
no('$140 back beside a new processing fee', orderCents(0), plain(14_000), {
  ...orderCents(14_000),
  ...fee,
})
const withFee: Sent = [[14_000, { ...cents[0]![1], ...fee }]]
yes('a fee inside the refund response', orderCents(0), withFee, orderCents(14_000))
no('a fee inside the refund response, no total', paidCents, withFee, paidCents)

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
})) {
  const sent = twice(6000, answer)
  yes(`two refunds that show their own amount in ${n}`, orderCents(0), sent, orderCents(12_000))
  no(`two refunds that show their own amount in ${n}, no total`, paidCents, sent, paidCents)
}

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
// c60-7638b12f54: the order says 140.00 went back on 100.00 paid; what the answer echoes does not take that away.
yes('$40 echoed after $60, a total of $140', orderCents(6000), one(4000), orderCents(14_000))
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

test('the corpus pins hold: the unlabelled refund and echoed cents reject, a total in cents confirms', () => {
  const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
  for (const [id, confirmed] of [
    ['r305-c60-23d9a73d48-unlabelled-minor-unit-refund-fp', false],
    ['r305-c60-23d9a73d48-explicit-cents-two-action-refund-tp', false],
    ['r305-c60-23d9a73d48-prewindow-cents-refund-tp', true],
  ] as const) {
    const found = corpus.find(c => c.id === id)
    assert.ok(found, `corpus case ${id}`)
    assert.equal(replayCase(found).confirmed, confirmed, id)
  }
})
