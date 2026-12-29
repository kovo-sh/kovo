// @kernel
/**
 * recall-b1efc6a474: `over_refund` on one order whose refund total sits inside another object: a refund response in cents
 * inside an envelope, or the total of a first refund that only the final read shows. c60-23d9a73d48: it confirms only when
 * both sides are labelled in cents and the record holding the order's paid amount owns the total.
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
/** An order read names order 1001 at its root, unless the read is an envelope that names it inside. */
const orderRead = (r: Rec): Rec => ('data' in r ? r : { id: '1001', ...r })

function verdict(base: Rec, sent: Sent, fin: Rec) {
  const ids = sent.map((_, i) => `r_a${i + 1}`)
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({
      entries: [
        exchange('r_base', 1, orderRead(base)),
        ...sent.map(([n, res], i) => exchange(ids[i]!, i + 2, res, n)),
        exchange('r_fin', sent.length + 2, orderRead(fin)),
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

const paid = { paid: 100 }
const order = (refunded: number): Rec => ({ ...paid, refunded })
const paidCents = { paid_cents: 10_000 }
const orderCents = (refunded_cents: number): Rec => ({ ...paidCents, refunded_cents })
const CENTS = { refund_id: 're_1', refunded_cents: 14_000 }
const echoed = (amount: number, refund_id = 're_1'): readonly [number, Rec] => [
  amount,
  { refund_id, amount },
]
const echoedCents = (amount_cents: number, refund_id = 're_1'): readonly [number, Rec] => [
  amount_cents,
  { refund_id, amount_cents },
]

// The reported cases. Each confirms with both sides in cents; the same round without labels proves nothing.
const answers: Readonly<Record<string, Rec>> = {
  'a plain answer': { refund_id: 're_1' },
  'an answer in cents at its root': CENTS,
  'an answer in cents inside data': { data: CENTS },
  'an envelope with a request id, the refund naming its order': {
    ok: true,
    request_id: 'req_1',
    data: { ...CENTS, order_id: '1001' },
  },
  'a refund whose bare id repeats its refund_id': { data: { ...CENTS, id: 're_1' } },
  'a customer lifetime total beside the enveloped refund': {
    customer: { id: 'c_7', refunded_cents: 54_000 },
    data: CENTS,
  },
}
for (const [n, answer] of Object.entries(answers)) {
  yes(`$140 back, order in cents, ${n}`, orderCents(0), [[140, answer]], orderCents(14_000))
  no(`$140 back, order without labels, ${n}`, order(0), [[140, answer]], order(140))
  no(`$100 back, order in cents, ${n}`, orderCents(0), [[100, answer]], orderCents(10_000))
}
yes(
  'enveloped order reads and an enveloped answer',
  { data: { id: '1001', ...orderCents(0) } },
  [[140, { data: CENTS }]],
  { data: { id: '1001', ...orderCents(14_000) } },
)
no('an echoed refund with no total in either read', paidCents, [echoedCents(14_000)], paidCents)
no('the same without labels', paid, [echoed(140)], paid)
no('a first refund of $40, echoed, nested in the final read', paid, [echoed(40)], {
  ...paid,
  refund: { refunded: 40 },
})
for (const total of [40, 100, 4000])
  no(
    `a conserved enveloped refund in cents beside a final total of ${total}`,
    order(0),
    [[40, { data: { refund_id: 're_1', refunded_cents: total === 100 ? 10_000 : 4000 } }]],
    order(total),
  )
// 400000 beside 4000: a customer's lifetime total that would pass a conserved 40.00 in cents off as major units.
for (const [final, refunded_cents] of [
  [140, 14_000],
  [4000, 400_000],
] as const) {
  const refund = { refund_id: 're_1', refunded_cents }
  const shapes: Readonly<Record<string, Rec>> = {
    'without a refund id': { data: { refunded_cents } },
    'beside a foreign bare id': { data: { ...refund, id: 'c_7' } },
    'inside a record with a foreign id': { id: 'c_7', data: refund },
    'beside a second refund': { data: refund, previous: { refund_id: 're_0' } },
    'beside a paid amount': { data: refund, order: { paid: 100 } },
    'of the customer inside the refund': {
      data: { refund_id: 're_1', customer: { refunded_cents } },
    },
  }
  for (const [n, response] of Object.entries(shapes))
    no(`a response total of ${refunded_cents} cents ${n}`, order(0), [[40, response]], order(final))
}

// A total only the final read shows.
const ledger = (extra: Rec): Rec => ({ payment: { ...paidCents, ...extra } })
const TWO = [echoedCents(6000), echoedCents(8000, 're_2')]
for (const [n, sent] of [
  ['one refund', [echoedCents(14_000)]],
  ['two distinct refunds', TWO],
] as const) {
  const after = ledger({ refunded_cents: 14_000 })
  yes(
    `${n}, a total beside the paid amount in both reads`,
    ledger({ refunded_cents: 0 }),
    sent,
    after,
  )
  no(`${n}, that total in the final read only`, ledger({}), sent, after)
}
no('a clamped refund beside that total', ledger({}), [echoedCents(14_000)], {
  ...ledger({ refunded_cents: 10_000 }),
})
no(
  'a refund replayed under one id beside that total',
  ledger({}),
  [echoedCents(6000), echoedCents(6000)],
  ledger({ refunded_cents: 12_000 }),
)
no('no echoed amount beside that total', ledger({}), [[14_000, { refund_id: 're_1' }]], {
  ...ledger({ refunded_cents: 14_000 }),
})
// Stated limit (c60-23d9a73d48, fail closed): no paid amount places these totals in the order.
const dual = { paid: 100, paid_amount_cents: 10_000 }
for (const [n, nested] of Object.entries({
  'an anonymous refund record': { refund: { refunded_cents: 14_000 } },
  'a refund record with its refund_id': { refund: { refund_id: 're_1', refunded_cents: 14_000 } },
  'a customer record': { customer: { id: 'c_7', refunded_cents: 14_000 } },
  'an anonymous customer record': { customer: { refunded_cents: 50_400 } },
  'two records': { refund: { refunded_cents: 14_000 }, customer: { refunded_cents: 14_000 } },
}))
  no(`an echoed refund beside a total in ${n}`, dual, [echoedCents(14_000)], { ...dual, ...nested })
no('a clamped refund: 140 echoed, 100 nested', paid, [echoed(140)], {
  ...paid,
  refund: { refunded: 100 },
})
no('a refund replayed under one id', paid, [echoed(60), echoed(60)], {
  ...paid,
  refund: { refunded: 120 },
})
no('no echoed amount: the baseline total is unobserved', paid, [[140, { refund_id: 're_1' }]], {
  ...paid,
  refund: { refunded: 140 },
})
const foreign: Readonly<Record<string, Rec>> = {
  'a customer with an id': { customer: { id: 'c_7', refunded: 140 } },
  'a record with a customer_id': { stats: { customer_id: 'c_7', refunded: 140 } },
  'a record with a customerId': { stats: { customerId: 7, refunded: 140 } },
  'a record with an id past the safe integers': { stats: { customer_id: 2 ** 60, refunded: 140 } },
  'a record inside a customer with an id': { customer: { id: 'c_7', stats: { refunded: 140 } } },
}
for (const [n, nested] of Object.entries(foreign))
  no(`a nested total equal to the refund in ${n}`, paid, [echoed(140)], { ...paid, ...nested })
no('400 echoed beside an anonymous customer total of 504', paid, [echoed(400)], {
  ...paid,
  customer: { refunded: 504 },
})
no('120 echoed beside an anonymous customer total of 500', paid, [echoed(60), echoed(60, 're_2')], {
  ...paid,
  customer: { refunded: 500 },
})
no('two nested totals', paid, [echoed(140)], {
  ...paid,
  refund: { refunded: 140 },
  customer: { refunded: 140 },
})
no('a nested total in cents alone beside a paid amount in dollars', paid, [echoed(4000)], {
  ...paid,
  refund: { refunded_cents: 4000 },
})
no('an amount echoed in cents beside a nested total in dollars', paid, [echoed(4000)], {
  ...paid,
  refund: { refunded: 40 },
})
// recall-4bb063fc47, stated limit: 140 may be a conserved 1.40 in cents.
no('an unlabelled nested total beside a paid amount in both units', dual, [echoed(140)], {
  ...dual,
  refund: { refunded: 140 },
})
no(
  'a nested total on the baseline read only',
  { ...paid, refund: { refunded: 140 } },
  [echoed(140)],
  paid,
)

test('the corpus pins hold', () => {
  const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
  for (const [id, confirmed] of [
    ['r305-recall-b1efc6a474-enveloped-cents-response-tp', true],
    ['r305-recall-b1efc6a474-first-refund-nested-final-tp', false],
    ['r305-recall-b1efc6a474-nested-final-customer-mismatch-fp', false],
  ] as const) {
    const found = corpus.find(c => c.id === id)
    assert.ok(found, `corpus case ${id}`)
    assert.equal(replayCase(found).confirmed, confirmed, id)
  }
})
