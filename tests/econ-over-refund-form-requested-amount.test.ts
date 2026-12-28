// @kernel @fixes recall-5f2ce38f78
/**
 * recall-5f2ce38f78: a refund answered with further members counts only when its amount is the one its own request asked
 * for, and that request may be form-encoded. A form names an amount only when every parser reads the same one from it.
 * Each reading runs on `requestedRefund` itself (the object binding refuses some of these bodies for other reasons) and
 * on the verdict of a whole host-signed round.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { requestedRefund } from '../src/server/kernel/support/hydrate-3.ts'
import { MAX_WIRE_BODY_CHARS } from '../src/server/kernel/wire-leaves.ts'

type Entry = NonNullable<Parameters<typeof requestedRefund>[0]>
type Json = Record<string, unknown>

const FORM = 'application/x-www-form-urlencoded'
const PATH = '/v1/orders/1001/refund'
const BODY = 'amount_cents=14000'

interface Sent {
  readonly body?: unknown
  readonly headers?: Record<string, string>
  readonly target?: string
}

/** One refund of an order of which 100.00 was paid, sent as `sent`; the paid amount never moves. */
const SEED: CorpusCase = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-review-0eeb0578ae-keyed-payment-points-at-refund-fp',
)!
/** The refund's own receipt: it names its order, so on its own the amount could be the gross amount of a payment. */
const RECEIPT = { refund_id: 're_1', order_id: '1001', amount_cents: 14_000 }

function confirmed(sent: Sent, answer: Json = RECEIPT, final: Json = {}): boolean {
  return replayCase({
    ...SEED,
    exchanges: SEED.exchanges.map(x => {
      if (x.id === 'r_fin')
        return { ...x, body: JSON.stringify({ id: '1001', paid_cents: 10_000, ...final }) }
      if (x.id !== 'r_a1') return x
      return {
        ...x,
        pathAndQuery: sent.target ?? PATH,
        requestHeaders: sent.headers ?? { 'content-type': FORM },
        requestJson: sent.body ?? BODY,
        body: JSON.stringify(answer),
      }
    }),
  }).confirmed
}

function asked(sent: Sent): number | undefined {
  const entry: Entry = {
    exchangeId: 'r_a1',
    seq: 2,
    timestampMs: 1_700_000_000_000,
    actorPersona: 'member_a',
    step: {
      arm: 'probe',
      method: 'POST',
      route: PATH,
      pathAndQuery: sent.target ?? PATH,
      status: 200,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
      },
      requestHeaders: sent.headers ?? { 'content-type': FORM },
      requestJson: sent.body ?? BODY,
      responseHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify(RECEIPT),
    },
  }
  return requestedRefund(entry)
}

/** `sent` names no refund amount, and the round it belongs to does not confirm. */
function refuses(cases: Readonly<Record<string, Sent>>): void {
  for (const [label, sent] of Object.entries(cases)) {
    assert.equal(asked(sent), undefined, `${label}: requested amount`)
    assert.equal(confirmed(sent), false, `${label}: verdict`)
  }
}
const bodies = (list: readonly string[]): Record<string, Sent> =>
  Object.fromEntries(list.map(body => [body, { body }]))
const typed = (contentType: string): Sent => ({ headers: { 'content-type': contentType } })
const withHeader = (name: string, value: string): Sent => ({
  headers: { 'content-type': FORM, [name]: value },
})

test('TP: a form-encoded refund above the paid amount confirms, as its JSON twin does', () => {
  const json = { body: { amount_cents: 14_000 }, headers: { 'content-type': 'application/json' } }
  assert.equal(asked(json), 14_000, 'JSON twin')
  assert.equal(confirmed(json), true, 'JSON twin')
  const agreeing: Readonly<Record<string, Sent>> = {
    'plain form': {},
    'charset=utf-8': typed(`${FORM}; charset=utf-8`),
    'recased media type and charset': typed('Application/X-WWW-Form-Urlencoded;Charset=UTF-8'),
    'recased header name': { headers: { 'Content-Type': FORM } },
    'exact content-length': withHeader('content-length', String(BODY.length)),
    'percent-encoded key': { body: 'amount%5Fcents=14000' },
    'recased key': { body: 'Amount_Cents=14000' },
  }
  for (const [label, sent] of Object.entries(agreeing)) {
    assert.equal(asked(sent), 14_000, `${label}: requested amount`)
    assert.equal(confirmed(sent), true, `${label}: verdict`)
  }
  // The object binding refuses any declared coding, on the JSON twin too, so only the amount is asserted.
  assert.equal(asked(withHeader('content-encoding', 'identity')), 14_000, 'identity coding')
})

test('a form amount reads beside other members, decimals and an agreeing query', () => {
  assert.equal(asked({ body: 'reason=late+parcel&amount_cents=14000' }), 14_000)
  assert.equal(asked({ body: 'amount=140.50' }), 140.5)
  assert.equal(asked({ body: 'amount=0' }), 0)
  assert.equal(asked({ target: `${PATH}?amount_cents=14000` }), 14_000)
  assert.equal(asked({ target: `${PATH}?notify=1` }), 14_000)
})

test('FP: a gross payment answered to a form refund of another amount rejects', () => {
  const payment = {
    payment_id: 'pay_9',
    amount_cents: 15_000,
    refund_id: 're_1',
    state: 'refunded',
  }
  const order = { id: '1001', amount_cents: 15_000, state: 'refunded' }
  const paid = { body: 'amount_cents=10000' }
  assert.equal(asked(paid), 10_000)
  assert.equal(confirmed(paid, payment), false, 'payment that points at its refund')
  assert.equal(confirmed(paid, { ...order, refund_id: 're_1' }), false, 'order with refund_id')
  assert.equal(confirmed({ body: 'reason=late' }, payment), false, 'no amount requested')
  assert.equal(confirmed(paid, { ...RECEIPT, amount_cents: 10_000 }), false, 'a full refund')
  assert.equal(
    confirmed({}, RECEIPT, { refunds: [{ id: 're_1', amount_cents: 10_000 }] }),
    false,
    'a clamped refund that the final read lists',
  )
})

test('fail closed: a repeated or second amount key names no single amount', () => {
  refuses(
    bodies([
      'amount_cents=14000&amount_cents=5000',
      'amount_cents=14000&amount_cents=14000',
      'amount_cents=14000&Amount_Cents=5000',
      'amount_cents=14000&amount%5Fcents=5000',
      'amount_cents=14000&amount=5000',
      'amount_cents=14000&amount=full',
      'amount_cents=14000&reason=a&reason=b',
    ]),
  )
})

test('fail closed: a body that parsers split or decode differently names no amount', () => {
  refuses({
    ...bodies([
      'amount_cents=14000;amount_cents=5000',
      'amount_cents=14000&note=a;b',
      'amount_cents=14000&note=%ZZ',
      'amount_cents=14000&note=%FF',
      'amount_cents=%ZZ',
      'reason=late',
    ]),
    'digest stand-in': { body: `${BODY}&file=[binary sha256:${'a'.repeat(64)} bytes:9]` },
  })
  assert.equal(asked({ body: `${BODY}&note=${'a'.repeat(MAX_WIRE_BODY_CHARS)}` }), undefined)
})

test('fail closed: an amount that is no strict lossless decimal names no amount', () => {
  const values = ['014000', '0x36b0', '9007199254740993', '1.4e4', '-14000', '+14000', '%2B14000']
  const more = ['', '%2014000', '14000+', '14,000', '14000.', '.5', 'NaN', 'Infinity', 'full']
  refuses(bodies([...values, ...more].map(v => `amount_cents=${v}`)))
})

test('fail closed: a request that is not declared as one whole UTF-8 form names no amount', () => {
  refuses({
    'no content-type': { headers: {} },
    'text/plain': typed('text/plain'),
    json: typed('application/json'),
    'media type prefix': typed(`${FORM}-v2`),
    'iso-8859-1': typed(`${FORM}; charset=iso-8859-1`),
    'second charset': typed(`${FORM}; charset=utf-8; charset=utf-16`),
    'unknown parameter': typed(`${FORM}; boundary=x`),
    'repeated content-type': { headers: { 'content-type': FORM, 'Content-Type': 'text/plain' } },
    gzip: withHeader('content-encoding', 'gzip'),
    'repeated content-encoding': {
      headers: { 'content-type': FORM, 'content-encoding': 'identity', 'Content-Encoding': 'gzip' },
    },
    'content-length too large': withHeader('content-length', String(BODY.length + 1)),
    'content-length too small': withHeader('content-length', String(BODY.length - 1)),
    'malformed content-length': withHeader('content-length', 'abc'),
    'broker cut mark': withHeader('X-Kovo-Truncated', '1'),
  })
})

test('fail closed: a query that names another amount, or has no single reading, names no amount', () => {
  refuses({
    'another amount': { target: `${PATH}?amount_cents=5000` },
    'another recased amount': { target: `${PATH}?Amount_Cents=5000` },
    'another key': { target: `${PATH}?amount=140` },
    'no number': { target: `${PATH}?amount=full` },
    'agreeing, then another': { target: `${PATH}?amount_cents=14000&amount_cents=5000` },
    'second question mark': { target: `${PATH}?a=1?amount_cents=5000` },
    'malformed escape': { target: `${PATH}?note=%ZZ` },
    'before a fragment': { target: `${PATH}?amount_cents=5000#x` },
  })
})
