// @kernel @fixes R3-05
/**
 * `decodeRequestFields` reads request JSON through the lossless wire decoder (C79-W1-K2-HOST-FACT-WIRE-JSON, QA 14e6205d7
 * P1-5):
 *  1. A repeated request key (literal or only after unicode-escape decoding, at any depth) never folds last-wins: the
 *     body stays opaque, so no credit / tampering reader sees the folded value.
 *  2. The BH67 shape (`requestJson` already folded by `JSON.parse`, unfolded wire text in `requestBody`) is opaque too.
 *  3. A request body past the registered broker body ceiling is opaque, never parsed.
 *  4. A numeral the IEEE-754 double folds (`2^53+1`) is opaque too (QA-C3FFAE4CA n5).
 *  5. Clean unique JSON, structured JSON, form and blank bodies read exactly as before.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { decodeRequestFields } from '../src/server/host-fact-log.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'

const JSON_CT = { 'content-type': 'application/json' }
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const step = (
  requestJson: unknown,
  requestHeaders: Record<string, string> | null = JSON_CT,
  requestBody?: string | null,
) => ({
  method: 'POST',
  pathAndQuery: '/v1/wallets/w1/deposit',
  requestJson,
  requestHeaders,
  ...(requestBody === undefined ? {} : { requestBody }),
})

const DUPLICATE_BODIES = [
  '{"amount":100,"amount":-5}',
  '{"amount":100,"am\\u006funt":-5}',
  '{"\\u0061mount":100,"amount":-5}',
  '{"transfer":{"amount":100,"to":"w2","amount":-5}}',
  '[{"amount":1},{"amount":2,"amount":-2}]',
  ' {"amount":100 , "amount" : -5}\n',
]

test('decodeRequestFields: a repeated request key (literal, escape-colliding, nested) stays opaque', () => {
  for (const body of DUPLICATE_BODIES) {
    for (const headers of [JSON_CT, null]) {
      assert.equal(decodeRequestFields(step(body, headers)), body, body)
    }
  }
})

test('decodeRequestFields: a folded requestJson beside its unfolded BH67 requestBody stays opaque', () => {
  for (const body of DUPLICATE_BODIES) {
    const folded: unknown = JSON.parse(body)
    assert.equal(decodeRequestFields(step(folded, JSON_CT, body)), body, body)
  }
})

test('decodeRequestFields: a repeat after a String#trim-only prefix (BOM / NBSP / VT / FF) stays opaque', () => {
  for (const pre of ['\uFEFF', '\u00A0', '\v', '\f', '\u2028']) {
    const body = `${pre}{"amount":100,"amount":-5}`
    for (const headers of [JSON_CT, null])
      assert.equal(decodeRequestFields(step(body, headers)), body, JSON.stringify(pre))
    assert.equal(
      decodeRequestFields(step(body, JSON_CT, body)),
      body,
      `${JSON.stringify(pre)} (BH67)`,
    )
  }
})

test('decodeRequestFields: an over-ceiling JSON request body is opaque, never parsed', () => {
  const body = `{"amount":5,"memo":"${'a'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES)}"}`
  assert.equal(decodeRequestFields(step(body)), body)
})

test('decodeRequestFields: clean unique JSON reads exactly as JSON.parse', () => {
  for (const body of [
    '{"amount":100}',
    '{"amount":-5,"note":"a\\u006d"}',
    '{"transfer":{"amount":100,"to":"w2"},"amounts":[1,2,2]}',
    '{"__proto__":{"amount":1},"amount":2}',
    '[1,2,3]',
    '"text"',
    '42',
    'null',
  ]) {
    assert.deepStrictEqual(decodeRequestFields(step(body)), JSON.parse(body), body)
    assert.deepStrictEqual(
      decodeRequestFields(step(JSON.parse(body), JSON_CT, body)),
      JSON.parse(body),
      `${body} (structured + unique requestBody)`,
    )
  }
})

test('decodeRequestFields: a numeral the double folds stays opaque (QA-C3FFAE4CA n5), never the folded reading', () => {
  for (const body of ['{"amount":9007199254740993}', '{"transfer":{"id":12345678901234567890}}']) {
    assert.equal(decodeRequestFields(step(body)), body, body)
    assert.equal(decodeRequestFields(step(JSON.parse(body), JSON_CT, body)), body, `${body} (BH67)`)
  }
})

test('decodeRequestFields: structured, form, malformed and blank bodies keep their prior readings', () => {
  assert.deepEqual(decodeRequestFields(step({ amount: 50 })), { amount: 50 })
  assert.deepEqual(decodeRequestFields(step({ amount: 50 }, JSON_CT, null)), { amount: 50 })
  assert.deepEqual(decodeRequestFields(step('amount=50&note=x', FORM)), { amount: 50, note: 'x' })
  assert.deepEqual(decodeRequestFields(step('amount=50', FORM, 'amount=50')), { amount: 50 })
  assert.equal(
    decodeRequestFields(step('{"amount":50}', FORM)),
    '{"amount":50}',
    'form-declared JSON text stays opaque',
  )
  assert.equal(decodeRequestFields(step('  ')), undefined)
  assert.equal(decodeRequestFields(step(undefined)), undefined)
  assert.equal(decodeRequestFields(step(null)), null)
})
