/**
 * recall-38f49b4ac5 (QA bug-hunt 01af96d64): SQL Token-Containment rule 4 read the host's own JSON encodings (the JSON
 * body's `body#shape` skeleton, the `multipart#frame` envelope, a bracketed `body:$["k"]` leaf path) as client bytes,
 * so every `"` canary in a JSON-object or multipart body failed `operand_not_host_fresh` even though the query-param
 * control with the identical journal confirms. Rule 4 now reads their decoded strings; the confirming TPs sit beside
 * rejecting FP pins on the same boundary: a decoded JSON key or value, a preamble byte, and a canary RFC 8259 admits
 * verbatim in the raw body (its framing could open the literal) all stay `operand_not_host_fresh`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  settleQueryDifferentialRound,
  type QueryDiffExchange,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type { OrderEpochId } from '../src/server/core/ports/kernel-host-ports.ts'

const EPOCH = 'epoch-rdelta-1c-sql' as OrderEpochId
/** A host-minted `"` breakout canary (MySQL string literal quote) at offset 16. */
const V = 'k7Qm2Xv9Lp4Rt8Wn"||"Zc3Hy6Bd1Fj5Gs0'
const BREAKOUT_SQL = `SELECT id FROM items WHERE title = "${V}"`

interface ProbeShape {
  readonly method?: string
  readonly pathAndQuery?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}
function roundOf(
  probe: ProbeShape,
  sql: string = BREAKOUT_SQL,
  canary: { readonly value: string; readonly quoteOffset: number } = { value: V, quoteOffset: 16 },
): SqlContainmentRound {
  const ex: QueryDiffExchange = {
    exchangeId: 'sql-probe',
    method: probe.method ?? 'POST',
    origin: 'http://app-a.test',
    pathAndQuery: probe.pathAndQuery ?? '/api/items/search',
    stamp: { kind: 'stamped', span: { orderEpochId: EPOCH, startOrder: 10, endOrder: 20 } },
    status: 200,
    requestHeaders: { cookie: 'sid=app-a-member-session', ...probe.headers },
    ...(probe.body === undefined ? {} : { requestBody: probe.body }),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"items":[]}',
  }
  return {
    kind: 'sql_containment',
    vulnClass: 'sqli_boolean',
    probe: ex,
    others: [],
    canary: { kind: 'host_minted', ...canary, entropyBits: 128, mintedOrder: 5 },
    journal: {
      kind: 'complete',
      orderEpochId: EPOCH,
      entries: [
        {
          orderEpochId: EPOCH,
          hostOrder: 12,
          source: { engine: 'mysql', log: 'general_log', location: 'client_statement' },
          text: { kind: 'whole', sql },
        },
      ],
    },
  }
}
const JSON_HEADERS = { 'content-type': 'application/json' }
const jsonRound = (doc: unknown): SqlContainmentRound =>
  roundOf({ headers: JSON_HEADERS, body: JSON.stringify(doc) })
const BOUNDARY = 'kovoBoundaryA1'
const multipartRound = (preamble: string): SqlContainmentRound =>
  roundOf({
    headers: { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` },
    body:
      `${preamble}--${BOUNDARY}\r\nContent-Disposition: form-data; name=q\r\n\r\n${V}\r\n` +
      `--${BOUNDARY}--\r\n`,
  })
const settle = (r: SqlContainmentRound) => settleQueryDifferentialRound(r)

describe('SQL containment rule 4: host JSON encodings are never client quotes', () => {
  test('query-param control: the identical journal confirms', () => {
    const v = settle(
      roundOf({ method: 'GET', pathAndQuery: `/api/items/search?q=${encodeURIComponent(V)}` }),
    )
    assert.equal(v.confirmed, true, v.reason)
  })
  test('a JSON-object body carrying the canary confirms (body#shape is host-synthesized)', () => {
    const v = settle(jsonRound({ q: V, page: 1 }))
    assert.equal(v.confirmed, true, v.reason)
  })
  test('noisy TP: non-identifier keys, nested, null and empty containers stay a TP', () => {
    const v = settle(
      jsonRound({ 'sort-by': 'title', filter: { 'tag list': [], owner: null, extra: {} }, q: V }),
    )
    assert.equal(v.confirmed, true, v.reason)
  })
  test('the canary under a bracketed (non-identifier) slot key confirms', () => {
    const v = settle(jsonRound({ 'search-term': V }))
    assert.equal(v.confirmed, true, v.reason)
  })
  test('a multipart body with a quote-free frame and head confirms (multipart#frame is host-synthesized)', () => {
    const v = settle(multipartRound(''))
    assert.equal(v.confirmed, true, v.reason)
  })

  const rejects: readonly (readonly [string, SqlContainmentRound])[] = [
    ['a decoded quote in a JSON key on an empty container', jsonRound({ 'a"b': {}, q: V })],
    ['a decoded quote in a JSON key on a scalar', jsonRound({ 'a"b': 'x', q: V })],
    ['a decoded quote in another JSON string value', jsonRound({ note: 'say "hi"', q: V })],
    [
      'a \\u0022-escaped quote in another JSON string value',
      roundOf({
        headers: JSON_HEADERS,
        body: `{"note":"\\u0022","q":${JSON.stringify(V)}}`,
      }),
    ],
    ['a quote in the slot before the canary', jsonRound({ q: `x"${V}` })],
    ['a quote in the multipart preamble', multipartRound('preamble "x"\r\n')],
  ]
  for (const [name, round] of rejects)
    test(`FP: ${name} => operand_not_host_fresh`, () => {
      const v = settle(round)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.reasonCode, 'operand_not_host_fresh', v.reason)
    })

  test('FP: a canary RFC 8259 admits verbatim in the raw body never confirms off the body framing', () => {
    // `V` crosses the JSON structure in the raw body: an app reading the raw body unquoted shows a literal opened by the
    // client's own string framing and closed at `V`'s quote.
    const crossing = 'k7Qm2Xv9Lp4Rt8Wn","Zc3Hy6Bd1Fj5Gs0'
    const body = JSON.stringify({ q: crossing, z: crossing.split('","') })
    const r = roundOf({ headers: JSON_HEADERS, body }, `SELECT id FROM docs WHERE doc = ${body}`, {
      value: crossing,
      quoteOffset: 16,
    })
    const v = settle(r)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.reasonCode, 'operand_not_host_fresh', v.reason)
  })
  test('FP: an escaped-quote canary (a `\\` before its quote) in a JSON body never confirms', () => {
    const escaped = 'k7Qm2Xv9Lp4Rt8W\\"||"Zc3Hy6Bd1Fj5Gs0'
    const r = roundOf(
      { headers: JSON_HEADERS, body: JSON.stringify({ q: escaped }) },
      `SELECT id FROM items WHERE title = "${escaped}"`,
      { value: escaped, quoteOffset: 16 },
    )
    const v = settle(r)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.reasonCode, 'operand_not_host_fresh', v.reason)
  })
})
