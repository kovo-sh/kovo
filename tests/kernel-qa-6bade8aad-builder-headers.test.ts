/**
 * FIX-QA-6BADE8AAD-BUILDER-LOWER-HEADERS: the EvidenceFactGraph builder lowercases header names without a last-wins
 * fold. A request or response header name that repeats once trimmed and lowercased keeps every value (record order)
 * and fails graph integrity closed; distinct single-value headers stay intact and keep integrity.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'

const exchange = (
  exchangeId: string,
  seq: number,
  headers: Pick<RawFactExchangeInput, 'requestHeaders' | 'responseHeaders'>,
): RawFactExchangeInput => ({
  exchangeId,
  seq,
  origin: 'https://app.example.test',
  method: 'GET',
  pathAndQuery: '/api/docs/doc-42',
  arm: 'probe',
  actorPersona: 'org-b:member',
  tenant: 'org-b',
  role: 'member',
  status: 200,
  responseBody: '{"id":"doc-42","title":"plan"}',
  ...headers,
})

test('case-variant duplicate request header keeps every value and fails integrity closed', () => {
  const g = buildEvidenceFactGraph({
    exchanges: [
      exchange('dup', 1, {
        requestHeaders: { authorization: 'Bearer member-b', Authorization: 'Bearer owner-a' },
      }),
    ],
  })
  assert.equal(g.integrity.ok, false)
  assert.deepEqual(g.integrity.repeatedHeaderExchangeIds, ['dup'])
  assert.equal(g.exchanges[0]!.requestHeaders.authorization, 'Bearer member-b, Bearer owner-a')
})

test('whitespace-padded duplicate response header fails integrity closed', () => {
  const g = buildEvidenceFactGraph({
    exchanges: [
      exchange('ok', 1, { requestHeaders: { Authorization: 'Bearer member-b' } }),
      exchange('dup', 2, {
        responseHeaders: { 'Content-Type': 'text/html', ' content-type ': 'application/json' },
      }),
    ],
  })
  assert.equal(g.integrity.ok, false)
  assert.deepEqual(g.integrity.repeatedHeaderExchangeIds, ['dup'])
  assert.equal(g.exchanges[1]!.responseHeaders['content-type'], 'text/html, application/json')
})

test('distinct single-value headers stay lowercased, intact, and keep integrity', () => {
  const g = buildEvidenceFactGraph({
    exchanges: [
      exchange('a', 1, {
        requestHeaders: { Authorization: 'Bearer member-b', 'X-Forwarded-For': '203.0.113.7' },
        responseHeaders: { 'Content-Type': 'application/json' },
      }),
    ],
  })
  assert.equal(g.integrity.ok, true)
  assert.deepEqual(g.integrity.repeatedHeaderExchangeIds, [])
  assert.deepEqual(g.exchanges[0]!.requestHeaders, {
    authorization: 'Bearer member-b',
    'x-forwarded-for': '203.0.113.7',
  })
  assert.equal(g.exchanges[0]!.responseHeaders['content-type'], 'application/json')
  assert.equal(g.exchanges[0]!.hasAuthHeaders, true)
})

test('R3-05 review: a header named like an Object.prototype member keeps its own value and no repeat', () => {
  const g = buildEvidenceFactGraph({
    exchanges: [exchange('proto', 1, { requestHeaders: { Constructor: 'x', toString: 'y' } })],
  })
  assert.equal(g.integrity.ok, true)
  assert.deepEqual(g.exchanges[0]!.requestHeaders, { constructor: 'x', tostring: 'y' })
})
