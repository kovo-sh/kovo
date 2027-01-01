/**
 * systemic-e4f091e924 regression guard: the tier-1 browser read-only POST verdict must agree with the GraphQL codec when a
 * URL `?query=` / `?operationName=` carrier sits beside a JSON body envelope. URL-first servers run the URL document,
 * so a differing URL carrier is ambiguous and must never be admitted as a read-only GraphQL POST below tier 2.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyBrowserHttpRequest,
  isReadOnlyProtocolPost,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  decodeProtocolRequest,
  isProtocolReadOperation,
} from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app-a.example'
const READ_BODY = JSON.stringify({ query: '{ me { id } }' })
const JSON_HEADERS = { 'content-type': 'application/json' }

function classify(url: string, body: string) {
  return classifyBrowserHttpRequest({
    method: 'POST',
    url,
    body,
    tier: 1,
    canRead: origin => origin === ORIGIN,
    allowLocalLab: false,
    scopePolicy: undefined,
    headers: JSON_HEADERS,
  })
}

describe('browser read-only GraphQL POST with a URL carrier', () => {
  test('URL ?query= mutation beside a read-only body is not admitted at tier 1', () => {
    const url = `${ORIGIN}/graphql?query=${encodeURIComponent('mutation { deleteAccount { ok } }')}`
    const decoded = decodeProtocolRequest({
      origin: ORIGIN,
      method: 'POST',
      path: new URL(url).pathname + new URL(url).search,
      headers: JSON_HEADERS,
      body: READ_BODY,
    })
    // The shared codec already treats the differing URL carrier as a non-read (truncated) GraphQL request.
    assert.equal(decoded.transport, 'graphql')
    assert.equal(isProtocolReadOperation(decoded), false)
    assert.equal(
      isReadOnlyProtocolPost({ url: new URL(url), headers: JSON_HEADERS, body: READ_BODY }),
      false,
    )
    const verdict = classify(url, READ_BODY)
    assert.equal(verdict.readOnlyGraphql, false)
    assert.equal(verdict.allowed, false)
    assert.equal(verdict.reason, 'tier_too_low')
  })

  test('URL ?operationName= differing from the body selector is not admitted at tier 1', () => {
    const body = JSON.stringify({
      query: 'query Me { me { id } } mutation Wipe { deleteAccount { ok } }',
      operationName: 'Me',
    })
    const url = `${ORIGIN}/graphql?operationName=Wipe`
    const verdict = classify(url, body)
    assert.equal(verdict.readOnlyGraphql, false)
    assert.equal(verdict.allowed, false)
  })

  test('clean twin: plain read-only body (no URL carrier) stays admitted', () => {
    const verdict = classify(`${ORIGIN}/graphql`, READ_BODY)
    assert.equal(verdict.allowed, true)
    assert.equal(verdict.readOnlyGraphql, true)
  })

  test('clean twin: URL ?query= repeating the body document byte-for-byte stays admitted', () => {
    const url = `${ORIGIN}/graphql?query=${encodeURIComponent('{ me { id } }')}`
    const verdict = classify(url, READ_BODY)
    assert.equal(verdict.allowed, true)
    assert.equal(verdict.readOnlyGraphql, true)
  })
})
