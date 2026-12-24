import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  classifyBrowserHttpRequest,
  isReadOnlyProtocolPost,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app-a.example'
const headers = { 'content-type': 'application/json' }
const readBody = JSON.stringify({ query: 'query Q { viewer { id } }' })
const mutationDoc = 'mutation M { deleteWidget(id: "1") { id } }'
const conflictUrl = `${ORIGIN}/graphql?query=${encodeURIComponent(mutationDoc)}`

function classify(url: string, body: string) {
  return classifyBrowserHttpRequest({
    method: 'POST',
    url,
    body,
    tier: 1,
    canRead: origin => origin === ORIGIN,
    allowLocalLab: false,
    scopePolicy: undefined,
    headers,
  })
}

test('tier-1 POST with a URL ?query= mutation beside a read-only JSON body is denied (carrier conflict)', () => {
  const decoded = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'POST',
    path: new URL(conflictUrl).pathname + new URL(conflictUrl).search,
    headers,
    body: readBody,
  })
  assert.equal(decoded.transport, 'graphql')
  assert.equal(decoded.isReadOperation, false, 'codec flags the URL/body carrier conflict')
  assert.equal(
    isReadOnlyProtocolPost({ url: new URL(conflictUrl), headers, body: readBody }),
    false,
  )
  const verdict = classify(conflictUrl, readBody)
  assert.equal(verdict.allowed, false)
  assert.equal(verdict.reason, 'tier_too_low')
})

test('clean twin: tier-1 read-only GraphQL POST without a URL carrier stays allowed', () => {
  const verdict = classify(`${ORIGIN}/graphql`, readBody)
  assert.deepEqual(verdict, {
    allowed: true,
    assetHydration: false,
    readOnlyGraphql: true,
    reason: null,
  })
})
