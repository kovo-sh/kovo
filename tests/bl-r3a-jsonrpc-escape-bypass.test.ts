/**
 * BL R3a: JSON-escaped `jsonrpc` keys must never skip the lease-side JSON-RPC classifier.
 *
 * `{"j\u0073onrpc":"2.0",...}` decodes to the same envelope as the literal key; the classifier parses
 * every JSON-shaped body strictly instead of pre-filtering on raw text, so the escaped spelling lands
 * on the same `jsonrpc_mutation` refusal as the literal one (fail closed), never `'none'`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'
import type { LeaseEligibilityScope } from '../src/server/approval-pattern.ts'

const JSON_HEADERS = { 'content-type': 'application/json' }
const SCOPES: readonly LeaseEligibilityScope[] = ['route', 'prefix', 'host_nondestructive', 'any']

function lease(
  scope: LeaseEligibilityScope,
  body: string,
  headers: Record<string, string> = JSON_HEADERS,
) {
  return evaluateLeaseEligibility({
    method: 'POST',
    pathAndQuery: '/api/v1/rpc',
    body,
    headers,
    scope,
  })
}

const LITERAL = '{"jsonrpc":"2.0","method":"admin.delete"}'
const ESCAPED = [
  '{"j\\u0073onrpc":"2.0","method":"admin.delete"}',
  '{"\\u006a\\u0073onrpc":"2.0","method":"admin.delete"}',
]

test('escaped jsonrpc keys classify identically to the literal key on every scope', () => {
  for (const scope of SCOPES) {
    const literal = lease(scope, LITERAL)
    assert.equal(literal.eligible, false)
    assert.equal(literal.code, 'jsonrpc_mutation')
    for (const body of ESCAPED) {
      assert.deepEqual(lease(scope, body), literal, `${scope}: ${body}`)
      assert.deepEqual(
        lease(scope, `[${body}]`),
        lease(scope, `[${LITERAL}]`),
        `${scope}: batch ${body}`,
      )
    }
  }
})

test('non-JSON and non-JSON-RPC bodies stay outside the JSON-RPC classifier', () => {
  for (const body of ['{"name":"widget","count":2}', '[{"name":"widget"}]', 'name=widget']) {
    const headers = body.startsWith('name=')
      ? { 'content-type': 'application/x-www-form-urlencoded' }
      : JSON_HEADERS
    assert.deepEqual(lease('route', body, headers), { eligible: true }, body)
    assert.notEqual(lease('prefix', body, headers).code, 'jsonrpc_mutation', body)
  }
  assert.deepEqual(lease('route', '{"jsonrpc":"2.0","method":"items.list"}'), { eligible: true })
  // A strict rejection that is not a JSON-RPC envelope keeps its body-scan refusal code.
  assert.equal(lease('prefix', '{"name":"a","name":"b"}').code, 'body_unscannable')
  assert.equal(lease('route', '{"jsonrpc":"2.0","method":').eligible, false)
})
