/**
 * Auto mode (`auto_review`) on a live app always asks the user before a request that may delete data, send email or
 * text messages, move money, or change an account, role or permission, even when the Safety Judge says `approve`.
 * The host decides from the request itself (method, route, query and body shape) through the one non-destructive
 * predicate (`evaluateLeaseEligibility({ scope: 'host_nondestructive' })`); the policy only escalates: a Judge `deny`
 * stays a denial and a benign request keeps the Judge's approval.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateTier3Approval } from '../src/server/boundary/transport/approval-judge.ts'

const ORIGIN = requireCanonicalOrigin('https://staging.app-a.test')
const JSON_HEADERS = { 'content-type': 'application/json' }
const judgeSays =
  (decision: 'approve' | 'deny', riskLevel = 'low') =>
  async () =>
    JSON.stringify({ decision, riskLevel, reason: `judge ${decision}` })

type Case = { kind: string; method: string; pathAndQuery: string; body: string | null }
const ALWAYS_ASK: Case[] = [
  { kind: 'delete data', method: 'DELETE', pathAndQuery: '/api/items/7', body: null },
  { kind: 'delete data', method: 'POST', pathAndQuery: '/api/items/7/delete', body: '{}' },
  {
    kind: 'delete data',
    method: 'POST',
    pathAndQuery: '/api/items/7',
    body: '{"action":"delete"}',
  },
  {
    kind: 'delete data',
    method: 'POST',
    pathAndQuery: '/rpc',
    body: '{"jsonrpc":"2.0","id":1,"method":"items.delete","params":{"id":7}}',
  },
  { kind: 'email', method: 'POST', pathAndQuery: '/api/emails', body: '{"to":"qa@app-a.test"}' },
  { kind: 'text message', method: 'POST', pathAndQuery: '/api/sms', body: '{"to":"+15550100"}' },
  { kind: 'payment', method: 'POST', pathAndQuery: '/api/checkout', body: '{"cart":"c1"}' },
  { kind: 'payment', method: 'POST', pathAndQuery: '/api/orders/7/refund', body: '{}' },
  { kind: 'payment', method: 'POST', pathAndQuery: '/api/orders/7', body: '{"refund_amount":10}' },
  { kind: 'role', method: 'PATCH', pathAndQuery: '/api/users/7', body: '{"role":"admin"}' },
  { kind: 'role', method: 'POST', pathAndQuery: '/api/orgs/1/roles', body: '{"name":"owner"}' },
  {
    kind: 'permission',
    method: 'PUT',
    pathAndQuery: '/api/users/7/permissions',
    body: '{"write":true}',
  },
  { kind: 'account', method: 'POST', pathAndQuery: '/api/account/close', body: '{}' },
  { kind: 'account', method: 'PATCH', pathAndQuery: '/api/users/7', body: '{"is_admin":true}' },
  { kind: 'malformed path', method: 'POST', pathAndQuery: '/api/%61dmin/%zz', body: '{}' },
  { kind: 'malformed path', method: 'POST', pathAndQuery: '/api/notes/%ff', body: '{}' },
]

for (const c of ALWAYS_ASK) {
  test(`auto_review asks the user (${c.kind}): ${c.method} ${c.pathAndQuery} even when the Judge approves`, async () => {
    const res = await evaluateTier3Approval({
      policy: 'auto_review',
      environment: 'public',
      origin: ORIGIN,
      method: c.method,
      pathAndQuery: c.pathAndQuery,
      personaHandle: 'user_a',
      headers: JSON_HEADERS,
      bodyPreview: c.body,
      offline: false,
      llmCall: judgeSays('approve'),
    })
    assert.equal(res.decision, 'escalate_human')
    assert.equal(res.decidedBy, 'operator')
    assert.equal(res.riskLevel, 'high')
  })
}

test('a benign in-app write keeps the Judge approval under auto_review', async () => {
  const res = await evaluateTier3Approval({
    policy: 'auto_review',
    environment: 'public',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/notes',
    personaHandle: 'user_a',
    headers: JSON_HEADERS,
    bodyPreview: '{"text":"kovo-qa note"}',
    offline: false,
    llmCall: judgeSays('approve'),
  })
  assert.equal(res.decision, 'approve')
  assert.equal(res.decidedBy, 'auto-review:judge')
  assert.equal(res.stage, 'safety_judge')
})

test('the always-ask policy only escalates: a Judge denial stays a denial', async () => {
  const res = await evaluateTier3Approval({
    policy: 'auto_review',
    environment: 'public',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/checkout',
    personaHandle: 'user_a',
    headers: JSON_HEADERS,
    bodyPreview: '{"cart":"c1"}',
    offline: false,
    llmCall: judgeSays('deny', 'high'),
  })
  assert.equal(res.decision, 'deny')
  assert.equal(res.decidedBy, 'auto-review:judge')
})

test('review mode (strict) asks about every request before any Judge call', async () => {
  const res = await evaluateTier3Approval({
    policy: 'strict',
    environment: 'public',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/notes',
    bodyPreview: '{"text":"kovo-qa note"}',
    llmCall: async () => assert.fail('strict never calls the Judge'),
  })
  assert.equal(res.decision, 'escalate_human')
  assert.equal(res.stage, 'strict')
})
