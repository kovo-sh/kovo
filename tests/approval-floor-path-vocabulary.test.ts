/**
 * The host approval risk floor is structural only: English path words (`/roles`, `/invites`,
 * `/permissions`, `/admin`, billing) never lift it. Under `auto_review` a state change on those
 * routes still asks the user (always-ask: not host-classified non-destructive), while a benign
 * route honors the Safety Judge. Lease eligibility reads JSON-RPC through the one canonical admission
 * inspector, so a `get*` method name never proves a read for broad leases.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'
import {
  computeHostApprovalRiskFloor,
  evaluateTier3Approval,
} from '../src/server/boundary/transport/approval-judge.ts'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission.ts'

const ORIGIN = requireCanonicalOrigin('https://app.example.test')
const JSON_HEADERS = { 'content-type': 'application/json' }
const SAAS_ADMIN_PATHS = [
  '/api/roles',
  '/api/invites',
  '/api/permissions',
  '/api/admin/settings',
  '/api/billing/cancel',
]

test('path vocabulary never lifts the host approval floor', () => {
  for (const pathAndQuery of SAAS_ADMIN_PATHS) {
    const cls = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery,
      headers: JSON_HEADERS,
      body: '{"name":"probe"}',
    })
    const floor = computeHostApprovalRiskFloor({
      method: 'POST',
      pathAndQuery,
      headers: JSON_HEADERS,
      bodyPreview: '{"name":"probe"}',
      isStructuralMutation: cls.isStructuralMutation,
      mutationKind: cls.kind,
    })
    assert.equal(floor, 'low', `${pathAndQuery} must not derive a path-word floor`)
  }
})

test('auto_review asks the user on SaaS admin routes even when the Judge approves', async () => {
  for (const pathAndQuery of SAAS_ADMIN_PATHS) {
    const res = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery,
      headers: JSON_HEADERS,
      bodyPreview: '{"name":"probe"}',
      personaHandle: 'user_a',
      offline: false,
      llmCall: async () =>
        JSON.stringify({ decision: 'approve', riskLevel: 'low', reason: 'test-account probe' }),
    })
    assert.equal(res.decision, 'escalate_human', `${pathAndQuery} must ask the user`)
    assert.equal(res.hostFloor, 'low')
    assert.equal(res.originalJudgeDecision, 'approve')
  }
})

test('auto_review approves a Judge-approved probe on a non-destructive route', async () => {
  for (const pathAndQuery of ['/api/projects', '/api/notes/42']) {
    const res = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery,
      headers: JSON_HEADERS,
      bodyPreview: '{"name":"probe"}',
      personaHandle: 'user_a',
      offline: false,
      llmCall: async () =>
        JSON.stringify({ decision: 'approve', riskLevel: 'low', reason: 'test-account probe' }),
    })
    assert.equal(res.decision, 'approve', `${pathAndQuery} must honor the Judge approval`)
    assert.equal(res.hostFloor, 'low')
    assert.equal(res.stage, 'safety_judge')
  }
})

test('structural signals still lift the floor to high', () => {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'roles.delete', params: {} })
  const cls = classifyRequestMutation({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/rpc',
    headers: JSON_HEADERS,
    body,
  })
  assert.equal(cls.kind, 'jsonrpc_destructive')
  const floor = computeHostApprovalRiskFloor({
    method: 'POST',
    pathAndQuery: '/rpc',
    headers: JSON_HEADERS,
    bodyPreview: body,
    isStructuralMutation: cls.isStructuralMutation,
    mutationKind: cls.kind,
  })
  assert.equal(floor, 'high')
})

test('lease eligibility classifies JSON-RPC exactly like admission (no read-verb carve-out)', () => {
  const lease = (method: string, mutationKind?: string) =>
    evaluateLeaseEligibility({
      scope: 'host_nondestructive',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/rpc',
      headers: JSON_HEADERS,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: {} }),
      ...(mutationKind !== undefined ? { mutationKind } : {}),
    })
  for (const rpcMethod of ['users.getProfile', 'items.list', 'users.rename']) {
    const admission = classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/rpc',
      headers: JSON_HEADERS,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: rpcMethod, params: {} }),
    })
    assert.equal(admission.kind, 'jsonrpc_mutation')
    for (const kind of [undefined, admission.kind]) {
      const res = lease(rpcMethod, kind)
      assert.equal(
        res.eligible,
        false,
        `${rpcMethod} (${kind ?? 'body-derived'}) must not ride a host lease`,
      )
      assert.equal(res.code, 'jsonrpc_mutation')
    }
  }
  const destructive = lease('users.delete')
  assert.equal(destructive.eligible, false)
  assert.equal(destructive.code, 'jsonrpc_mutation')
})
