/**
 * JSON-RPC admission decodes through the shared protocol codec and judges destructive escalation only through the
 * shared `hasDestructiveActionToken` predicate (no admission-local verb scan).
 *
 * Defensive QA framing: case- or delimiter-segmented destructive verbs (`delete_account`, `deleteAccount`,
 * `wallet.transfer`) classify as `jsonrpc_destructive` with the `high` host approval floor. Single-case segments have
 * no word boundaries, so the shared predicate fails closed on a leading verb stem (`deleteaccount`, `evaluation`,
 * `executionstatus`, `closestpeer`). Mixed-case clean twins (`ui.dropdownOptions`, `undeleteDraft`) stay plain
 * `jsonrpc_mutation`. Undecodable envelopes (mixed batch, invalid method, batch beyond the codec's decoded calls) fail
 * closed as malformed. Pure, in-process.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'
import { computeHostApprovalRiskFloor } from '../src/server/boundary/transport/approval-judge.ts'
import {
  classifyRequestMutation,
  inspectJsonRpcPayload,
} from '../src/server/boundary/transport/request-admission-mutation.ts'

const HEADERS = { 'content-type': 'application/json' }
const rpcBody = (method: string): string =>
  JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: [] })

function admit(method: string) {
  const body = rpcBody(method)
  const cls = classifyRequestMutation({
    method: 'POST',
    pathAndQuery: '/rpc',
    body,
    headers: HEADERS,
  })
  const floor = computeHostApprovalRiskFloor({
    method: 'POST',
    pathAndQuery: '/rpc',
    bodyPreview: body,
    headers: HEADERS,
    isStructuralMutation: cls.isStructuralMutation,
    mutationKind: cls.kind,
  })
  const leaseWithKind = evaluateLeaseEligibility({
    scope: 'route',
    method: 'POST',
    pathAndQuery: '/rpc',
    body,
    headers: HEADERS,
    mutationKind: cls.kind,
    isStructuralMutation: cls.isStructuralMutation,
  })
  // Lease path without a pre-computed kind reads the body through `readJsonRpcCarrier` + the body-key scan.
  const leaseBodyOnly = evaluateLeaseEligibility({
    scope: 'host_nondestructive',
    method: 'POST',
    pathAndQuery: '/rpc',
    body,
    headers: HEADERS,
  })
  return { kind: cls.kind, floor, leaseWithKind, leaseBodyOnly }
}

describe('destructive verbs escalate via the shared predicate', () => {
  for (const m of [
    'delete_account',
    'deleteAccount',
    'wallet.transfer',
    'rpc_REVOKE_TOKEN',
    'HTTPDelete',
    // Single-case segments: the shared predicate fails closed on a leading verb stem.
    'deleteaccount',
    'evaluation',
    'executionstatus',
    'closestpeer',
  ]) {
    test(`${m}: jsonrpc_destructive, high floor, lease-ineligible`, () => {
      const r = admit(m)
      assert.equal(r.kind, 'jsonrpc_destructive', `${m} classified ${r.kind}`)
      assert.equal(r.floor, 'high', `${m} floor ${r.floor}`)
      assert.equal(r.leaseWithKind.eligible, false, `${m} route lease eligible`)
      assert.equal(r.leaseBodyOnly.eligible, false, `${m} host_nondestructive lease eligible`)
    })
  }
})

describe('clean names stay plain mutations', () => {
  for (const m of ['getblockcount', 'ui.dropdownOptions', 'undeleteDraft', 'eth_getBalance']) {
    test(`${m}: jsonrpc_mutation, medium floor`, () => {
      const r = admit(m)
      assert.equal(r.kind, 'jsonrpc_mutation', `${m} classified ${r.kind}`)
      assert.equal(r.floor, 'medium')
      // host_nondestructive never leases a JSON-RPC mutation, segmented or not.
      assert.equal(r.leaseBodyOnly.eligible, false)
    })
  }
})

describe('batches decode through the shared codec', () => {
  const call = (method: string, id: number) => ({ jsonrpc: '2.0', id, method })

  test('a destructive call anywhere in a batch escalates the whole batch', () => {
    const body = JSON.stringify([call('getblockcount', 1), call('remove_pruned_funds', 2)])
    const r = inspectJsonRpcPayload(body, HEADERS)
    assert.equal(r.malformed, false)
    assert.equal(r.hasDestructiveMethod, true)
    assert.deepEqual(r.methods, ['getblockcount', 'remove_pruned_funds'])
  })

  test('clean batch stays a non-destructive mutation', () => {
    const body = JSON.stringify([call('getblockcount', 1), call('ui.dropdownOptions', 2)])
    const r = inspectJsonRpcPayload(body, HEADERS)
    assert.equal(r.malformed, false)
    assert.equal(r.hasMutationMethod, true)
    assert.equal(r.hasDestructiveMethod, false)
  })

  test('batch beyond the decoded calls fails closed as malformed', () => {
    const body = JSON.stringify(Array.from({ length: 40 }, (_, i) => call('getblockcount', i)))
    const r = inspectJsonRpcPayload(body, HEADERS)
    assert.equal(r.isJsonRpc, true)
    assert.equal(r.malformed, true)
    assert.equal(r.hasMutationMethod, true)
  })

  test('undecodable envelopes fail closed as malformed', () => {
    for (const body of [
      JSON.stringify([call('getblockcount', 1), { id: 2, method: 'x' }]),
      JSON.stringify(call('has space', 1)),
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 42 }),
    ]) {
      const r = inspectJsonRpcPayload(body, HEADERS)
      assert.equal(r.isJsonRpc, true, body)
      assert.equal(r.malformed, true, body)
      assert.equal(r.hasMutationMethod, true, body)
    }
  })
})
