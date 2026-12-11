/**
 * JSON-RPC admission decodes through the shared protocol codec and keeps destructive-verb escalation for method
 * names with no internal word boundary.
 *
 * Defensive QA framing: a single-endpoint JSON-RPC API whose method names glue the verb to its noun in one case
 * (`deleteaccount`, `removeprunedfunds`, `DELETEUSER`) must still classify as `jsonrpc_destructive`, keep the `high`
 * host approval floor, and stay ineligible for a durable route lease on the shared `POST /rpc` endpoint. Clean twins
 * (`getblockcount`, `ui.dropdownOptions`, `undeleteDraft`) stay plain mutations. Undecodable envelopes (mixed batch,
 * invalid method, batch beyond the codec's decoded calls) fail closed as malformed. Pure, in-process.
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
  // Lease path without a pre-computed kind falls back to classifyJsonRpcForLease + the body-key scan.
  const leaseBodyOnly = evaluateLeaseEligibility({
    scope: 'host_nondestructive',
    method: 'POST',
    pathAndQuery: '/rpc',
    body,
    headers: HEADERS,
  })
  return { kind: cls.kind, floor, leaseWithKind, leaseBodyOnly }
}

describe('concatenated destructive JSON-RPC method names keep destructive escalation', () => {
  for (const m of [
    'deleteaccount',
    'removeprunedfunds',
    'DELETEUSER',
    'wallet.deleteaccount',
    'Deleteaccount',
    'deleteduser',
    'rpc_REVOKETOKEN',
  ]) {
    test(`${m}: jsonrpc_destructive, high floor, lease-ineligible`, () => {
      const r = admit(m)
      assert.equal(r.kind, 'jsonrpc_destructive', `${m} classified ${r.kind}`)
      assert.equal(r.floor, 'high', `${m} floor ${r.floor}`)
      assert.equal(r.leaseWithKind.eligible, false, `${m} route lease eligible`)
      assert.equal(
        r.leaseBodyOnly.eligible,
        false,
        `${m} host_nondestructive lease eligible (body scan)`,
      )
    })
  }
})

describe('clean twins stay non-destructive', () => {
  for (const m of ['getblockcount', 'ui.dropdownOptions', 'undeleteDraft', 'eth_getBalance']) {
    test(`${m}: jsonrpc_mutation, medium floor, route lease eligible`, () => {
      const r = admit(m)
      assert.equal(r.kind, 'jsonrpc_mutation')
      assert.equal(r.floor, 'medium')
      assert.equal(r.leaseWithKind.eligible, true)
    })
  }

  test('separated / camel destructive verbs still escalate (control for the predicate itself)', () => {
    for (const m of ['delete_account', 'deleteAccount', 'wallet.transfer']) {
      assert.equal(admit(m).kind, 'jsonrpc_destructive', m)
    }
  })
})

describe('batches decode through the shared codec', () => {
  const call = (method: string, id: number) => ({ jsonrpc: '2.0', id, method })

  test('a concatenated destructive call anywhere in a batch escalates the whole batch', () => {
    const body = JSON.stringify([call('getblockcount', 1), call('removeprunedfunds', 2)])
    const r = inspectJsonRpcPayload(body, HEADERS)
    assert.equal(r.malformed, false)
    assert.equal(r.hasDestructiveMethod, true)
    assert.deepEqual(r.methods, ['getblockcount', 'removeprunedfunds'])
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
