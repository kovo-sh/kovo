/**
 * The Tier-3 approval judge derives JSON-RPC / GraphQL risk solely from the canonical admission
 * `classifyRequestMutation` kind (`request-admission-mutation.ts`); it carries no second regex classifier.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildApprovalRequestFacts,
  computeHostApprovalRiskFloor,
  evaluateTier3Approval,
} from '../src/server/boundary/transport/approval-judge.ts'
import {
  classifyRequestMutation,
  inspectJsonRpcPayload,
} from '../src/server/boundary/transport/request-admission.ts'
import * as requestShape from '../src/server/boundary/transport/approval-judge-request-shape.ts'

const ORIGIN = requireCanonicalOrigin('https://app.example.test')
const JSON_HEADERS = { 'content-type': 'application/json' }
const rpc = (method: string): string =>
  JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: {} })

test('judge request-shape module no longer exports a duplicate JSON-RPC classifier', () => {
  assert.equal('classifyJsonRpcRiskForJudge' in requestShape, false)
})

test('host risk floor follows the canonical mutation kind for JSON-RPC bodies', () => {
  const cases: Array<[string, 'low' | 'medium' | 'high']> = [
    [rpc('users.getProfile'), 'medium'],
    [rpc('users.rename'), 'medium'],
    [rpc('users.deleteAccount'), 'high'],
    ['{"jsonrpc":"2.0","id":1,"method":"users.get","method":"users.delete"}', 'high'],
  ]
  for (const [body, expected] of cases) {
    const input = {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      body,
      headers: JSON_HEADERS,
    }
    const mutationKind = classifyRequestMutation(input).kind
    const floor = computeHostApprovalRiskFloor({ ...input, bodyPreview: body, mutationKind })
    assert.equal(floor, expected, `${mutationKind}: ${body}`)
    const facts = buildApprovalRequestFacts({ ...input, bodyPreview: body, mutationKind })
    assert.equal(facts.mutationKind, mutationKind)
    assert.equal(facts.hostFloor, expected)
  }
})

test('read-named JSON-RPC methods fail closed as mutations; destructive verbs still escalate', () => {
  const classify = (body: string) =>
    classifyRequestMutation({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      body,
      headers: JSON_HEADERS,
    })
  const read = classify('{"jsonrpc":"2.0","method":"getUser","id":1}')
  assert.equal(read.kind, 'jsonrpc_mutation')
  assert.equal(read.isJsonRpc, true)
  assert.equal(read.isStateChanging, true)
  assert.deepEqual(read.jsonRpcMethods, ['getUser'])
  const readInspection = inspectJsonRpcPayload('{"jsonrpc":"2.0","method":"getUser","id":1}')
  assert.equal(readInspection.hasMutationMethod, true)
  assert.equal(readInspection.hasDestructiveMethod, false)

  for (const method of ['eth_getBalance', 'system.ping', 'listUsers', 'health']) {
    assert.equal(classify(rpc(method)).kind, 'jsonrpc_mutation', method)
  }

  const destructiveBody = '{"jsonrpc":"2.0","method":"deleteUser","id":1}'
  const destructive = inspectJsonRpcPayload(destructiveBody)
  assert.equal(destructive.hasDestructiveMethod, true)
  assert.equal(destructive.hasMutationMethod, true)
  const destructiveClass = classify(destructiveBody)
  assert.equal(destructiveClass.kind, 'jsonrpc_destructive')
  assert.equal(destructiveClass.isStructuralMutation, true)
})

test('evaluateTier3Approval without a caller mutationKind classifies through the admission engine', async () => {
  const evaluation = await evaluateTier3Approval({
    policy: 'auto_review',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/rpc',
    personaHandle: 'member_a',
    bodyPreview: rpc('users.rename'),
    headers: JSON_HEADERS,
    offline: true,
  })
  assert.equal(evaluation.hostFloor, 'medium')
  assert.equal(evaluation.decision, 'escalate_human')
})
