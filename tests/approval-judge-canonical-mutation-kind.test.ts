/**
 * The Tier-3 approval judge derives JSON-RPC / GraphQL risk solely from the canonical admission
 * `classifyRequestMutation` kind (`request-admission-mutation.ts`); it carries no second regex classifier.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildApprovalRequestFacts,
  computeHostApprovalRiskFloor,
  evaluateTier3Approval,
} from '../src/server/boundary/transport/approval-judge.ts'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission.ts'
import * as requestShape from '../src/server/boundary/transport/approval-judge-request-shape.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HEADERS = { 'content-type': 'application/json' }
const rpc = (method: string): string =>
  JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: {} })

test('judge request-shape module no longer exports a duplicate JSON-RPC classifier', () => {
  assert.equal('classifyJsonRpcRiskForJudge' in requestShape, false)
})

test('host risk floor follows the canonical mutation kind for JSON-RPC bodies', () => {
  const cases: Array<[string, 'low' | 'medium' | 'high']> = [
    [rpc('users.getProfile'), 'low'],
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
