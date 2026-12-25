/**
 * Stage 1C (deterministic benign fast path) must never approve below the host-computed approval
 * floor: an elevated `facts.hostFloor` falls through to Stage 2, which enforces the floor. A `low`
 * floor keeps the zero-LLM fast path only for safe methods and verified read-only GraphQL; an
 * unauthenticated empty-body POST is mutating by method and always reaches the Safety Judge.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildApprovalRequestFacts,
  evaluateTier3Approval,
} from '../src/server/boundary/transport/approval-judge.ts'
import type { Tier3ApprovalInput } from '../src/server/boundary/transport/approval-judge.ts'
import { evaluateRouteAndFastPathStage } from '../src/server/boundary/transport/approval-judge-stages.ts'
import type { ApprovalRiskLevel } from '../src/server/boundary/transport/approval-judge-types.ts'
import { detectMethodOverride } from '../src/server/core/scope/policy.ts'

const ORIGIN = requireCanonicalOrigin('https://app.example.com')
const PATH = '/api/actions/probe-0001'

function emptyBodyPost(overrides: Partial<Tier3ApprovalInput> = {}): Tier3ApprovalInput {
  return {
    policy: 'auto_review',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: PATH,
    personaHandle: null,
    bodyPreview: '',
    offline: false,
    ...overrides,
  }
}

function factsFor(input: Tier3ApprovalInput, hostFloor?: ApprovalRiskLevel) {
  return buildApprovalRequestFacts({
    origin: input.origin,
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    personaHandle: input.personaHandle ?? null,
    bodyPreview: input.bodyPreview,
    mutationKind: 'http_mutation',
    ...(hostFloor !== undefined ? { hostFloor } : {}),
  })
}

describe('Stage 1C benign fast path respects facts.hostFloor', () => {
  test('low host floor sends an unauthenticated empty-body POST to the Safety Judge', async () => {
    let judgeCalls = 0
    const llmCall: Tier3ApprovalInput['llmCall'] = async () => {
      judgeCalls += 1
      return JSON.stringify({ decision: 'escalate_human', riskLevel: 'low', reason: 'unsure' })
    }
    const res = await evaluateTier3Approval(emptyBodyPost({ llmCall }))
    assert.equal(judgeCalls, 1)
    assert.equal(res.decision, 'escalate_human')
    assert.equal(res.stage, 'safety_judge')
    assert.equal(res.hostFloor, 'low')
  })

  test('low host floor keeps the zero-LLM safe-method fast path', async () => {
    const llmCall: Tier3ApprovalInput['llmCall'] = async () => assert.fail('judge must not run')
    const res = await evaluateTier3Approval(emptyBodyPost({ method: 'GET', llmCall }))
    assert.equal(res.decision, 'approve')
    assert.equal(res.stage, 'benign_fast_path')
    assert.equal(res.decidedBy, 'auto-review:rule')
    assert.equal(res.hostFloor, 'low')
    assert.equal(res.usedLlm, false)
  })

  for (const hostFloor of ['medium', 'high'] as const) {
    test(`elevated host floor (${hostFloor}) bypasses the fast path and is enforced by Stage 2`, async () => {
      let judgeCalls = 0
      const llmCall: Tier3ApprovalInput['llmCall'] = async () => {
        judgeCalls += 1
        return JSON.stringify({ decision: 'approve', riskLevel: 'low', reason: 'benign' })
      }
      const res = await evaluateTier3Approval(emptyBodyPost({ hostFloor, llmCall }))
      assert.notEqual(res.stage, 'benign_fast_path')
      assert.equal(judgeCalls, 1)
      assert.equal(res.hostFloor, hostFloor)
      assert.notEqual(res.decision, 'approve')
    })

    test(`elevated host floor (${hostFloor}) offline escalates instead of fast-path approving`, async () => {
      const res = await evaluateTier3Approval(emptyBodyPost({ hostFloor, offline: true }))
      assert.equal(res.decision, 'escalate_human')
      assert.equal(res.stage, 'fail_safe')
      assert.equal(res.hostFloor, hostFloor)
    })
  }

  test('stage function returns null for every benign shape when facts.hostFloor is elevated', () => {
    const shapes: Tier3ApprovalInput[] = [
      emptyBodyPost({ method: 'GET' }),
      emptyBodyPost({ method: 'HEAD' }),
      emptyBodyPost({
        pathAndQuery: '/graphql',
        bodyPreview: '{"query":"query { viewer { id } }"}',
        // Verified GraphQL reads need a host-confirmed endpoint (a `/graphql` path alone is a cold-start write).
        confirmedGraphqlEndpoints: ['/graphql'],
      }),
    ]
    for (const input of shapes) {
      const override = detectMethodOverride({
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        body: input.bodyPreview ?? null,
      })
      const low = evaluateRouteAndFastPathStage(
        input,
        factsFor(input),
        input.method,
        input.pathAndQuery,
        override,
      )
      assert.equal(low?.stage, 'benign_fast_path', `low floor must fast-path ${input.pathAndQuery}`)
      assert.equal(low?.hostFloor, 'low')
      const elevated = evaluateRouteAndFastPathStage(
        input,
        factsFor(input, 'medium'),
        input.method,
        input.pathAndQuery,
        override,
      )
      assert.equal(elevated, null, `medium floor must not fast-path ${input.pathAndQuery}`)
    }
  })
})
