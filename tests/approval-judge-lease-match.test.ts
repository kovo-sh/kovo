/**
 * Judge Stage 1B (`evaluateTier3Approval`) and the broker fast path (`authorizeStateChange`) share
 * ONE durable operator-lease matcher (`matchOperatorLease`). Pins the shared contract: pattern →
 * scope-revision filter → eligibility → live `leaseAuthorizes`, with identical authorizer inputs.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { LeaseMatchContext } from '../src/server/approval-pattern.ts'
import {
  authorizeStateChange,
  buildApprovalRequestFacts,
  evaluateTier3Approval,
} from '../src/server/boundary/transport/approval-judge.ts'
import type { ApprovedEndpointPattern } from '../src/server/boundary/transport/approval-judge.ts'
import { matchOperatorLease } from '../src/server/boundary/transport/approval-judge-stages.ts'

const ORIGIN = requireCanonicalOrigin('https://app.example.com')
const PATH = '/api/items/7'
const BODY = '{"name":"x"}'
const REV = 3

type Call = [string, string, string, string | null | undefined, LeaseMatchContext | undefined]

function recorder(result: boolean) {
  const calls: Call[] = []
  const fn = (o: string, m: string, p: string, h?: string | null, c?: LeaseMatchContext) => {
    calls.push([o, m, p, h, c])
    return result
  }
  return { calls, fn }
}

function facts() {
  return buildApprovalRequestFacts({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: PATH,
    personaHandle: 'alice',
    bodyPreview: BODY,
    mutationKind: 'http_mutation',
  })
}

describe('matchOperatorLease (shared Stage 1B / broker matcher)', () => {
  test('bare lease: authorizer decides; pattern is null', () => {
    const ok = recorder(true)
    const base = {
      origin: ORIGIN,
      pathAndQuery: PATH,
      personaHandle: 'alice',
      facts: facts(),
      environmentMode: undefined,
      approvedPatterns: undefined,
      scopeRevision: REV,
    }
    assert.deepEqual(matchOperatorLease({ ...base, leaseAuthorizes: ok.fn }), { pattern: null })
    assert.equal(ok.calls.length, 1)
    const [o, m, p, h, ctx] = ok.calls[0]!
    assert.deepEqual([o, m, p, h], [ORIGIN, 'POST', PATH, 'alice'])
    assert.equal(ctx?.allowExplicitRouteStructural, true)
    assert.equal(ctx?.body, BODY)
    assert.equal(matchOperatorLease({ ...base, leaseAuthorizes: recorder(false).fn }), null)
  })

  test('stale-revision pattern never reaches the authorizer', () => {
    const ok = recorder(true)
    const stale: ApprovedEndpointPattern[] = [
      { origin: ORIGIN, method: 'POST', pathPattern: '/api/items/*', scopeRevision: REV - 1 },
    ]
    const res = matchOperatorLease({
      origin: ORIGIN,
      pathAndQuery: PATH,
      personaHandle: 'alice',
      facts: facts(),
      environmentMode: null,
      approvedPatterns: stale,
      scopeRevision: REV,
      leaseAuthorizes: ok.fn,
    })
    assert.equal(res, null)
    assert.equal(ok.calls.length, 0)
  })

  test('both callers route through the matcher with the same authorizer inputs', async () => {
    const patterns: ApprovedEndpointPattern[] = [
      { origin: ORIGIN, method: 'POST', pathPattern: PATH, scopeRevision: REV },
    ]
    const broker = recorder(true)
    const auth = authorizeStateChange({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: PATH,
      scopeRevision: REV,
      context: { personaHandle: 'alice', body: BODY },
      approvedPatterns: patterns,
      leaseAuthorizes: broker.fn,
    })
    assert.equal(auth.approved, true)
    assert.equal(auth.via, 'operator_pattern')
    assert.equal(auth.pattern?.pathPattern, PATH)

    const judge = recorder(true)
    const evalRes = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: PATH,
      scopeRevision: REV,
      personaHandle: 'alice',
      bodyPreview: BODY,
      approvedPatterns: patterns,
      leaseAuthorizes: judge.fn,
      offline: true,
    })
    assert.equal(evalRes.decision, 'approve')
    assert.equal(evalRes.stage, 'approved_pattern')
    assert.match(evalRes.reason, /approved endpoint pattern \(POST \/api\/items\/7\)/)

    assert.equal(broker.calls.length, 1)
    assert.equal(judge.calls.length, 1)
    assert.deepEqual(broker.calls[0]!.slice(0, 4), judge.calls[0]!.slice(0, 4))
    const { environmentMode: _b, ...brokerCtx } = broker.calls[0]![4]!
    const { environmentMode: _j, ...judgeCtx } = judge.calls[0]![4]!
    assert.deepEqual(brokerCtx, judgeCtx)

    const denied = authorizeStateChange({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: PATH,
      scopeRevision: REV,
      context: { personaHandle: 'alice', body: BODY },
      approvedPatterns: patterns,
      leaseAuthorizes: recorder(false).fn,
    })
    assert.equal(denied.approved, false)
  })
})
