/**
 * Lease eligibility judges query-carried action / privilege fields exactly like body-carried ones:
 * query parameters and the body go through the same key/value visitor, and an undecodable query
 * carrier fails closed. Every rejecting pin sits next to a benign clean twin that stays eligible.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  evaluateLeaseEligibility,
  matchesApprovedEndpointPattern,
} from '../src/server/approval-pattern.ts'
import { LEASE_BODY_SCAN_MAX_CHARS } from '../src/server/run-safety-budgets.ts'

const ORIGIN = 'https://app.example.test'
const JSON_CT = { 'content-type': 'application/json' }

function lease(scope: 'host_nondestructive' | 'prefix', pathAndQuery: string, body = '{}') {
  return evaluateLeaseEligibility({
    scope,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery,
    body,
    headers: JSON_CT,
    ...(scope === 'prefix' ? { routePattern: '/api/orders/**' } : {}),
  })
}

describe('lease eligibility scans query-carried action fields', () => {
  test('query action value is refused like its body twin; benign query stays eligible', () => {
    const bodyTwin = lease('host_nondestructive', '/api/orders/42', '{"action":"delete"}')
    assert.equal(bodyTwin.eligible, false)
    assert.equal(bodyTwin.code, 'body_destructive_mutation')
    for (const scope of ['host_nondestructive', 'prefix'] as const) {
      for (const query of [
        'action=delete',
        'op=delete',
        'action=cancel&x=1',
        'role=admin',
        '%61ction=del%65te',
      ]) {
        const res = lease(scope, `/api/orders/42?${query}`)
        assert.equal(res.eligible, false, `${scope} ?${query}`)
        assert.equal(res.code, 'body_destructive_mutation', `${scope} ?${query}`)
      }
      const clean = lease(scope, '/api/orders/42?tab=details&page=2')
      assert.equal(clean.eligible, true, clean.reason ?? '')
    }
  })

  test('structured (bracket / dotted) keys are judged per segment in query and form bodies', () => {
    assert.equal(
      lease('host_nondestructive', '/api/orders/42?order[action]=cancel').eligible,
      false,
    )
    assert.equal(
      lease('host_nondestructive', '/api/orders/42?user%5Brole%5D=admin').eligible,
      false,
    )
    assert.equal(lease('host_nondestructive', '/api/orders/42?user.role=admin').eligible, false)
    const formTwin = evaluateLeaseEligibility({
      scope: 'host_nondestructive',
      method: 'POST',
      pathAndQuery: '/api/orders/42',
      body: 'order[action]=cancel',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    })
    assert.equal(formTwin.eligible, false)
    assert.equal(lease('host_nondestructive', '/api/orders/42?order[note]=hello').eligible, true)
  })

  test('semicolon-separated query pairs are judged under both separator readings', () => {
    assert.equal(lease('host_nondestructive', '/api/orders/42?x=1;action=delete').eligible, false)
    assert.equal(lease('host_nondestructive', '/api/orders/42?x=1;tab=details').eligible, true)
  })

  test('undecodable or over-cap query carriers fail closed', () => {
    for (const query of ['action=del%ZZete', 'x=%E0%A4%A', 'note=%']) {
      const res = lease('host_nondestructive', `/api/orders/42?${query}`)
      assert.equal(res.eligible, false, query)
      assert.equal(res.code, 'body_unscannable', query)
    }
    const wide = lease(
      'host_nondestructive',
      `/api/orders/42?q=${'a'.repeat(LEASE_BODY_SCAN_MAX_CHARS + 1)}`,
    )
    assert.equal(wide.code, 'body_unscannable')
  })

  test('fragment is not a request carrier', () => {
    assert.equal(lease('host_nondestructive', '/api/orders/42?tab=1#action=delete').eligible, true)
  })

  test('operator_explicit prefix pattern does not authorize a query-carried destructive action', () => {
    const patterns = [
      {
        origin: ORIGIN,
        method: 'POST',
        pathPattern: '/api/orders/**',
        source: 'operator_explicit' as const,
      },
    ]
    const ctx = { body: '{}', headers: JSON_CT }
    const target = (pathAndQuery: string) => ({ origin: ORIGIN, method: 'POST', pathAndQuery })
    assert.equal(
      matchesApprovedEndpointPattern(target('/api/orders/42?action=delete'), patterns, ctx),
      undefined,
    )
    assert.ok(matchesApprovedEndpointPattern(target('/api/orders/42?tab=details'), patterns, ctx))
  })

  test('exact route scope is unchanged (no carrier scan on route leases)', () => {
    const res = evaluateLeaseEligibility({
      scope: 'route',
      method: 'POST',
      pathAndQuery: '/api/orders/42?tab=details',
      body: '{}',
      headers: JSON_CT,
    })
    assert.equal(res.eligible, true)
  })
})
