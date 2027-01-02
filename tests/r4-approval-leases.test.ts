// @kernel @fixes R4-H-1
/**
 * R4-H-1: one `evaluateLeaseEligibility` rule says which writes are non-destructive. It refuses high-risk paths, GraphQL and
 * JSON-RPC mutations, destructive bodies and every write of a read-only environment, and admission sends each of those
 * requests to `isStateChangeApproved`. Prefix patterns need two fixed segments (`deriveApprovalPrefixPattern`).
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  deriveApprovalPrefixPattern,
  eligibleApprovalPrefixPattern,
  evaluateClientApprovalLeaseEligibility,
  isPrefixApprovalPattern,
} from '../src/domain.ts'
import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'
import { RequestAdmissionEngine, tier3ApprovalRequired } from '../src/server/boundary/transport/request-admission.ts'

const ORIGIN = requireCanonicalOrigin('https://app.r4-h1.example')

test('R4-H-1: prefix derivation requires at least two fixed non-high-risk prefix segments (rejects /api/** and /_actions/**)', () => {
  // Single-segment prefixes MUST be rejected.
  for (const singleSeg of [
    '/',
    '/login',
    '/api/notes',
    '/api/emails?page=2',
    '/_actions/redeemReferralAwardAction',
    '/api/123/items',
    '/api/**',
    '/**',
    '/api/admin/users/42',
    '/api/billing/invoices/9',
  ]) {
    assert.equal(deriveApprovalPrefixPattern(singleSeg), null, `deriveApprovalPrefixPattern(${singleSeg}) must be null`)
  }

  // Two-segment non-high-risk prefixes succeed.
  assert.equal(deriveApprovalPrefixPattern('/api/v1/notes/123'), '/api/v1/**')
  assert.equal(deriveApprovalPrefixPattern('/api/orders/123'), '/api/orders/**')
  assert.equal(deriveApprovalPrefixPattern('/_actions/courses/redeem'), '/_actions/courses/**')

  // isPrefixApprovalPattern strictly requires >= 2 concrete fixed segments.
  assert.equal(isPrefixApprovalPattern('/api/v1/**'), true)
  assert.equal(isPrefixApprovalPattern('/api/orders/**'), true)
  assert.equal(isPrefixApprovalPattern('/api/**'), false)
  assert.equal(isPrefixApprovalPattern('/_actions/**'), false)
  assert.equal(isPrefixApprovalPattern('/**'), false)
  assert.equal(isPrefixApprovalPattern('/api/*/**'), false)

  // High-risk card under a benign 2-segment prefix is ineligible for prefix approval in UI/domain helper too.
  assert.equal(
    eligibleApprovalPrefixPattern({ method: 'POST', pathAndQuery: '/api/v1/billing/refund', riskLevel: 'low' }),
    null,
  )
  assert.equal(
    eligibleApprovalPrefixPattern({ method: 'POST', pathAndQuery: '/api/v1/notes/create', riskLevel: 'medium' }),
    '/api/v1/**',
  )
  assert.equal(
    evaluateClientApprovalLeaseEligibility({
      scope: 'prefix',
      method: 'POST',
      pathAndQuery: '/api/v1/notes/create',
      environmentMode: 'prod_readonly',
    }).eligible,
    false,
  )
})

test('R4-H-1: active prefix OR host lease refuses high-risk paths, GraphQL mutations, JSON-RPC mutations, and body-destructive payloads, calling isStateChangeApproved', () => {
  for (const leaseMode of ['prefix', 'host_nondestructive'] as const) {
    const leaseEligible = (
      pathAndQuery: string,
      context: { body?: string; headers?: Record<string, string> } = {},
    ) =>
      evaluateLeaseEligibility({
        ...{ scope: leaseMode, origin: ORIGIN, method: 'POST', pathAndQuery, ...context },
        ...(leaseMode === 'prefix' ? { routePattern: '/api/v1/**' } : {}),
      }).eligible

    const engine = new RequestAdmissionEngine()
    const counters = { judgeHookCalls: 0 }
    const grant = {
      tier: 3 as const,
      canRead: (o: string) => o === ORIGIN,
      scopePolicy: { mode: 'ephemeral_lab' as const, targetOrigins: [ORIGIN] },
      approvalPolicy: 'auto_review' as const,
      isStateChangeApproved: (o: string, m: string, p: string) => {
        counters.judgeHookCalls += 1
        return tier3ApprovalRequired(requireCanonicalOrigin(o), m, p)
      },
    }

    // Control: the rule takes a benign POST under /api/v1/.
    assert.equal(leaseEligible('/api/v1/notes/update', { body: '{"title":"updated"}' }), true)

    // 1. High-risk paths (admin, role, billing, refund, delete, emails, account-close, order-cancel)
    //    MUST NOT be auto-authorized by prefix OR host lease and MUST call isStateChangeApproved.
    const highRiskPaths = [
      '/api/v1/admin/settings',
      '/api/v1/users/role',
      '/api/v1/billing/plan',
      '/api/v1/orders/refund',
      '/api/v1/items/delete',
      '/api/v1/emails/send',
      '/api/v1/account-close',
      '/api/v1/order-cancel',
    ]
    for (const path of highRiskPaths) {
      assert.equal(
        leaseEligible(path),
        false,
        `${leaseMode}: the rule must refuse high-risk path ${path}`,
      )
      const beforeCalls: number = counters.judgeHookCalls
      const dec = engine.admit({
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: path,
        personaHandle: 'qa_member',
        headers: { 'Content-Type': 'application/json' },
        body: '{"ok":true}',
      }, grant)
      assert.equal(dec.allowed, false, `${leaseMode}: admission must ask for approval of ${path}`)
      assert.equal(dec.reasonCode, 'approval_required')
      assert.equal(counters.judgeHookCalls, beforeCalls + 1, `${leaseMode}: ${path} MUST call isStateChangeApproved / Judge`)
    }

    // 2. GraphQL mutation (both on /api/v1/graphql and generic /api/v1/gql) MUST call Judge.
    const gqlCases = [
      { path: '/api/v1/graphql', body: JSON.stringify({ query: 'mutation { updateAccount(id: 1) { ok } }' }) },
      { path: '/api/v1/gql', body: JSON.stringify({ query: 'mutation Drop { deleteItem(id: 1) { ok } }' }) },
    ]
    for (const tc of gqlCases) {
      assert.equal(
        leaseEligible(tc.path, {
          body: tc.body,
          headers: { 'content-type': 'application/json' },
        }),
        false,
        `${leaseMode}: the rule must refuse GraphQL mutation at ${tc.path}`,
      )
      const beforeCalls: number = counters.judgeHookCalls
      const dec = engine.admit({
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: tc.path,
        personaHandle: 'qa_member',
        headers: { 'Content-Type': 'application/json' },
        body: tc.body,
      }, grant)
      assert.equal(dec.allowed, false, `${leaseMode}: GraphQL mutation at ${tc.path} must not bypass Judge`)
      assert.equal(dec.reasonCode, 'approval_required')
      assert.equal(counters.judgeHookCalls, beforeCalls + 1, `${leaseMode}: GraphQL mutation at ${tc.path} MUST call Judge`)
    }

    // 3. JSON-RPC destructive AND JSON-RPC non-read mutations MUST call Judge.
    const rpcCases = [
      { label: 'destructive', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'users.deleteAll', params: {} }) },
      { label: 'mutation', body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'account.setTier', params: { tier: 'enterprise' } }) },
    ]
    for (const tc of rpcCases) {
      assert.equal(
        leaseEligible('/api/v1/rpc', {
          body: tc.body,
          headers: { 'content-type': 'application/json' },
        }),
        false,
        `${leaseMode}: the rule must refuse JSON-RPC ${tc.label}`,
      )
      const beforeCalls: number = counters.judgeHookCalls
      const dec = engine.admit({
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/v1/rpc',
        personaHandle: 'qa_member',
        headers: { 'Content-Type': 'application/json' },
        body: tc.body,
      }, grant)
      assert.equal(dec.allowed, false, `${leaseMode}: JSON-RPC ${tc.label} must not bypass Judge`)
      assert.equal(dec.reasonCode, 'approval_required')
      assert.equal(counters.judgeHookCalls, beforeCalls + 1, `${leaseMode}: JSON-RPC ${tc.label} MUST call Judge`)
    }

    // 4. Body-level destructive / privilege mutation on a benign-looking path MUST call Judge.
    const bodyDestructiveCases = [
      JSON.stringify({ action: 'delete_user', id: 42 }),
      JSON.stringify({ operation: 'refund', amount: 100 }),
      JSON.stringify({ role: 'admin', userId: 7 }),
    ]
    for (const body of bodyDestructiveCases) {
      const beforeCalls: number = counters.judgeHookCalls
      const dec = engine.admit({
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/v1/actions/dispatch',
        personaHandle: 'qa_member',
        headers: { 'Content-Type': 'application/json' },
        body,
      }, grant)
      assert.equal(dec.allowed, false, `${leaseMode}: body-destructive payload ${body} must not bypass Judge`)
      assert.equal(dec.reasonCode, 'approval_required')
      assert.equal(counters.judgeHookCalls, beforeCalls + 1, `${leaseMode}: body-destructive payload MUST call Judge`)
    }
  }
})

test('R4-H-1: prod_readonly (readonly_environment) is NEVER overridden, whatever an approver says', () => {
  for (const scope of ['route', 'prefix', 'host_nondestructive', 'any'] as const) {
    const elig = evaluateLeaseEligibility({
      scope,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/v1/notes/42',
      routePattern: scope === 'prefix' ? '/api/v1/**' : undefined,
      environmentMode: 'prod_readonly',
    })
    assert.equal(elig.eligible, false, `evaluateLeaseEligibility(${scope}) must refuse prod_readonly`)
    assert.equal(elig.code, 'readonly_environment')
  }

  const engine = new RequestAdmissionEngine()
  const prodGrant = {
    tier: 3 as const,
    canRead: (o: string) => o === ORIGIN,
    scopePolicy: { mode: 'prod_readonly' as const, targetOrigins: [ORIGIN] },
    approvalPolicy: 'auto_review' as const,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
  }
  for (const path of ['/api/v1/notes/42', '/api/v1/notes/new', '/api/profile']) {
    const dec = engine.admit({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: path,
      headers: { 'Content-Type': 'application/json' },
      body: '{"ok":true}',
    }, prodGrant)
    assert.equal(dec.allowed, false, `prod_readonly MUST refuse ${path} even with a willing approver`)
    assert.equal(dec.reasonCode, 'readonly_environment')
  }
})
