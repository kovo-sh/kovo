import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  approvalRouteDedupeKey,
  defaultPrimaryApprovalScope,
  deriveApprovalPrefixPattern,
  eligibleApprovalPrefixPattern,
  isHighRiskOrExternalMutationPath,
  isHostNonDestructiveEligibleCard,
  isPrefixApprovalPattern,
} from '../src/domain.ts'

// ---------------------------------------------------------------------------
// 1. Unit tests for pure prefix / dedupe / host-safety primitives
// ---------------------------------------------------------------------------

const ORIGIN = 'https://app-a.example'

test('deriveApprovalPrefixPattern derives concrete >=2-segment prefixes and rejects single-segment, bare /**, and worker globs', () => {
  assert.equal(
    deriveApprovalPrefixPattern('/_actions/courses/redeemReferralAwardAction'),
    '/_actions/courses/**',
  )
  assert.equal(deriveApprovalPrefixPattern('/api/v1/users/123'), '/api/v1/**')
  assert.equal(deriveApprovalPrefixPattern('/api/orders/123'), '/api/orders/**')

  // Bare root, single-segment prefixes (/api/**, /_actions/**), ID-leading paths, high-risk prefix bases, and worker globs MUST return null
  for (const bad of [
    '/',
    '/login',
    '/_actions/redeemReferralAwardAction',
    '/api/emails?page=2',
    '/123/items',
    '/api/123/items',
    '/api/**',
    '/**',
    '/api/*/users',
    '/api/item*all',
  ]) {
    assert.equal(
      deriveApprovalPrefixPattern(bad),
      null,
      `deriveApprovalPrefixPattern(${bad}) must be null`,
    )
  }

  assert.equal(isPrefixApprovalPattern('/_actions/courses/**'), true)
  assert.equal(isPrefixApprovalPattern('/_actions/**'), false)
  assert.equal(isPrefixApprovalPattern('/api/**'), false)
  assert.equal(isPrefixApprovalPattern('/**'), false)
  assert.equal(isPrefixApprovalPattern('/api/orders/*'), false)
})

test('high-risk path classification, default primary scope, and dedupe keys enforce safety invariants', () => {
  assert.equal(isHighRiskOrExternalMutationPath('/_actions/redeemReferralAwardAction'), false)
  assert.equal(isHighRiskOrExternalMutationPath('/api/items/42'), false)
  assert.equal(isHighRiskOrExternalMutationPath('/api/profile'), false)

  for (const risky of [
    '/api/billing/charge',
    '/api/users/delete',
    '/api/admin/roles',
    '/api/webhooks/trigger',
    '/api/uploads/avatar',
    '/api/emails/send',
    '/api/**',
  ]) {
    assert.equal(
      isHighRiskOrExternalMutationPath(risky),
      true,
      `${risky} must be flagged high-risk/external`,
    )
  }

  assert.equal(defaultPrimaryApprovalScope({ method: 'POST', riskLevel: 'medium' }), 'route')
  assert.equal(defaultPrimaryApprovalScope({ method: 'POST', riskLevel: 'high' }), 'once')
  assert.equal(defaultPrimaryApprovalScope({ method: 'DELETE', riskLevel: 'low' }), 'once')

  assert.equal(
    eligibleApprovalPrefixPattern({
      method: 'POST',
      pathAndQuery: '/_actions/courses/redeemReferralAwardAction',
      riskLevel: 'medium',
    }),
    '/_actions/courses/**',
  )
  assert.equal(
    eligibleApprovalPrefixPattern({
      method: 'POST',
      pathAndQuery: '/_actions/redeemReferralAwardAction',
      riskLevel: 'medium',
    }),
    null,
  )
  assert.equal(
    eligibleApprovalPrefixPattern({
      method: 'DELETE',
      pathAndQuery: '/api/items/42',
      riskLevel: 'medium',
    }),
    null,
  )
  assert.equal(
    eligibleApprovalPrefixPattern({
      method: 'POST',
      pathAndQuery: '/_actions/courses/redeem',
      riskLevel: 'high',
    }),
    null,
  )

  assert.equal(
    isHostNonDestructiveEligibleCard({
      method: 'POST',
      pathAndQuery: '/_actions/redeemReferralAwardAction',
      riskLevel: 'medium',
    }),
    true,
  )
  assert.equal(
    isHostNonDestructiveEligibleCard({
      method: 'DELETE',
      pathAndQuery: '/api/items/42',
      riskLevel: 'low',
    }),
    false,
  )
  assert.equal(
    isHostNonDestructiveEligibleCard({
      method: 'POST',
      pathAndQuery: '/api/items/42',
      riskLevel: 'high',
    }),
    false,
  )
  assert.equal(
    isHostNonDestructiveEligibleCard({
      method: 'POST',
      pathAndQuery: '/api/billing/charge',
      riskLevel: 'low',
    }),
    false,
  )

  assert.equal(
    approvalRouteDedupeKey({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/123?a=1' }),
    approvalRouteDedupeKey({
      origin: ORIGIN,
      method: 'post',
      pathAndQuery: '/api/orders/456/?b=2',
    }),
  )
})
