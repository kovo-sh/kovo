import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import {
  approvalRouteDedupeKey,
  defaultPrimaryApprovalScope,
  deriveApprovalPrefixPattern,
  eligibleApprovalPrefixPattern,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
  isHighRiskOrExternalMutationPath,
  isHostNonDestructiveEligibleCard,
  isHostNonDestructiveLease,
  isPrefixApprovalPattern,
  newRun,
  runCommand,
} from '../src/domain.ts'
import {
  StateChangeApprovalLedger,
  authorizeStateChange,
} from '../src/server/boundary/transport/approval-judge.ts'
import { deriveOperatorPrefixPattern } from '../src/server/approval-pattern.ts'
import {
  RequestAdmissionEngine,
  tier3ApprovalRequired,
} from '../src/server/boundary/transport/request-admission.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'

const ORIGIN = 'https://academy.dyad.sh'
const OTHER_ORIGIN = 'https://docs.dyad.sh'

function makeStore(t: { after(fn: () => void): void }): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ux-approval-scopes-'))
  const store = new Store(join(dir, 'kovo.db'))
  t.after(() => {
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

function setupTier3Run(store: Store, origins: string[] = [ORIGIN, OTHER_ORIGIN]) {
  const project = store.createProject({
    requestId: randomUUID(),
    name: `Approval Scopes ${randomUUID().slice(0, 6)}`,
    environment: 'public',
    seeds: origins,
  })
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify explicit scoped approval actions, deduped queue, and lease safety invariants',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }),
  )
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId: created.id,
      action: 'discover',
      consent: true,
    }),
  )
  const discovered = store.run(created.id)
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId: discovered.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }),
  )
  placeRun(store, discovered.id, { phase: 'investigation', status: 'running' })
  const approvedRun = store.run(discovered.id)
  const worker = store.makeWorker(
    approvedRun,
    'investigation',
    approvedRun.candidates[0],
    'Scoped approval test worker',
    'Exercise scoped approvals',
    { sourceOrigins: origins },
  )
  return { projectId: project.id, runId: discovered.id, run: approvedRun, worker }
}

// ---------------------------------------------------------------------------
// 1. Unit tests for pure prefix / dedupe / host-safety primitives
// ---------------------------------------------------------------------------

test('deriveOperatorPrefixPattern & deriveApprovalPrefixPattern derive concrete >=2-segment prefixes and reject single-segment, bare /**, and worker globs', () => {
  assert.equal(
    deriveOperatorPrefixPattern('/_actions/courses/redeemReferralAwardAction'),
    '/_actions/courses/**',
  )
  assert.equal(
    deriveApprovalPrefixPattern('/_actions/courses/redeemReferralAwardAction'),
    '/_actions/courses/**',
  )
  assert.equal(deriveOperatorPrefixPattern('/api/v1/users/123'), '/api/v1/**')
  assert.equal(deriveApprovalPrefixPattern('/api/v1/users/123'), '/api/v1/**')
  assert.equal(deriveOperatorPrefixPattern('/api/orders/123'), '/api/orders/**')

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
      deriveOperatorPrefixPattern(bad),
      null,
      `deriveOperatorPrefixPattern(${bad}) must be null`,
    )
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

// ---------------------------------------------------------------------------
// 2. Store & security invariant tests for all 4 scopes
// ---------------------------------------------------------------------------

test('scope=once approves ONLY the exact card, mints NO lease and NO pattern, and leaves duplicate cards pending', t => {
  const store = makeStore(t)
  const { runId, run, worker } = setupTier3Run(store)

  const card1 = store.createApprovalRequest(run, worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/redeemReferralAwardAction',
    rationale: 'Differential verification probe 1',
    requestPreview: '{"code":"ref1"}',
    riskLevel: 'medium',
  })
  const card2 = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/redeemReferralAwardAction?retry=1',
    rationale: 'Differential verification probe 2',
    requestPreview: '{"code":"ref2"}',
    riskLevel: 'medium',
  })

  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: card1.id,
      decision: 'approved',
      scope: 'once',
    }),
  )

  assert.equal(store.getApprovalRequest(runId, card1.id).status, 'approved')
  assert.equal(
    store.getApprovalRequest(runId, card2.id).status,
    'pending',
    'once must NOT bulk-approve duplicate cards',
  )
  assert.equal(
    store.listApprovalLeases(runId, 'active').length,
    0,
    'once must NOT grant a durable lease',
  )
  assert.equal(
    store.run(runId).approvedEndpointPatterns.length,
    0,
    'once must NOT add approvedEndpointPatterns',
  )
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'POST', '/_actions/redeemReferralAwardAction'),
    false,
  )

  // Verify the 60s one-shot exact-fingerprint ledger authorizes exactly one call and rejects a second.
  const ledger = new StateChangeApprovalLedger()
  const fp = {
    runId,
    origin: requireCanonicalOrigin(ORIGIN),
    method: 'POST',
    pathAndQuery: '/_actions/redeemReferralAwardAction',
    scopeRevision: store.run(runId).scopeRevision,
    body: '{"code":"ref1"}',
    headersDigest: null,
    assignmentId: worker.id,
  }
  ledger.grant(fp, { expiresAt: Date.now() + 60_000, approvalId: card1.id })
  const first = authorizeStateChange({
    ...fp,
    context: { body: fp.body, assignmentId: fp.assignmentId },
    ledger,
  })
  const second = authorizeStateChange({
    ...fp,
    context: { body: fp.body, assignmentId: fp.assignmentId },
    ledger,
  })
  assert.equal(first.approved, true)
  assert.equal(first.via, 'one_shot')
  assert.equal(second.approved, false, 'one-shot grant must be single-use')
})

test('scope=route creates route lease + approved pattern + bulk-approves matching pending cards (and scope=route deny resolves duplicates)', t => {
  const store = makeStore(t)
  const { runId, run, worker } = setupTier3Run(store)

  const dup1 = store.createApprovalRequest(run, worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/redeemReferralAwardAction',
    rationale: 'Action probe 1',
    requestPreview: '{"n":1}',
    riskLevel: 'medium',
  })
  const dup2 = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/redeemReferralAwardAction?attempt=2',
    rationale: 'Action probe 2',
    requestPreview: '{"n":2}',
    riskLevel: 'medium',
  })
  const otherAction = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/submitQuiz',
    rationale: 'Different action',
    requestPreview: '{"q":1}',
    riskLevel: 'low',
  })

  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: dup1.id,
      decision: 'approved',
      scope: 'route',
    }),
  )

  assert.equal(store.getApprovalRequest(runId, dup1.id).status, 'approved')
  assert.equal(
    store.getApprovalRequest(runId, dup2.id).status,
    'approved',
    'route scope must bulk-approve matching pending cards',
  )
  assert.equal(
    store.getApprovalRequest(runId, otherAction.id).status,
    'pending',
    'route scope must leave sibling routes pending',
  )
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'POST', '/_actions/redeemReferralAwardAction'),
    true,
  )
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/_actions/submitQuiz'), false)
  assert.equal(store.run(runId).approvedEndpointPatterns.length, 1)
  assert.equal(
    store.run(runId).approvedEndpointPatterns[0]!.pathPattern,
    '/_actions/redeemreferralawardaction',
  )

  // Denying with scope=route denies matching duplicate pending cards on that route cleanly.
  const deny1 = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/orders/123',
    rationale: 'Order patch 1',
    requestPreview: '{"qty":1}',
    riskLevel: 'medium',
  })
  const deny2 = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/orders/456',
    rationale: 'Order patch 2',
    requestPreview: '{"qty":2}',
    riskLevel: 'medium',
  })
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: deny1.id,
      decision: 'denied',
      scope: 'route',
    }),
  )
  assert.equal(store.getApprovalRequest(runId, deny1.id).status, 'denied')
  assert.equal(store.getApprovalRequest(runId, deny2.id).status, 'denied')
  assert.equal(store.getApprovalRequest(runId, otherAction.id).status, 'pending')
})

test('scope=prefix uses operator_explicit >=2-segment prefix, bulk-approves non-high cards, and enforces R3-H-9/R4-H-1 bare /** & single-segment & worker-glob rejection', t => {
  const store = makeStore(t)
  const { runId, run, worker } = setupTier3Run(store)

  const action1 = store.createApprovalRequest(run, worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/courses/redeemReferralAwardAction',
    rationale: 'Action 1',
    requestPreview: '{"a":1}',
    riskLevel: 'medium',
  })
  const action2 = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/courses/submitQuiz',
    rationale: 'Action 2',
    requestPreview: '{"a":2}',
    riskLevel: 'low',
  })
  const highRiskAction = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/courses/resetWorkspace',
    rationale: 'High-risk action under same prefix',
    requestPreview: '{"reset":true}',
    riskLevel: 'high',
  })
  const outsidePrefix = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/items',
    rationale: 'Outside prefix',
    requestPreview: '{"x":1}',
    riskLevel: 'low',
  })

  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: action1.id,
      decision: 'approved',
      scope: 'prefix',
    }),
  )

  assert.equal(store.getApprovalRequest(runId, action1.id).status, 'approved')
  assert.equal(
    store.getApprovalRequest(runId, action2.id).status,
    'approved',
    'prefix bulk-approves non-high cards under /_actions/courses/**',
  )
  assert.equal(
    store.getApprovalRequest(runId, highRiskAction.id).status,
    'pending',
    'prefix MUST keep high-risk cards pending',
  )
  assert.equal(
    store.getApprovalRequest(runId, outsidePrefix.id).status,
    'pending',
    'prefix MUST NOT resolve paths outside prefix',
  )

  const leases = store.listApprovalLeases(runId, 'active')
  assert.equal(leases.length, 1)
  assert.equal(leases[0]!.routePattern, '/_actions/courses/**')
  assert.equal(store.run(runId).approvedEndpointPatterns[0]?.pathPattern, '/_actions/courses/**')
  assert.equal(store.run(runId).approvedEndpointPatterns[0]?.source, 'operator_explicit')

  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'POST', '/_actions/courses/anotherAction'),
    true,
  )
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/_actions/courses/nested/deep'), true)
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'DELETE', '/_actions/courses/anotherAction'),
    false,
    'prefix lease is method-bound',
  )
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/items'), false)

  // R3-H-9 / R4-H-1: worker-glob cards, bare /**, single-segment paths, DELETE, and high-risk cards MUST reject scope=prefix
  const globCard = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/**',
    rationale: 'Worker glob attempt',
    requestPreview: '{}',
    riskLevel: 'low',
  })
  assert.throws(
    () =>
      store.command(
        runCommand.parse({
          requestId: randomUUID(),
          runId,
          action: 'decide_approval',
          approvalId: globCard.id,
          decision: 'approved',
          scope: 'prefix',
        }),
      ),
    /high-risk|glob/i,
  )

  const rootSegCard = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/submit',
    rationale: 'Single segment path',
    requestPreview: '{}',
    riskLevel: 'low',
  })
  assert.throws(
    () =>
      store.command(
        runCommand.parse({
          requestId: randomUUID(),
          runId,
          action: 'decide_approval',
          approvalId: rootSegCard.id,
          decision: 'approved',
          scope: 'prefix',
        }),
      ),
    /two concrete fixed prefix segments|bare \/\*\*/i,
  )

  const deleteCard = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'DELETE',
    pathAndQuery: '/api/items/42',
    rationale: 'Delete probe',
    requestPreview: '',
    riskLevel: 'medium',
  })
  assert.throws(
    () =>
      store.command(
        runCommand.parse({
          requestId: randomUUID(),
          runId,
          action: 'decide_approval',
          approvalId: deleteCard.id,
          decision: 'approved',
          scope: 'prefix',
        }),
      ),
    /DELETE/i,
  )

  // Direct bare /** grant attempt must also throw.
  assert.throws(
    () =>
      store.runsRepo.grantApprovalLease(store.run(runId), {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/**',
        source: 'operator_explicit',
        leaseScope: 'prefix',
      }),
    /Bare \/\*\*/i,
  )
})

test('scope=host_nondestructive covers POST/PUT/PATCH on origin, refuses DELETE/high-risk/external/other-origin, obeys R3-H-1 admission, and revokes cleanly', t => {
  const store = makeStore(t)
  const { runId, run, worker } = setupTier3Run(store)

  const postCard = store.createApprovalRequest(run, worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/_actions/redeemReferralAwardAction',
    rationale: 'Benign POST action',
    requestPreview: '{"id":1}',
    riskLevel: 'medium',
  })
  const patchCard = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/profile',
    rationale: 'Benign PATCH',
    requestPreview: '{"bio":"qa"}',
    riskLevel: 'low',
  })
  const deleteCard = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'DELETE',
    pathAndQuery: '/api/items/42',
    rationale: 'Destructive DELETE',
    requestPreview: '',
    riskLevel: 'low',
  })
  const highRiskCard = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/settings',
    rationale: 'High risk card',
    requestPreview: '{"flag":true}',
    riskLevel: 'high',
  })
  const billingCard = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/billing/charge',
    rationale: 'Billing external mutation',
    requestPreview: '{"amount":100}',
    riskLevel: 'low',
  })
  const otherOriginCard = store.createApprovalRequest(store.run(runId), worker, {
    origin: OTHER_ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/comments',
    rationale: 'Different host',
    requestPreview: '{"text":"hi"}',
    riskLevel: 'low',
  })

  // Granting host_nondestructive from DELETE, high-risk, or billing card MUST be refused
  for (const forbidden of [deleteCard, highRiskCard, billingCard]) {
    assert.throws(() =>
      store.command(
        runCommand.parse({
          requestId: randomUUID(),
          runId,
          action: 'decide_approval',
          approvalId: forbidden.id,
          decision: 'approved',
          scope: 'host_nondestructive',
        }),
      ),
    )
  }

  // Grant host_nondestructive from benign POST card
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'decide_approval',
      approvalId: postCard.id,
      decision: 'approved',
      scope: 'host_nondestructive',
    }),
  )

  // Bulk-approval checks
  assert.equal(store.getApprovalRequest(runId, postCard.id).status, 'approved')
  assert.equal(
    store.getApprovalRequest(runId, patchCard.id).status,
    'approved',
    'host lease bulk-approves low/medium non-destructive cards on same origin',
  )
  assert.equal(
    store.getApprovalRequest(runId, deleteCard.id).status,
    'pending',
    'host lease NEVER approves DELETE',
  )
  assert.equal(
    store.getApprovalRequest(runId, highRiskCard.id).status,
    'pending',
    'host lease NEVER approves high-risk cards',
  )
  assert.equal(
    store.getApprovalRequest(runId, billingCard.id).status,
    'pending',
    'host lease NEVER approves billing/external-mutation routes',
  )
  assert.equal(
    store.getApprovalRequest(runId, otherOriginCard.id).status,
    'pending',
    'host lease NEVER crosses origins',
  )

  // Lease row & pattern isolation checks
  const detail = store.runDetail(runId)
  assert.equal(detail.approvalLeases.length, 1)
  const hostLease = detail.approvalLeases[0]!
  assert.equal(isHostNonDestructiveLease(hostLease), true)
  assert.equal(hostLease.method, HOST_NONDESTRUCTIVE_LEASE_METHOD)
  assert.equal(hostLease.routePattern, HOST_NONDESTRUCTIVE_LEASE_PATTERN)
  assert.equal(
    detail.approvedEndpointPatterns.length,
    0,
    'host lease must NOT inject bare /** into approvedEndpointPatterns',
  )

  // leaseAuthorizes checks
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/items'), true)
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PUT', '/api/items/42'), true)
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/profile'), true)
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'DELETE', '/api/items/42'),
    false,
    'host lease MUST refuse DELETE',
  )
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/billing/charge'),
    false,
    'host lease MUST refuse billing',
  )
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/users/delete'),
    false,
    'host lease MUST refuse delete path',
  )
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/admin/roles'),
    false,
    'host lease MUST refuse admin path',
  )
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/webhooks/send'),
    false,
    'host lease MUST refuse webhooks',
  )
  assert.equal(
    store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/uploads/avatar'),
    false,
    'host lease MUST refuse uploads',
  )
  assert.equal(
    store.leaseAuthorizes(runId, OTHER_ORIGIN, 'POST', '/api/items'),
    false,
    'host lease MUST NOT cover other origin',
  )

  // R3-H-1 / R2-H-1 RequestAdmissionEngine invariants: host lease NEVER bypasses method override,
  // compressed body, >64 KiB body, multipart upload, race burst, or a non-lab run!
  const engine = new RequestAdmissionEngine()
  const grant = {
    tier: 3 as const,
    canRead: (o: string) => o === ORIGIN,
    scopePolicy: { ...store.scopePolicy(runId), mode: 'ephemeral_lab' as const },
    approvalPolicy: 'auto_review' as const,
    approvalLeases: store.approvalLeaseAuthorizer(runId),
    isStateChangeApproved: tier3ApprovalRequired,
  }

  // Benign POST on approved host IS allowed by host lease
  const benignDecision = engine.admit(
    {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"ok"}',
    },
    grant,
  )
  assert.equal(benignDecision.allowed, true)
  assert.equal(benignDecision.reasonCode, 'allowed_approval_lease')

  // Method override -> escalated (approval_required), never bypassed by host lease
  const overrideDecision = engine.admit(
    {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'Content-Type': 'application/json', 'X-HTTP-Method-Override': 'DELETE' },
      body: '{"name":"override"}',
    },
    grant,
  )
  assert.equal(overrideDecision.allowed, false)

  // Compressed body -> never bypassed by host lease
  const compressedDecision = engine.admit(
    {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
      body: 'compressed-bytes',
    },
    grant,
  )
  assert.equal(compressedDecision.allowed, false)

  // Oversized >64 KiB body -> never bypassed by host lease
  const oversizedDecision = engine.admit(
    {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'Content-Type': 'application/json' },
      body: 'a'.repeat(70_000),
    },
    grant,
  )
  assert.equal(oversizedDecision.allowed, false)

  // Multipart upload -> never bypassed by host lease
  const multipartDecision = engine.admit(
    {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'Content-Type': 'multipart/form-data; boundary=abc' },
      body: '--abc\r\nContent-Disposition: form-data; name="file"\r\n\r\nhi\r\n--abc--',
    },
    grant,
  )
  assert.equal(multipartDecision.allowed, false)

  // Race burst -> never bypassed by host lease
  const raceDecision = engine.admit(
    {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'Content-Type': 'application/json' },
      body: '{"race":1}',
      isRaceBurst: true,
    },
    grant,
  )
  assert.equal(raceDecision.allowed, false)

  // A stored non-lab run -> read-only even with the host lease
  const nonLabDecision = engine.admit(
    {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"ok"}',
    },
    { ...grant, scopePolicy: store.scopePolicy(runId) },
  )
  assert.equal(nonLabDecision.reasonCode, 'readonly_environment')

  // 1-click revoke immediately ends host lease authorization
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'revoke_approval_lease',
      leaseId: hostLease.id,
    }),
  )
  assert.equal(store.runDetail(runId).approvalLeases.length, 0)
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/items'), false)
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PUT', '/api/items/42'), false)
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/profile'), false)
})

// ---------------------------------------------------------------------------
// 3. Real Playwright E2E + DOM geometry QA (1280x720 & 1440x900)
// ---------------------------------------------------------------------------
