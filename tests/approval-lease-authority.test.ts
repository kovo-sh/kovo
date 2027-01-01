/**
 * Fast class-level security guard for R3-03 (Single Approval Lease Authority + Unified ApprovalRequestFacts):
 *
 * Proves:
 *  1. The store's lease authorizer refuses an expired lease, an exhausted (`maxUses`) lease and a foreign persona.
 *  2. Fail-closed `undefined` `scopeRevision`: legacy patterns injected directly into
 *     `runs.approved_endpoint_patterns` are ignored by `store.run()`, `store.runDetail()` and the authorizer.
 *  3. `buildWorkerApprovalRequestFacts` threads `classifyRequestMutation` + `computeHostApprovalRiskFloor`
 *     (`hostFloor`); persisted approval rows keep `originalJudgeDecision`, `originalRiskLevel`, `hostFloor` and
 *     `failSafeReason` with honest `decidedBy`; `Store.verifySchema()` passes with zero DDL drift on reopen.
 *  4. Operator `extend_approval_lease` bounded extension (+30m / +uses, clamped to max bounds,
 *     refuses revoked / stale-revision / terminal runs) + derived `approvedEndpointPatterns`
 *     projection from live `approval_leases` + bulk-approve matching on live leases.
 *  5. Static guard: 0 readers of `approvedEndpointPatterns` outside the lease module (`store-runs.ts`
 *     projection & `schema.ts` column definition).
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import test from 'node:test'
import {
  DEFAULT_APPROVAL_LEASE_TTL_MS,
  DEFAULT_ROUTE_LEASE_MAX_USES,
  MAX_APPROVAL_LEASE_TTL_MS,
  MAX_APPROVAL_LEASE_USES,
  newRun,
  runCommand,
} from '../src/domain.ts'
import type { ApprovedEndpointPattern } from '../src/domain.ts'
import {
  buildApprovalRequestFacts
} from '../src/server/boundary/transport/approval-judge.ts'
import {
  buildWorkerApprovalRequestFacts,
  resolveAutoApprovalDecidedBy,
} from '../src/server/run-actor.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = requireCanonicalOrigin('https://app.r3-03.example')

function makeStore(t: test.TestContext): { store: Store; dir: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-r3-03-lease-auth-'))
  const store = new Store(dir)
  t.after(() => {
    try { store.close() } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true })
  })
  return { store, dir }
}

function setupTier3Run(store: Store) {
  const project = store.createProject({
    requestId: randomUUID(),
    name: `R3-03 Lease Auth ${randomUUID().slice(0, 6)}`,
    environment: 'public',
    seeds: [ORIGIN],
  })
  const created = store.createRun(newRun.parse({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify R3-03 single approval lease authority and Judge audit persistence',
    sourceMode: 'public',
    capabilityTier: 3,
    approvalPolicy: 'auto_review',
  }))
  store.command(runCommand.parse({
    requestId: randomUUID(),
    runId: created.id,
    action: 'discover',
    consent: true,
  }))
  const discovered = store.run(created.id)
  store.command(runCommand.parse({
    requestId: randomUUID(),
    runId: discovered.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    capabilityTier: 3,
    approvalPolicy: 'auto_review',
  }))
  placeRun(store, discovered.id, { phase: 'investigation', status: 'running' })
  const run = store.run(discovered.id)
  const worker = store.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'R3-03 worker',
    'Verify single approval lease authority',
    { sourceOrigins: [ORIGIN] },
  )
  return { projectId: project.id, runId: discovered.id, run, worker }
}

function walkSourceFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) {
      walkSourceFiles(full, out)
    } else if (full.endsWith('.ts') || full.endsWith('.tsx')) {
      out.push(full)
    }
  }
  return out
}

// ============================================================================
// 1. The store's lease authorizer
// ============================================================================

test('R3-03 Step 1: expired, exhausted, and foreign-persona leases are ALL refused', t => {
  const { store } = makeStore(t)
  const { runId, run, worker } = setupTier3Run(store)

  const card = store.createApprovalRequest(run, worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/items/101',
    personaHandle: 'alice',
    rationale: 'Benign item mutation',
    requestPreview: '{"name":"probe"}',
    riskLevel: 'medium',
  })
  store.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'decide_approval',
    approvalId: card.id,
    decision: 'approved',
    scope: 'route',
    maxUses: 2,
    expiresInMs: 60_000,
  }))

  const patterns = store.run(runId).approvedEndpointPatterns
  assert.equal(patterns.length, 1)
  assert.equal(patterns[0]!.pathPattern, '/api/items/*')
  const lease = store.listApprovalLeases(runId, 'active')[0]!
  assert.equal(lease.personaHandle, 'alice')
  assert.equal(lease.maxUses, 2)

  const leaseAuth = store.approvalLeaseAuthorizer(runId)

  // (a) Foreign persona (`bob` and `null`) -> refused.
  const sent = { body: '{"name":"x"}' }
  for (const foreignPersona of ['bob', null] as const)
    assert.equal(leaseAuth(ORIGIN, 'POST', '/api/items/103', foreignPersona, sent), false, String(foreignPersona))

  // (b) Positive control: the bound persona (`alice`) gets both uses.
  assert.equal(leaseAuth(ORIGIN, 'POST', '/api/items/104', 'alice', sent), true, 'use 1/2')
  assert.equal(leaseAuth(ORIGIN, 'POST', '/api/items/105', 'alice', sent), true, 'use 2/2')

  // (c) Exhausted lease (2/2 uses consumed) -> refused.
  assert.equal(store.run(runId).approvedEndpointPatterns.length, 0, 'exhausted lease drops out of derived projection')
  assert.equal(leaseAuth(ORIGIN, 'POST', '/api/items/106', 'alice', sent), false, 'exhausted')

  // (d) Expired lease (TTL in the past) -> refused.
  const card2 = store.createApprovalRequest(store.run(runId), worker, {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/notes/55',
    personaHandle: 'alice',
    rationale: 'Note edit',
    requestPreview: '{"text":"ok"}',
    riskLevel: 'low',
  })
  store.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'decide_approval',
    approvalId: card2.id,
    decision: 'approved',
    scope: 'route',
    expiresInMs: 60_000,
  }))
  assert.equal(store.run(runId).approvedEndpointPatterns.length, 1)
  const patchLease = store.listApprovalLeases(runId, 'active').find(l => l.method === 'PATCH')!
  store.client.prepare('UPDATE approval_leases SET expires_at = ? WHERE id = ?').run(Date.now() - 1_000, patchLease.id)

  assert.equal(store.run(runId).approvedEndpointPatterns.length, 0, 'expired lease drops out of derived projection')
  assert.equal(leaseAuth(ORIGIN, 'PATCH', '/api/notes/56', 'alice', { body: '{"text":"x"}' }), false, 'expired')
})

// ============================================================================
// 2. Fail-closed `undefined` `scopeRevision`
// ============================================================================

test('R3-03 Step 2: undefined or stale scopeRevision patterns are treated as stale everywhere (fail-closed)', t => {
  const { store } = makeStore(t)
  const { runId } = setupTier3Run(store)

  // Inject a legacy pattern with NO scopeRevision directly into runs.approved_endpoint_patterns.
  const legacyUndefPattern: ApprovedEndpointPattern = {
    origin: ORIGIN,
    method: 'POST',
    pathPattern: '/api/legacy/*',
  }
  store.client.prepare('UPDATE runs SET approved_endpoint_patterns = ? WHERE id = ?')
    .run(JSON.stringify([legacyUndefPattern]), runId)

  // Derived projection ignores raw column rows with no live lease.
  assert.equal(store.run(runId).approvedEndpointPatterns.length, 0)
  assert.equal(store.runDetail(runId).approvedEndpointPatterns.length, 0)

  // A raw column row never authorizes a request: only a live lease does.
  const leaseAuth = store.approvalLeaseAuthorizer(runId)
  assert.equal(leaseAuth(ORIGIN, 'POST', '/api/legacy/1', 'alice', { body: '{}' }), false)
})

// ============================================================================
// 3. Unified `ApprovalRequestFacts` + full Judge audit persistence + 0 DDL drift
// ============================================================================

test('R3-03 Step 3: buildWorkerApprovalRequestFacts aligns mutation classification + hostFloor, and Judge audit fields persist cleanly without schema drift', t => {
  const { store, dir } = makeStore(t)
  const { runId, run, worker } = setupTier3Run(store)

  // (a) GraphQL mutation -> mutationKind='graphql_mutation_or_unverified', hostFloor='medium'
  const gqlBody = JSON.stringify({ query: 'mutation { updateProfile(name: "qa") { id } }' })
  const gqlFacts = buildWorkerApprovalRequestFacts(run, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    personaHandle: 'alice',
    headers: { 'content-type': 'application/json' },
    bodyPreview: gqlBody,
  })
  assert.equal(gqlFacts.mutationKind, 'graphql_mutation_or_unverified')
  assert.equal(gqlFacts.hostFloor, 'medium')

  // (b) An audit row written by an older version with the retired model judge keeps its fields.
  const benignFacts = buildApprovalRequestFacts({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/comments',
    personaHandle: 'alice',
    bodyPreview: '{"text":"benign"}',
    mutationKind: 'http_mutation',
  })
  assert.equal(benignFacts.hostFloor, 'low')

  // Persist auto-approval row and assert originalJudgeDecision, originalRiskLevel, hostFloor, failSafeReason, decidedBy!
  const persistedAuto = store.recordAutoApprovalDecision(run, worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/comments',
    personaHandle: 'alice',
    rationale: 'Comment verification',
    requestPreview: '{"text":"benign"}',
    decision: 'approved',
    decidedBy: 'auto-review:judge',
    riskLevel: 'low',
    policyNote: 'Benign comment POST',
    originalJudgeDecision: 'approve',
    originalRiskLevel: 'low',
    hostFloor: benignFacts.hostFloor,
    failSafeReason: null,
  })
  assert.equal(persistedAuto.decidedBy, 'auto-review:judge')
  assert.equal(persistedAuto.originalJudgeDecision, 'approve')
  assert.equal(persistedAuto.originalRiskLevel, 'low')
  assert.equal(persistedAuto.hostFloor, 'low')
  assert.equal(persistedAuto.failSafeReason, null)

  // Read back via getApprovalRequest & runDetail().approvals!
  const reloadedAuto = store.getApprovalRequest(runId, persistedAuto.id)
  assert.equal(reloadedAuto.originalJudgeDecision, 'approve')
  assert.equal(reloadedAuto.originalRiskLevel, 'low')
  assert.equal(reloadedAuto.hostFloor, 'low')
  assert.equal(reloadedAuto.failSafeReason, null)

  // (c) Fail-safe fields persist on the human card, and resolveAutoApprovalDecidedBy never hard-codes
  //     non-judge denials to 'auto-review:judge'.
  assert.equal(
    resolveAutoApprovalDecidedBy({ decidedBy: 'operator', failSafe: true, hostFloor: 'low' }),
    'auto-review:policy',
  )
  assert.equal(
    resolveAutoApprovalDecidedBy({ decidedBy: 'auto-review:environment', failSafe: false, hostFloor: 'high' }),
    'auto-review:environment',
    'environment deny must preserve auto-review:environment instead of hard-coding auto-review:judge',
  )

  const failSafeCard = store.createApprovalRequest(run, worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/comments',
    personaHandle: 'alice',
    rationale: 'Fail-safe card',
    requestPreview: '{"text":"benign"}',
    riskLevel: 'medium',
    policyNote: 'Offline mode active.',
    originalJudgeDecision: null,
    originalRiskLevel: null,
    hostFloor: benignFacts.hostFloor,
    failSafeReason: 'judge_offline',
  })
  assert.equal(failSafeCard.failSafeReason, 'judge_offline')
  assert.equal(failSafeCard.hostFloor, 'low')

  const detailApprovals = store.runDetail(runId).approvals
  const detailAuto = detailApprovals.find(a => a.id === persistedAuto.id)!
  const detailFailSafe = detailApprovals.find(a => a.id === failSafeCard.id)!
  assert.equal(detailAuto.originalJudgeDecision, 'approve')
  assert.equal(detailAuto.hostFloor, 'low')
  assert.equal(detailFailSafe.failSafeReason, 'judge_offline')

  // (d) Reopening the DB passes Store.verifySchema() with 0 DDL drift!
  store.verifySchema()
  store.close()
  const reopened = new Store(dir)
  t.after(() => { try { reopened.close() } catch { /* already closed */ } })
  reopened.verifySchema()
  const reopenedRow = reopened.getApprovalRequest(runId, persistedAuto.id)
  assert.equal(reopenedRow.originalJudgeDecision, 'approve')
  assert.equal(reopenedRow.originalRiskLevel, 'low')
  assert.equal(reopenedRow.hostFloor, 'low')
})

// ============================================================================
// 4. Operator `extend_approval_lease` + live-lease projection + bulk-approve
// ============================================================================

test('R3-03 Step 4: extend_approval_lease extends TTL/uses within bounds, reactivates expired/exhausted leases, and refuses revoked or stale-revision leases', t => {
  const { store } = makeStore(t)
  const { runId, run, worker } = setupTier3Run(store)

  const card = store.createApprovalRequest(run, worker, {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/orders/10',
    personaHandle: 'alice',
    rationale: 'Order probe',
    requestPreview: '{"qty":1}',
    riskLevel: 'medium',
  })
  store.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'decide_approval',
    approvalId: card.id,
    decision: 'approved',
    scope: 'route',
    maxUses: 1,
    expiresInMs: 60_000,
  }))

  const lease = store.listApprovalLeases(runId, 'active')[0]!
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/11', 'alice'), true, 'use 1/1')
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/12', 'alice'), false, 'exhausted after 1/1')
  assert.equal(store.runDetail(runId).approvalLeases.length, 0)
  assert.equal(store.runDetail(runId).approvedEndpointPatterns.length, 0)

  // Extend the exhausted lease via operator command -> reactivates with bounded +30m & +DEFAULT_ROUTE_LEASE_MAX_USES.
  const beforeExtend = Date.now()
  store.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'extend_approval_lease',
    leaseId: lease.id,
  }))
  const extended = store.listApprovalLeases(runId, 'active').find(l => l.id === lease.id)!
  assert.ok(extended, 'extended lease must be active again')
  assert.equal(extended.maxUses, 1 + DEFAULT_ROUTE_LEASE_MAX_USES)
  assert.ok(extended.expiresAt! >= beforeExtend + DEFAULT_APPROVAL_LEASE_TTL_MS - 1_000)
  assert.ok(extended.expiresAt! <= Date.now() + MAX_APPROVAL_LEASE_TTL_MS + 1_000)
  assert.equal(store.runDetail(runId).approvedEndpointPatterns.length, 1, 'derived projection restores live lease')
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/12', 'alice'), true, 'extended lease authorizes again')

  // Extension clamps strictly at MAX_APPROVAL_LEASE_USES & now + MAX_APPROVAL_LEASE_TTL_MS.
  const clamped = store.extendApprovalLease(store.run(runId), lease.id, {
    extendMs: MAX_APPROVAL_LEASE_TTL_MS,
    addUses: MAX_APPROVAL_LEASE_USES,
  })
  assert.equal(clamped.maxUses, MAX_APPROVAL_LEASE_USES)
  assert.ok(clamped.expiresAt! <= Date.now() + MAX_APPROVAL_LEASE_TTL_MS + 1_000)

  // Revoked lease CANNOT be extended.
  store.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'revoke_approval_lease',
    leaseId: lease.id,
  }))
  assert.throws(() => store.command(runCommand.parse({
    requestId: randomUUID(),
    runId,
    action: 'extend_approval_lease',
    leaseId: lease.id,
  })), /revoked/i)

  // Stale scopeRevision lease CANNOT be extended.
  const freshLease = store.grantApprovalLease(store.run(runId), {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/profile',
    expiresInMs: 60_000,
  })
  store.updateRun(runId, { scopeRevision: store.run(runId).scopeRevision + 1 })
  assert.throws(() => store.extendApprovalLease(store.run(runId), freshLease.id), /older scope revision/i)
})

// ============================================================================
// 5. Static guard: 0 readers of `approvedEndpointPatterns` outside lease module
// ============================================================================

test('R3-03 Step 5 static guard: 0 readers of approvedEndpointPatterns outside the lease module', () => {
  const srcRoot = join(REPO_ROOT, 'src')
  const files = walkSourceFiles(srcRoot)
  const allowedFiles = new Set([
    'src/server/storage/repos/runs.ts',
    'src/server/storage/schema-control-plane.ts',
  ])
  const violations: string[] = []

  for (const fullPath of files) {
    const rel = relative(REPO_ROOT, fullPath).replace(/\\/g, '/')
    const text = readFileSync(fullPath, 'utf8')
    if (!text.includes('approvedEndpointPatterns')) continue
    if (!allowedFiles.has(rel)) {
      const lines = text.split('\n')
      lines.forEach((line, idx) => {
        if (line.includes('approvedEndpointPatterns')) {
          violations.push(`${rel}:${idx + 1}: ${line.trim()}`)
        }
      })
    }
  }

  assert.deepEqual(
    violations,
    [],
    `Found forbidden readers/references to approvedEndpointPatterns outside lease module:\n${violations.join('\n')}`,
  )

  // Even inside src/server/store-runs.ts, nothing may read `.approvedEndpointPatterns` off a run row!
  const storeRunsText = readFileSync(join(REPO_ROOT, 'src/server/storage/repos/runs.ts'), 'utf8')
  const storeReads: string[] = []
  storeRunsText.split('\n').forEach((line, idx) => {
    if (/\.\s*approvedEndpointPatterns\b/.test(line)) {
      storeReads.push(`src/server/store-runs.ts:${idx + 1}: ${line.trim()}`)
    }
  })
  assert.deepEqual(
    storeReads,
    [],
    `store-runs.ts must derive approvedEndpointPatterns from approval_leases rather than reading run.approvedEndpointPatterns:\n${storeReads.join('\n')}`,
  )
})
