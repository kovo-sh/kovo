// @live-state: migrates a temp copy of the local .kovo smoke DB when one is present
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { copyFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { newRun, runCommand } from '../src/domain.ts'
import {
  matchesApprovedEndpointPattern,
  normalizeApprovalPathPattern
} from '../src/server/boundary/transport/approval-judge.ts'
import { Store } from '../src/server/store.ts'

test('normalizeApprovalPathPattern generalizes dynamic IDs and strips query strings', () => {
  assert.equal(normalizeApprovalPathPattern('/api/v1/items/12345'), '/api/v1/items/*')
  assert.equal(
    normalizeApprovalPathPattern('/api/v1/items/550e8400-e29b-41d4-a716-446655440000/notes?limit=10'),
    '/api/v1/items/*/notes',
  )
  assert.equal(normalizeApprovalPathPattern('/api/orgs/org_9a8b7c6d5e4f/members'), '/api/orgs/*/members')
  assert.equal(normalizeApprovalPathPattern('/api/profile/update?tab=bio'), '/api/profile/update')
  assert.equal(normalizeApprovalPathPattern('/'), '/')

  const patterns = [{ origin: 'https://app.example.com', method: 'POST', pathPattern: '/api/v1/items/*' }]
  assert.ok(matchesApprovedEndpointPattern({
    origin: 'https://app.example.com',
    method: 'POST',
    pathAndQuery: '/api/v1/items/99999?dryRun=true',
  }, patterns))
  assert.equal(matchesApprovedEndpointPattern({
    origin: 'https://app.example.com',
    method: 'DELETE',
    pathAndQuery: '/api/v1/items/99999',
  }, patterns), undefined)
  assert.equal(matchesApprovedEndpointPattern({
    origin: 'https://other.example.com',
    method: 'POST',
    pathAndQuery: '/api/v1/items/99999',
  }, patterns), undefined)
})

test('Store supports set_approval_policy, approve_similar_endpoint, approve_all_pending, and audit trail', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-approval-store-'))
  const storage = new Store(dir)
  try {
    const project = storage.createProject({
      requestId: randomUUID(),
      name: 'Approval Policy Test',
      seeds: ['https://app.example.com'],
      environment: 'public',
    })
    const parsedNewRun = newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Test Tier 3 approval policy commands',
      capabilityTier: 3,
    })
    assert.equal(parsedNewRun.approvalPolicy, 'auto_review')
    const { id: runId } = storage.createRun(parsedNewRun)
    const run0 = storage.run(runId)
    assert.equal(run0.approvalPolicy, 'auto_review')

    storage.command(runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }))
    const discovered = storage.run(runId)
    storage.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 3,
    }))
    const scopedRun = storage.run(runId)
    const worker = storage.makeWorker(scopedRun, 'investigation', scopedRun.candidates[0], 'Worker 1', 'Test Tier 3')

    // 1. Record auto-approved audit entry without pausing worker
    const autoRow = storage.recordAutoApprovalDecision(scopedRun, worker, {
      origin: 'https://app.example.com',
      method: 'POST',
      pathAndQuery: '/v1/client/sign_ins',
      rationale: 'Auth boundary check',
      requestPreview: '{}',
      decision: 'approved',
      decidedBy: 'auto-review:rule',
      riskLevel: 'low',
      policyNote: 'Auto-approved benign unauthenticated sign-in probe.',
    })
    assert.equal(autoRow.status, 'approved')
    assert.equal(autoRow.decidedBy, 'auto-review:rule')
    assert.equal(autoRow.riskLevel, 'low')
    assert.equal(storage.worker(worker.id).status, 'queued')

    // 2. approve_similar_endpoint approves target card, stores pattern, and auto-approves matching pending sibling
    const cardA = storage.createApprovalRequest(scopedRun, worker, {
      origin: 'https://app.example.com',
      method: 'PATCH',
      pathAndQuery: '/api/v1/items/101',
      personaHandle: 'user_a',
      rationale: 'Check IDOR on item 101',
      requestPreview: '{"name":"x"}',
      policyNote: 'Grey-area authenticated write',
      riskLevel: 'medium',
    })
    const cardB = storage.createApprovalRequest(scopedRun, worker, {
      origin: 'https://app.example.com',
      method: 'PATCH',
      pathAndQuery: '/api/v1/items/202',
      personaHandle: 'user_a',
      rationale: 'Check IDOR on item 202',
      requestPreview: '{"name":"y"}',
    })
    const cardC = storage.createApprovalRequest(scopedRun, worker, {
      origin: 'https://app.example.com',
      method: 'DELETE',
      pathAndQuery: '/api/v1/items/303',
      personaHandle: 'user_a',
      rationale: 'Check DELETE authz',
      requestPreview: '{}',
      riskLevel: 'high',
    })

    storage.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'approve_similar_endpoint',
      approvalId: cardA.id,
    }))
    assert.equal(storage.getApprovalRequest(runId, cardA.id).status, 'approved')
    assert.equal(storage.getApprovalRequest(runId, cardB.id).status, 'approved')
    assert.equal(storage.getApprovalRequest(runId, cardB.id).decidedBy, 'auto-review:rule')
    assert.equal(storage.getApprovalRequest(runId, cardC.id).status, 'pending')
    const afterPattern = storage.run(runId)
    assert.equal(afterPattern.approvedEndpointPatterns.length, 1)
    assert.equal(afterPattern.approvedEndpointPatterns[0]?.pathPattern, '/api/v1/items/*')

    // 3. approve_all_pending approves remaining pending cards in one transaction
    const cardD = storage.createApprovalRequest(afterPattern, worker, {
      origin: 'https://app.example.com',
      method: 'POST',
      pathAndQuery: '/api/v1/billing/preview',
      rationale: 'Billing preview check',
      requestPreview: '{}',
    })
    storage.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'approve_all_pending',
      approvalIds: [cardC.id, cardD.id],
    }))
    assert.equal(storage.getApprovalRequest(runId, cardC.id).status, 'approved')
    assert.equal(storage.getApprovalRequest(runId, cardD.id).status, 'approved')
    assert.equal(storage.listApprovalRequests(runId, 'pending').length, 0)

    // 4. set_approval_policy switches live mid-run; switching to yolo auto-approves pending cards
    storage.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'set_approval_policy',
      approvalPolicy: 'strict',
    }))
    assert.equal(storage.run(runId).approvalPolicy, 'strict')

    const pendingInStrict = storage.createApprovalRequest(storage.run(runId), worker, {
      origin: 'https://app.example.com',
      method: 'POST',
      pathAndQuery: '/api/state-eval',
      rationale: 'Pending in strict mode',
      requestPreview: '{}',
    })
    assert.equal(storage.getApprovalRequest(runId, pendingInStrict.id).status, 'pending')

    storage.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'set_approval_policy',
      approvalPolicy: 'yolo',
    }))
    assert.equal(storage.run(runId).approvalPolicy, 'yolo')
    const autoApprovedOnSwitch = storage.getApprovalRequest(runId, pendingInStrict.id)
    assert.equal(autoApprovedOnSwitch.status, 'approved')
    assert.equal(autoApprovedOnSwitch.decidedBy, 'auto-yolo')
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('Store.initV3Schema auto-migrates existing .kovo/dyad-v2-smoke SQLite cleanly', () => {
  const sourceDir = resolve('.kovo/dyad-v2-smoke/data')
  const sourceDb = join(sourceDir, 'kovo.sqlite')
  if (!existsSync(sourceDb)) {
    // Skip gracefully only if smoke DB does not exist in a fresh checkout
    return
  }

  const tempDir = mkdtempSync(join(tmpdir(), 'kovo-migrate-smoke-'))
  try {
    copyFileSync(sourceDb, join(tempDir, 'kovo.sqlite'))
    for (const suffix of ['-wal', '-shm']) {
      if (existsSync(sourceDb + suffix)) {
        copyFileSync(sourceDb + suffix, join(tempDir, 'kovo.sqlite' + suffix))
      }
    }

    const migrated = new Store(tempDir)
    try {
      const runCols = (migrated.client.prepare('PRAGMA table_info(runs)').all() as Array<{ name: string }>).map(r => r.name)
      assert.ok(runCols.includes('approval_policy'))
      assert.ok(runCols.includes('approved_endpoint_patterns'))

      const approvalCols = (migrated.client.prepare('PRAGMA table_info(approval_requests)').all() as Array<{ name: string }>).map(r => r.name)
      assert.ok(approvalCols.includes('policy_note'))
      assert.ok(approvalCols.includes('risk_level'))

      const ws = migrated.listWorkspace()
      for (const proj of ws.projects) {
        const detail = migrated.projectDetail(proj.id)
        for (const r of detail.runs) {
          const full = migrated.run(r.id)
          assert.ok(['auto_review', 'yolo', 'strict'].includes(full.approvalPolicy))
          assert.ok(Array.isArray(full.approvedEndpointPatterns))
        }
      }
    } finally {
      migrated.close()
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true })
  }
})
