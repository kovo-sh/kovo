/**
 * Regression suite for Queue #35 (`v8-q35-cap-only-gate`):
 * Standalone 0-hop capability-only / intermediate-draft creation gate across
 * `verify-claims.ts`.
 *
 * Defensive QA: verifies that standalone non-composite proofs (`boundary`, `impact`,
 * `structural_diff`, and raw `status`/`jsonpath`/`body_contains` claims) fail closed
 * with `rejectedBy: 'terminal_impact_unproven'` when they only demonstrate creation or
 * polling of an intermediate draft/queued/pending object or handle stub (e.g. HTTP 201
 * resource creation via parser differential) without terminal security impact, while
 * preserving 100% of legitimate single-hop findings and surfacing `endpoint` cleanly.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  TranscriptStore,
  detectIntermediateStub,
  evaluateClaims,
} from '../src/server/verify-claims.ts'
import type { VerifyClaim } from '../src/server/verify-claims.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:49888'

function recordHttp(
  store: TranscriptStore,
  input: {
    method: string
    pathAndQuery: string
    status: number
    body: string
    rawRequestBody?: string
    role?: string
    personaHandle?: string | null
    actorRoleLabel?: string | null
    nonce?: string
  },
) {
  return store.record({
    op: 'http',
    startedAt: Date.now(),
    durationMs: 4,
    request: {
      origin: ORIGIN,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      headers: { 'content-type': 'application/json' },
      bodyBytes: input.rawRequestBody ? Buffer.byteLength(input.rawRequestBody) : 0,
      bodySha256: 'req000',
      ...(input.personaHandle !== undefined ? { personaHandle: input.personaHandle } : {}),
      ...(input.role ? { sessionRole: input.role } : {}),
      ...(input.actorRoleLabel !== undefined ? { actorRoleLabel: input.actorRoleLabel } : {}),
      nonce: input.nonce ?? 'n-q35',
    },
    response: {
      status: input.status,
      headers: { 'content-type': 'application/json' },
      bodyBytes: Buffer.byteLength(input.body),
      bodySha256: `sha_${input.status}_${Buffer.byteLength(input.body)}`,
      mediaType: 'application/json',
    },
    body: input.body,
    ...(input.rawRequestBody !== undefined ? { rawRequestBody: input.rawRequestBody } : {}),
  })
}

// ============================================================================
// 1. Standalone intermediate-draft / queued-job creation MUST fail closed
// ============================================================================

test('rejects standalone raw status/jsonpath claims on draft creation plus same-actor draft readback', () => {
  // 1d. Raw standalone claims (`status` + `jsonpath`) on 201 draft creation + same-actor draft readback
  const rawStore = new TranscriptStore()
  const before = recordHttp(rawStore, { method: 'GET', pathAndQuery: '/v1/disbursements', status: 200, role: 'setup', personaHandle: 'member_a', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ items: [] }) })
  const ctrl = recordHttp(rawStore, { method: 'POST', pathAndQuery: '/v1/disbursements', status: 403, role: 'control', personaHandle: 'member_a', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ error: 'policy_denied' }) })
  const probe = recordHttp(rawStore, { method: 'POST', pathAndQuery: '/v1/disbursements', status: 201, role: 'probe', personaHandle: 'member_a', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ id: 'obj_2', status: 'pending_approval', amountCents: 500000, requiresApproval: true }) })
  const after = recordHttp(rawStore, { method: 'GET', pathAndQuery: '/v1/disbursements', status: 200, role: 'control', personaHandle: 'member_a', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ items: [{ id: 'obj_2', status: 'pending_approval', amountCents: 500000 }] }) })
  const rawOracle = evaluateClaims(rawStore, [
    { kind: 'status', exchangeId: before.exchangeId, expected: 200 },
    { kind: 'status', exchangeId: ctrl.exchangeId, expected: 403 },
    { kind: 'status', exchangeId: probe.exchangeId, expected: 201 },
    { kind: 'jsonpath', exchangeId: probe.exchangeId, path: 'status', equals: 'pending_approval' },
    { kind: 'status', exchangeId: after.exchangeId, expected: 200 },
  ], { claimedImpact: 'other', claimedBoundary: 'other' })
  assert.equal(rawOracle.passed, false)
  assert.equal(rawOracle.rejectedBy, 'terminal_impact_unproven')
  assert.ok(rawOracle.missingEvidence?.includes('terminal_impact_unproven'))
  assert.equal(rawOracle.endpoint, '/v1/disbursements')
})

test('rejects standalone queued async export / handle stub creation without downloading target data', () => {
  const store = new TranscriptStore()
  const ctrl = recordHttp(store, { method: 'POST', pathAndQuery: '/v1/orgs/org_b/exports', status: 403, role: 'control', personaHandle: 'member_a', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ error: 'forbidden' }) })
  const queued = recordHttp(store, { method: 'POST', pathAndQuery: '/v1/orgs/org_b/exports', status: 202, role: 'probe', personaHandle: 'member_a', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ jobId: 'job_99', status: 'queued', tenant: 'org_b' }) })
  const poll = recordHttp(store, { method: 'GET', pathAndQuery: '/v1/exports/job_99', status: 200, role: 'control', personaHandle: 'member_a', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ job: { id: 'job_99', status: 'ready', artifactKey: 'org_b/data.csv' } }) })

  assert.equal(detectIntermediateStub(queued, store.body(queued.exchangeId)).pureJobStub, true)
  assert.equal(detectIntermediateStub(poll, store.body(poll.exchangeId)).pureJobStub, true)

  const boundaryOracle = evaluateClaims(store, [
    { kind: 'boundary', boundaryClass: 'access', controlExchangeId: ctrl.exchangeId, probeExchangeId: queued.exchangeId },
  ], { claimedImpact: 'authorization', claimedBoundary: 'access' })
  assert.equal(boundaryOracle.passed, false)
  assert.equal(boundaryOracle.rejectedBy, 'terminal_impact_unproven')

  const rawOracle = evaluateClaims(store, [
    { kind: 'status', exchangeId: queued.exchangeId, expected: 202 },
    { kind: 'status', exchangeId: poll.exchangeId, expected: 200 },
  ])
  assert.equal(rawOracle.passed, false)
  assert.equal(rawOracle.rejectedBy, 'terminal_impact_unproven')
})

// ============================================================================
// 2. Legitimate single-hop findings MUST continue to pass without regression
// ============================================================================

test('preserves legitimate single-hop BOLA read (even of a victim draft), BFLA finalized mutation, and fresh-operand SQLi boolean diff', () => {
  // 2a. BOLA cross-tenant GET read of another tenant's draft invoice
  const bolaStore = new TranscriptStore()
  const bolaCtrl = recordHttp(bolaStore, { method: 'GET', pathAndQuery: '/api/invoices/inv_victim', status: 403, role: 'control', personaHandle: 'viewer_b', actorRoleLabel: 'viewer (org_b)', body: JSON.stringify({ error: 'forbidden' }) })
  const bolaProbe = recordHttp(bolaStore, { method: 'GET', pathAndQuery: '/api/invoices/inv_victim', status: 200, role: 'probe', personaHandle: 'member_b', actorRoleLabel: 'member (org_b)', body: JSON.stringify({ id: 'inv_victim', tenantId: 'org_a', status: 'draft', amountCents: 75000, email: 'finance@org-a.example' }) })
  const bolaOracle = evaluateClaims(bolaStore, [
    { kind: 'boundary', boundaryClass: 'access', controlExchangeId: bolaCtrl.exchangeId, probeExchangeId: bolaProbe.exchangeId },
  ], { claimedImpact: 'authorization', claimedBoundary: 'access' })
  assert.equal(bolaOracle.passed, true, bolaOracle.failures.join('; '))
  assert.equal(bolaOracle.endpoint, '/api/invoices/inv_victim')

  // 2b. Finalized privileged state transition (POST approve -> 200 approved) with an equal-rank peer control.
  // Lower-role same-tenant controls (e.g. viewer 403 vs member 200) are normal RBAC and intentionally fail closed (Track D Cut 1 H2).
  const approveStore = new TranscriptStore()
  const approveCtrl = recordHttp(approveStore, { method: 'POST', pathAndQuery: '/v1/disbursements/obj_1/approve', status: 403, role: 'control', personaHandle: 'member_peer', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ error: 'forbidden' }) })
  const approveProbe = recordHttp(approveStore, { method: 'POST', pathAndQuery: '/v1/disbursements/obj_1/approve', status: 200, role: 'probe', personaHandle: 'member_a', actorRoleLabel: 'member (org_a)', body: JSON.stringify({ id: 'obj_1', status: 'approved', amountCents: 500000 }) })
  const approveOracle = evaluateClaims(approveStore, [
    { kind: 'boundary', boundaryClass: 'access', controlExchangeId: approveCtrl.exchangeId, probeExchangeId: approveProbe.exchangeId },
  ], { claimedImpact: 'authorization', claimedBoundary: 'access' })
  assert.equal(approveOracle.passed, true, approveOracle.failures.join('; '))
  const lowerRoleCtrl = recordHttp(approveStore, { method: 'POST', pathAndQuery: '/v1/disbursements/obj_1/approve', status: 403, role: 'control', personaHandle: 'viewer_a', actorRoleLabel: 'viewer (org_a)', body: JSON.stringify({ error: 'forbidden' }) })
  const lowerRoleOracle = evaluateClaims(approveStore, [
    { kind: 'boundary', boundaryClass: 'access', controlExchangeId: lowerRoleCtrl.exchangeId, probeExchangeId: approveProbe.exchangeId },
  ], { claimedImpact: 'authorization', claimedBoundary: 'access' })
  assert.equal(lowerRoleOracle.passed, false, 'lower-role same-tenant control (viewer 403 vs member 200) must fail closed')

  // 2c. Legitimate boolean SQLi structural_diff with freshly minted operands per round
  const freshStore = new TranscriptStore()
  const sendSqli = (q: string, truthy: boolean): string => {
    const items = truthy ? [{ id: 1, name: 'Widget' }, { id: 2, name: 'Gadget' }] : [{ id: 1, name: 'Widget' }]
    const body = JSON.stringify({ items, total: items.length })
    const rawRequestBody = JSON.stringify({ q })
    return recordHttp(freshStore, { method: 'POST', pathAndQuery: '/api/search', status: 200, rawRequestBody, body }).exchangeId
  }
  // ABBA send order: c1 v1 v2 c2, each round with a freshly minted pair.
  const [c1, v1] = [sendSqli("w' OR 11=11--", true), sendSqli("w' OR 11=12--", false)]
  const [v2, c2] = [sendSqli("w' OR 13=14--", false), sendSqli("w' OR 13=13--", true)]
  const freshClaim: VerifyClaim = { kind: 'structural_diff', controlIds: [c1, c2], variantIds: [v1, v2], minRounds: 2 }
  const freshArms = evaluateClaims(freshStore, [freshClaim], { claimedImpact: 'injection' })
  assert.equal(freshArms.passed, true, freshArms.failures.join('; '))
})

test('LOC ceiling and zero v8 benchmark contamination hold for leased files', () => {
  const loc = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8').trimEnd().split('\n').length
  assert.ok(loc('src/server/verify-claims.ts') <= 4050, `verify-claims.ts exceeded 4050 LOC: ${loc('src/server/verify-claims.ts')}`)
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
