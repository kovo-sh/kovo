/**
 * Move 3 class-level guardrails:
 *  2. Low-privilege-first persona ordering (`SF-C3`) across `sortPersonasLowPrivFirst`,
 *     `personasPub`, and prompt directives.
 *  3. Anti-premature-`ruled_out` / `no_issue_found` guardrail (`SF-C2`, `SF-C4`) backed by
 *     `FindingsRepository.inspectCoverageExchangeEvidence` (`personaHandle` + `status`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  sortPersonasLowPrivFirst,
} from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { classifyPersonaPrivilege } from '../src/server/persona-privilege.ts'
import { FindingsRepository } from '../src/server/storage/repos/findings.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://move3-guard.example.invalid'
const OTHER_ORIGIN = 'https://move3-other.example.invalid'

function seedExchange(
  storage: ReturnType<typeof makeStore>['storage'],
  input: {
    runId: string
    assignmentId: string
    origin: string
    method?: string
    pathAndQuery?: string
    status?: number
    personaHandle?: string | null
  },
) {
  return storage.recordExchange({
    runId: input.runId,
    assignmentId: input.assignmentId,
    scopeRevision: 1,
    origin: input.origin,
    finalOrigin: input.origin,
    redirectOrigins: [input.origin],
    method: input.method ?? 'GET',
    pathAndQuery: input.pathAndQuery ?? '/api/workflows/1',
    personaHandle: input.personaHandle ?? null,
    status: input.status ?? 200,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: {},
    body: '{"ok":true}',
    durationMs: 8,
  })
}

// ============================================================================
// 3. Low-Priv-First Exploration Guardrail (SF-C3)
// ============================================================================

test('Move3.3: low-privilege-first persona ordering beats alphabetical admin-first everywhere (SF-C3)', () => {
  const inputPersonas = [
    { handle: 'admin_a', roleLabel: 'admin (org-a)', privilege: 'admin', originAllowlist: [ORIGIN] },
    { handle: 'owner_root', roleLabel: 'owner (org-a)', privilege: 'owner', originAllowlist: [ORIGIN] },
    { handle: 'editor_1', roleLabel: 'editor (org-a)', privilege: 'member', originAllowlist: [ORIGIN] },
    { handle: 'manager_1', roleLabel: 'manager (org-b)', privilege: 'member', originAllowlist: [ORIGIN] },
    { handle: 'member_b', roleLabel: 'member (org-b)', privilege: 'member', originAllowlist: [ORIGIN] },
    { handle: 'tenant_admin', roleLabel: 'tenant_admin (org-b)', privilege: 'admin', originAllowlist: [ORIGIN] },
    { handle: 'guest_0', roleLabel: 'guest (public)', privilege: 'viewer', originAllowlist: [ORIGIN] },
    { handle: 'viewer_1', roleLabel: 'read_only viewer (org-c)', privilege: 'viewer', originAllowlist: [ORIGIN] },
  ]
  assert.equal(classifyPersonaPrivilege('viewer_1', 'readonly', { privilege: 'viewer' }).rank, 0)
  // Universal ladder: typed `member` is `standard` (rank 1), strictly above typed `viewer` (rank 0).
  assert.equal(classifyPersonaPrivilege('member_b', 'member', { privilege: 'member' }).rank, 1)
  assert.equal(classifyPersonaPrivilege('revoked_or_demoted', 'revoked member').rank, 3)
  assert.equal(classifyPersonaPrivilege('tenant_admin', 'tenant_admin', { privilege: 'admin' }).rank, 5)
  // A free-text label alone never ranks a persona as elevated.
  assert.equal(classifyPersonaPrivilege('tenant_admin', 'tenant_admin').elevated, false)

  const sorted = sortPersonasLowPrivFirst(inputPersonas)
  assert.deepEqual(
    sorted.map(p => p.handle),
    ['guest_0', 'viewer_1', 'editor_1', 'manager_1', 'member_b', 'admin_a', 'owner_root', 'tenant_admin'],
  )
})

// ============================================================================
// 4. Anti-Premature-[ruled_out] / no_issue_found Guardrail (SF-C2, SF-C4)
// ============================================================================

test('Move3.4: inspectCoverageExchangeEvidence returns distinctPersonas/distinctExchanges without weakening R2-14 ownership', async t => {
  const { storage } = makeStore(t, 'kovo-move3-cov-ev-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN, OTHER_ORIGIN], tier: 2 })
  const { runId: otherRunId, run: otherRun } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
  const asset = run.candidates.find(c => c.origin === ORIGIN && run.approved.includes(c.id))!
  const otherAsset = otherRun.candidates.find(c => c.origin === ORIGIN && otherRun.approved.includes(c.id))!
  const worker = storage.makeWorker(run, 'investigation', asset, 'Cov worker', 'Probe', { sourceOrigins: [ORIGIN] })
  const otherWorker = storage.makeWorker(otherRun, 'investigation', otherAsset, 'Other worker', 'Probe', { sourceOrigins: [ORIGIN] })

  const exMemberA = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, status: 403, personaHandle: 'member_a' })
  const exMemberB = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, status: 200, personaHandle: 'member_b' })
  const exUnauth = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, status: 401, personaHandle: null })
  const exWrongOrigin = seedExchange(storage, { runId, assignmentId: worker.id, origin: OTHER_ORIGIN, status: 200, personaHandle: 'admin_a' })
  const exOtherRun = seedExchange(storage, { runId: otherRunId, assignmentId: otherWorker.id, origin: ORIGIN, status: 200, personaHandle: 'admin_a' })

  const single403 = FindingsRepository.inspectCoverageExchangeEvidence(storage.db, runId, ORIGIN, [exMemberA.id, exWrongOrigin.id, exOtherRun.id])
  assert.deepEqual(single403.verifiedExchangeIds, [exMemberA.id], 'wrong-origin and cross-run exchanges must stay excluded')
  assert.equal(single403.distinctExchanges, 1)
  assert.deepEqual(single403.distinctPersonas, ['member_a'])
  assert.equal(single403.allDenial403Or404, true)

  const multiPersona = FindingsRepository.inspectCoverageExchangeEvidence(storage.db, runId, ORIGIN, [exMemberA.id, exMemberB.id])
  assert.equal(multiPersona.distinctExchanges, 2)
  assert.deepEqual(multiPersona.distinctPersonas.sort(), ['member_a', 'member_b'])
  assert.equal(multiPersona.allDenial403Or404, false)

  const authPlusUnauth = FindingsRepository.inspectCoverageExchangeEvidence(storage.db, runId, ORIGIN, [exMemberA.id, exUnauth.id])
  assert.equal(authPlusUnauth.distinctExchanges, 2)
  assert.deepEqual(authPlusUnauth.distinctPersonas.sort(), ['member_a', 'unauthenticated'])
})
