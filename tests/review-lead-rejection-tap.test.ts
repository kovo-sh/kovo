/**
 * Review-lead fast guards (< 1s, $0, no network): the canonical lead operation identity, the unified stored-lead export
 * record (no severity; superseded / dismissed excluded), and KIS replay fidelity of distinct personas.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildStoredLeadRecord,
  loadRunReviewedLeads,
  selectInternalLeads,
} from '../src/server/app/export/leads-export.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { applyCounterfactualEdits } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
} from '../src/server/core/url/lead-operation-key.ts'
import {
  captureIntraTenantRbacSnapshot,
  hydrateIntraTenantRbacInput,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

import { kx, LIST, MARKER, ORIGIN, ROTATE } from './helpers/review-lead-premise-fixture.ts'

test('lead operation identity: concrete ids fold to :id and templates cover their concrete paths', () => {
  assert.equal(canonicalLeadOperationKey('post', '/api/orgs/{id}/x?y=1'), 'POST /api/orgs/:id/x')
  assert.equal(canonicalLeadOperationKey('GET', '/api/items/12345'), 'GET /api/items/:id')
  assert.ok(leadOperationKeyCovers('POST /api/orgs/:id/api-keys/rotate', `POST ${ROTATE}`))
  assert.ok(!leadOperationKeyCovers('GET /api/orgs/:id/api-keys/rotate', `POST ${ROTATE}`))
  assert.ok(!leadOperationKeyCovers('POST /api/orgs/:id', `POST ${ROTATE}`))
})

test('stored lead export: no severity, superseded and dismissed leads are no longer internal leads', () => {
  const lead = (over: Partial<StoredVerificationLead>): StoredVerificationLead => ({
    id: 'l1',
    runId: 'run-1',
    origin: ORIGIN,
    method: 'POST',
    pathTemplate: ROTATE,
    operationKey: `POST ${ROTATE}`,
    vulnClass: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    rejectCode: 'missing_role_restriction_premise',
    admitClass: 'premise_gap',
    missingFact: null,
    witnessKind: 'wire_probe_2xx',
    kisSnapshotId: null,
    exchangeIds: ['prb'],
    evidence: {},
    attemptCount: 1,
    supersededByFindingId: null,
    operatorDisposition: 'open',
    operatorNote: null,
    createdAt: 0,
    updatedAt: 0,
    ...over,
  })
  const stored = [
    lead({}),
    lead({ id: 'l2', supersededByFindingId: 'f1' }),
    lead({ id: 'l3', operatorDisposition: 'dismissed' }),
  ]
  assert.deepEqual(
    selectInternalLeads(stored, [], []).map(l => l.id),
    ['l1'],
  )
  const rec = buildStoredLeadRecord(stored[0]!)
  assert.equal(rec.severity, null)
  assert.equal(rec.findingId, null)
  assert.equal(rec.leadId, 'l1')
  const reviewed = loadRunReviewedLeads(
    {
      listVerificationLeadsForRun: () => stored,
      listPolicyCorroboratedAssessmentsForRun: () => [],
      listSourceEvidencedFindingsForRun: () => [],
    },
    'run-1',
    () => true,
  )
  assert.deepEqual(reviewed, { judged: [], sourceEvidenced: [], internalLeadCount: 1 })
})

test('KIS replay fidelity: redacted credentials never collapse distinct personas into one principal', () => {
  const masked = (e: IntraTenantRbacExchange): IntraTenantRbacExchange =>
    e.actorPersona
      ? { ...e, requestHeaders: { ...e.requestHeaders, authorization: 'Bearer [redacted]' } }
      : e
  const input = (premise: IntraTenantRbacInput['premise']): IntraTenantRbacInput => {
    const priv = masked(kx('owner_rotate', 1, 'POST', ROTATE, 'owner_a', 200))
    const before = masked(
      kx('before', 2, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k1', label: 'old' }] }),
    )
    const denied = kx('denied', 4, 'POST', ROTATE, null, 401)
    const after = masked(
      kx('after', 5, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k1', label: MARKER }] }),
    )
    return {
      probeExchange: {
        ...masked(kx('prb', 3, 'POST', ROTATE, 'member_a', 200)),
        requestBody: { label: MARKER },
      },
      premise,
      privilegedControlExchange: priv,
      targetTenant: 'tenant-a',
      beforeReadExchange: before,
      afterReadExchange: after,
      readbackMarker: MARKER,
      readbackField: 'label',
      anonExchanges: [denied],
      transcript: [priv, before, denied, after],
    }
  }
  // The premise bound to the kernel's own operation key (the restored-premise twin).
  const stripped = captureIntraTenantRbacSnapshot(input(null), evaluateIntraTenantRbac(input(null)))
  const unverified = {
    kind: 'role_defining_mutation',
    hostVerified: false,
    operationKey: '',
    requiredRole: 'owner',
    effectKind: 'api_key_rotation',
    changedField: 'keys',
  } as const
  const bound = applyCounterfactualEdits({ ...stripped, policyPremise: unverified }, [
    'bindHostRolePremise',
  ])!.policyPremise
  assert.equal(
    evaluateIntraTenantRbac(input(bound)).confirmed,
    true,
    'live kernel confirms the restored premise',
  )
  for (const premise of [null, bound]) {
    const live = evaluateIntraTenantRbac(input(premise))
    const saved = sanitizeKernelInputSnapshot(captureIntraTenantRbacSnapshot(input(premise), live))
    const replayed = evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(saved))
    assert.equal(
      replayed.confirmed,
      live.confirmed,
      `replay verdict drifted (premise ${premise ? 'bound' : 'null'})`,
    )
    assert.equal(replayed.rejectedBy, live.rejectedBy)
  }
})
