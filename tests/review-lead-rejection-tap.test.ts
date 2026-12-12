/**
 * Review-lead cutover fast guards (< 1s, $0, no network): the silent kernel-rejection tap, the run-session escrow
 * settlement into `verification_leads`, and the unified stored-lead export record (no severity; superseded / dismissed excluded).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  buildStoredLeadRecord,
  buildUnverifiedLeadsDocument,
  selectStoredLeads,
} from '../src/server/app/export/leads-export.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  createRunSessionLeadEscrow,
  observeLeadConfirmed,
  settleRunSessionLeads,
} from '../src/server/orchestration/run-session-leads.ts'
import type {
  StoredVerificationLead,
  VerificationLeadInput,
} from '../src/server/storage/repos/verification-leads.ts'
import { createReviewLeadEscrow } from '../src/server/verify/leads/lead-escrow.ts'
import { bindHostRolePremise } from '../src/server/verify/leads/premise-substitution.ts'
import { leadOperationKeyCovers } from '../src/server/core/url/lead-operation-key.ts'
import {
  createLeadRejectionTap,
  leadOperationKey,
  readbackRoleEffect,
} from '../src/server/verify/leads/rejection-tap.ts'
import {
  captureIntraTenantRbacSnapshot,
  hydrateIntraTenantRbacInput,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

import {
  kx,
  LIST,
  MARKER,
  ORIGIN,
  PERSONAS,
  PREMISE,
  RECORDED,
  ROTATE,
  strippedSnapshotRow,
} from './helpers/review-lead-premise-fixture.ts'

function fakeLeadStorage() {
  const rows: VerificationLeadInput[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  return {
    rows,
    events,
    upsertVerificationLead(input: VerificationLeadInput) {
      rows.push(input)
      return input as unknown as StoredVerificationLead
    },
    event(_runId: string, kind: string, _message: string, detail: Record<string, unknown> = {}) {
      events.push({ kind, detail })
    },
  }
}

function tapFor(
  escrow: ReturnType<typeof createReviewLeadEscrow>,
  opts: { tapped?: () => void } = {},
) {
  const row = strippedSnapshotRow()
  return createLeadRejectionTap({
    escrow,
    runId: 'run-1',
    kisStore: { listKernelInputSnapshots: () => [row] },
    recordedExchanges: () => RECORDED,
    personas: PERSONAS,
    hostRolePremises: [PREMISE],
    ...(opts.tapped ? { onTapped: opts.tapped } : {}),
  })
}

test('lead operation identity: concrete ids fold to :id and templates cover their concrete paths', () => {
  assert.equal(leadOperationKey('post', '/api/orgs/{id}/x?y=1'), 'POST /api/orgs/:id/x')
  assert.equal(leadOperationKey('GET', '/api/items/12345'), 'GET /api/items/:id')
  assert.ok(leadOperationKeyCovers('POST /api/orgs/:id/api-keys/rotate', `POST ${ROTATE}`))
  assert.ok(!leadOperationKeyCovers('GET /api/orgs/:id/api-keys/rotate', `POST ${ROTATE}`))
  assert.ok(!leadOperationKeyCovers('POST /api/orgs/:id', `POST ${ROTATE}`))
})

test('premise-stripped rejection: tap -> escrow -> settlement persists ONE premise_gap lead (C19-E1..E5)', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-1' }, 4)
  let tapped = 0
  const tap = tapFor(escrow, { tapped: () => (tapped += 1) })
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb', 'denied'],
  })
  assert.equal(tapped, 1)
  const res = settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow)
  assert.deepEqual(res, {
    evaluated: 1,
    admitted: 1,
    suppressedByConfirmed: 0,
    persisted: 1,
    failed: 0,
  })
  const [row] = graph.storage.rows
  assert.equal(row!.admitClass, 'premise_gap')
  assert.equal(row!.operationKey, `POST ${ROTATE}`)
  assert.equal(row!.rejectCode, 'missing_role_restriction_premise')
  assert.match(row!.witnessKind ?? '', /P1_lower_role_denied/)
  assert.ok(row!.exchangeIds?.includes('viewer_denied'))
  for (const c of [
    'seam.lead.flushed',
    'seam.lead.evaluated',
    'seam.lead.admitted',
    'seam.lead.persisted',
  ] as const)
    assert.ok(graph.trace.get(c) > 0, c)
  assert.ok(graph.storage.events.some(e => e.kind === 'v9.lead.admitted'))
  // One-shot: a second settlement persists nothing.
  assert.equal(settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow).persisted, 0)
})

test('a confirmed (template) operation suppresses its concrete-path lead (C19-E7)', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-1' }, 4)
  tapFor(escrow).observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb'],
  })
  observeLeadConfirmed(escrow, graph.trace, ORIGIN, 'POST', '/api/orgs/{id}/api-keys/rotate')
  assert.equal(graph.trace.get('seam.lead.confirmed_observed'), 1)
  const res = settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow)
  assert.equal(res.persisted, 0)
  assert.equal(res.suppressedByConfirmed, 1, 'suppressed inside admission, before the lead ceiling')
  assert.equal(graph.storage.rows.length, 0)
})

test('refuted / glue / no-witness rejections never persist a lead (refuted poisons the key, C19-E6)', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-1' }, 4)
  const tap = tapFor(escrow)
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'fact_log_unbound',
    exchangeIds: ['prb'],
  })
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb'],
  })
  // An unregistered code is inconclusive (bh-proof-9499a8723-12): a hard drop that never poisons the key.
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'some_unknown_kernel_code',
    exchangeIds: ['prb'],
  })
  assert.equal(graph.trace.get('seam.lead.refuted'), 0)
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'public_operation_veto',
    exchangeIds: ['prb'],
  })
  assert.ok(graph.trace.get('seam.lead.refuted') > 0)
  assert.equal(settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow).persisted, 0)

  // Without a lower-role denial / static guard the premise gap has no independent witness.
  const g2 = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const e2 = createRunSessionLeadEscrow(g2 as never, { id: 'run-2' }, 4)
  const row = strippedSnapshotRow()
  createLeadRejectionTap({
    escrow: e2,
    runId: 'run-2',
    kisStore: { listKernelInputSnapshots: () => [row] },
    recordedExchanges: () => RECORDED.filter(e => e.exchangeId !== 'viewer_denied'),
    personas: PERSONAS,
    hostRolePremises: [PREMISE],
  }).observe({
    family: 'privilege_escalation',
    oracle: 'x',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb'],
  })
  assert.equal(settleRunSessionLeads(g2 as never, { id: 'run-2' }, e2).persisted, 0)
  assert.ok(
    g2.storage.events.some(
      e => e.kind === 'v9.lead.evaluated' && e.detail.dropReason === 'no_independent_witness',
    ),
  )
})

test('the tap is silent: a throwing escrow never reaches the caller; a null escrow is inert', () => {
  const failures: string[] = []
  const tap = createLeadRejectionTap({
    escrow: {
      observeRejection: () => {
        throw new TypeError('boom')
      },
    },
    runId: 'run-1',
    recordedExchanges: () => RECORDED,
    onTapFailed: name => failures.push(name),
  })
  assert.doesNotThrow(() =>
    tap.observe({
      family: 'f',
      oracle: 'o',
      reasonCode: 'missing_role_restriction_premise',
      probeExchangeId: 'prb',
    }),
  )
  assert.deepEqual(failures, ['TypeError'])
  let read = 0
  const inert = createLeadRejectionTap({
    escrow: null,
    runId: 'r',
    recordedExchanges: () => {
      read += 1
      return RECORDED
    },
  })
  inert.observe({ family: 'f', oracle: 'o', reasonCode: 'x', probeExchangeId: 'prb' })
  assert.equal(read, 0)
})

test('stored lead export: no severity, superseded and dismissed leads excluded from leads.json', () => {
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
    witnessKind: 'P1_lower_role_denied',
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
    selectStoredLeads(stored).map(l => l.id),
    ['l1'],
  )
  const rec = buildStoredLeadRecord(stored[0]!)
  assert.equal(rec.severity, null)
  assert.equal(rec.findingId, null)
  assert.equal(rec.leadId, 'l1')
  const doc = buildUnverifiedLeadsDocument('run-1', [], stored)
  assert.equal(doc.confirmed, false)
  assert.equal(doc.unverifiedLeadsCount, 1)
})

test('premise-stripped live shape: with NO host premise the readback-observed effect still admits (fail-closed otherwise)', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-3' }, 4)
  const row = strippedSnapshotRow()
  createLeadRejectionTap({
    escrow,
    runId: 'run-3',
    kisStore: { listKernelInputSnapshots: () => [row] },
    recordedExchanges: () => RECORDED,
    personas: PERSONAS,
  }).observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb'],
  })
  assert.equal(settleRunSessionLeads(graph as never, { id: 'run-3' }, escrow).persisted, 1)
  assert.equal(graph.storage.rows[0]!.admitClass, 'premise_gap')

  const snap = JSON.parse(row.snapshotJson)
  assert.deepEqual(readbackRoleEffect(snap), {
    effectKind: 'api_key_rotation',
    changedField: 'keys',
  })
  const withFacts = (before: unknown, after: unknown) => ({
    ...snap,
    facts: snap.facts.map((f: { exchangeId: string }) =>
      f.exchangeId === 'before'
        ? { ...f, responseJson: before }
        : f.exchangeId === 'after'
          ? { ...f, responseJson: after }
          : f,
    ),
  })
  assert.equal(
    readbackRoleEffect(withFacts({ keys: [1] }, { keys: [1] })),
    undefined,
    'nothing changed',
  )
  assert.equal(
    readbackRoleEffect(withFacts({ label: 'a' }, { label: 'b' })),
    undefined,
    'no canonical effect field',
  )
  assert.equal(
    readbackRoleEffect(withFacts({ keys: [1], role: 'a' }, { keys: [2], role: 'b' })),
    undefined,
    'ambiguous across effect kinds',
  )
  assert.equal(readbackRoleEffect(null), undefined)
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
      kx('after', 5, 'GET', LIST, 'owner_a', 200, { keys: [{ id: 'k2', label: MARKER }] }),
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
  const effect = { effectKind: 'api_key_rotation', changedField: 'keys' }
  const bound = bindHostRolePremise(stripped, () => effect)!.policyPremise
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
