/**
 * Review-lead fast guards (< 1s, $0, no network): the canonical lead operation identity, the unified stored-lead export
 * record (no severity; superseded / dismissed excluded), and KIS replay fidelity of distinct personas.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { storedFindingIdOf } from '../src/server/core/ids/finding-id.ts'
import {
  buildStoredLeadRecord,
  loadRunReviewedLeads,
  selectInternalLeads,
} from '../src/server/app/export/leads-export.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
  splitLeadOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'

import { verificationLeads } from '../src/server/storage/schema.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { ORIGIN, ROTATE } from './helpers/review-lead-premise-fixture.ts'

test('lead operation identity: concrete ids fold to :id and templates cover their concrete paths', () => {
  assert.equal(canonicalLeadOperationKey('post', '/api/orgs/{id}/x?y=1'), 'POST /api/orgs/:id/x')
  assert.equal(canonicalLeadOperationKey('GET', '/api/items/12345'), 'GET /api/items/:id')
  assert.ok(leadOperationKeyCovers('POST /api/orgs/:id/api-keys/rotate', `POST ${ROTATE}`))
  assert.ok(!leadOperationKeyCovers('GET /api/orgs/:id/api-keys/rotate', `POST ${ROTATE}`))
  assert.ok(!leadOperationKeyCovers('POST /api/orgs/:id', `POST ${ROTATE}`))
})

test('stored lead export: no severity, superseded and dismissed leads are no longer internal leads', t => {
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
  const { store } = realRunStore(fn => t.after(fn), { runs: ['run-1'] })
  // A finding replaces every lead on its operation, so the replaced one is stored before the others.
  const replacedFirst = [...stored].sort(
    (a, b) => Number(a.supersededByFindingId === null) - Number(b.supersededByFindingId === null),
  )
  for (const { exchangeIds, evidence, ...lead } of replacedFirst) {
    const { supersededByFindingId, operatorDisposition, ...row } = lead
    store.db
      .insert(verificationLeads)
      .values({
        ...{ ...row, oracle: `${row.oracle}:${row.id}` }, // one row per identity
        exchangeIdsJson: JSON.stringify(exchangeIds),
        evidenceJson: JSON.stringify(evidence),
      })
      .run()
    if (operatorDisposition !== 'open')
      store.setVerificationLeadDisposition('run-1', row.id, operatorDisposition)
    if (supersededByFindingId === null) continue
    const { id } = row
    const by = storedFindingIdOf({ id: supersededByFindingId })
    const { method, path } = splitLeadOperationKey(row.operationKey)
    const at = [row.origin, canonicalLeadOperationKey(method, path), by] as const
    store.supersedeVerificationLeadByOperation('run-1', ...at, () => true)
    assert.ok(!store.listVerificationLeadsForRun('run-1').some(l => l.id === id))
  }
  const reviewed = loadRunReviewedLeads(store, 'run-1', () => true)
  assert.deepEqual(reviewed, { judged: [], sourceEvidenced: [], internalLeadCount: 1 })
})
