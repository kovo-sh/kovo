/**
 * WAVE-BL8 S2: the Tier-2 verdict standard is stated ONCE (the attorney system prompt), the `submit_verdict` tool keeps
 * a compact description, all three structured ADT gates still reject self-contradicting convictions, and the case file
 * keeps a same-tenant peer's refusal as a raw host fact, without its config role.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { BrokerExchangeOriginLike } from '../src/server/core/dedup/origin-policy.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'

/** A recorded broker row with its state universe (`null`: unattested, as offline fixtures are). */
type BrokerRow = BrokerExchangeOriginLike & { readonly id: string; readonly forkId: string | null }

test('the case file keeps a same-tenant refusal as a raw host fact; another tenant stays out', () => {
  const origin = 'https://app-a.test'
  const routes = [{ origin, method: 'GET', pathTemplate: '/api/orgs/{orgId}/members' }]
  const personas = new Map([
    ['member_a', { privilege: 'member' as const, tenantRef: 'tenant-a' }],
    ['viewer_a', { privilege: 'viewer' as const, tenantRef: 'tenant-a' }],
    ['member_b', { privilege: 'member' as const, tenantRef: 'tenant-b' }],
  ])
  const row = (pathAndQuery: string, personaHandle: string, status: number): BrokerRow => ({
    id: `${pathAndQuery} ${personaHandle} ${status}`,
    origin,
    method: 'GET',
    pathAndQuery,
    personaHandle,
    status,
    forkId: null,
  })
  // The refusals name the probed object (`org-a`, the probe's `{id}`): a refusal of another object
  // reaches no case file (`t2-fp-seal-cross-route-unrelated-denial`).
  const lead = {
    origin,
    method: 'POST',
    pathTemplate: '/api/orgs/{id}/api-keys/rotate',
  } as StoredVerificationLead
  const rows = [
    row('/api/orgs/org-a/members', 'viewer_a', 403),
    row('/api/orgs/org-a/members', 'member_b', 403),
    row('/api/orgs/org-a/members', 'member_a', 200),
  ]
  const facts = observedDenialIndexOf({ flips: NO_RUN_AUTHORITY.flips, rows, routes, personas })(
    lead,
  )
  assert.equal(facts.length, 2, 'both refusals are indexed run-wide')
  const base = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  const doc = defenseCaseDocOf({
    lead,
    snapshot: base,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
    observedDenials: facts,
  })
  const actor = doc.actor === 'none' ? assert.fail('persona actor') : doc.actor
  assert.deepEqual(
    doc.observedDenials.map(d => [d.refusedParty, d.refused.party.tenant === actor.tenant]),
    [['peer', true]],
    'the same-tenant refusal is preserved; the other-tenant refusal never is',
  )
  assert.match(
    projectDefenseCaseFile(doc),
    /^ {4}refused: persona=P\d+ config_tenant=T\d+ path="\/api\/orgs\/org-a\/members" status=403 refused_party=peer$/m,
    'the refused party line names no role',
  )
})
