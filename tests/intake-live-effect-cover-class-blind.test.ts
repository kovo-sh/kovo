/**
 * Rung-1 (<1s, pure): a sealed live effect argued on an operation never drops a board lead at intake; the pass excludes a
 * same-question post once that review settled (`sealedExclusionOf`). A lead for an unrelated class (a query differential on an operation
 * whose access-control effect is argued) is its own source review, never silently dropped before that review abstains.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'

/** The premise fixture's rejected rotation with a peer readback: the host seals a live effect on it. */
function liveEffectSnapshot(): KernelInputSnapshotV1 {
  const base = JSON.parse(
    strippedSnapshotRow('without_peer_refusal').snapshotJson,
  ) as KernelInputSnapshotV1
  return {
    ...base,
    reasonCode: 'destructive_payload',
    verdict: {
      ...base.verdict,
      reasonCode: 'destructive_payload',
      rejectedBy: 'destructive_payload',
      reason: 'destructive_payload',
    },
  }
}

const lead = {
  id: 'lead-1',
  origin: ORIGIN,
  method: 'POST',
  pathTemplate: ROTATE,
  operationKey: `POST ${ROTATE}`,
  vulnClass: 'intra_tenant_rbac',
  rejectCode: 'destructive_payload',
  admitClass: 'safety_blocked_destructive',
  kisSnapshotId: 'kis-1',
} as StoredVerificationLead

const postOf = (oracle: string | null): BoardLeadPost => ({
  id: 'post-1',
  area: 'src/keys',
  route: `POST ${ROTATE}`,
  origin: null,
  routePath: null,
  oracle,
  text: 'The key filter is concatenated into the query.',
})

function intakeKinds(post: BoardLeadPost): string[] {
  const snapshot = liveEffectSnapshot()
  return selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: () => leadWitnessesOf([leadWitness(lead, snapshot, 'kis-1')]),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN], boardLeads: [post] },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(e => {
    switch (e.kind) {
      case 'source_review':
        return `${e.case.origin.kind}:${e.case.vulnClass}`
      case 'excluded':
        return e.reason
      case 'refused':
        return e.refusal.reason
      case 'review':
      case 'snapshot_unresolved':
        return e.kind
    }
  })
}

test('a board lead of another contract on a live-effect operation is still source-reviewed', () => {
  assert.deepEqual(intakeKinds(postOf('query_differential')), [
    'review',
    'board_lead:query_differential',
  ])
  assert.deepEqual(intakeKinds(postOf('xss_stored')), ['review', 'board_lead:xss_stored'])
})

test('a same-question board lead stays open at intake: only the settled sealed review may exclude it', () => {
  for (const oracle of ['intra_tenant_rbac', 'bfla', 'unspecified', null])
    assert.deepEqual(
      intakeKinds(postOf(oracle)),
      [
        'review',
        `board_lead:${oracle ?? 'unspecified'}`,
        // An untyped claim is argued as a defect too.
        ...(oracle === null || oracle === 'unspecified'
          ? ['board_lead:unspecified_input_handling']
          : []),
      ],
      String(oracle),
    )
})

test('a cross-tenant board lead is not the sealed RBAC review: it is its own source review', () => {
  // The native RBAC capsule persists under `access_control`; its actors are the same-tenant role pairing.
  for (const oracle of ['bola', 'cross_tenant_read'])
    assert.deepEqual(intakeKinds(postOf(oracle)), ['review', `board_lead:${oracle}`], oracle)
})
