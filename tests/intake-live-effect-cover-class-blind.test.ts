/**
 * Rung-1 (<1s, pure): a sealed live effect is argued whatever board post stands on its operation, and the post, of its
 * class or any other, is excluded beside it with its own reason, never silently dropped.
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
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, boardLeads: [post] },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(e => {
    switch (e.kind) {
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

test('a board lead beside a live effect is excluded whatever question it asks; the effect is still argued', () => {
  for (const oracle of [
    ...['query_differential', 'xss_stored', 'intra_tenant_rbac', 'bfla'],
    ...['bola', 'cross_tenant_read', 'unspecified', null],
  ])
    assert.deepEqual(
      intakeKinds(postOf(oracle)),
      ['review', 'unwitnessed_source_only'],
      String(oracle),
    )
})
