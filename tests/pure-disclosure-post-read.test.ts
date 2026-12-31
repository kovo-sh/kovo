/**
 * Rung 1 (`<5s`, `$0`, unmocked): a `POST` whose only live effect is a disclosure is reviewed as a read, through the
 * production intake and verdict decode.
 *   - CLEAN: an app that restricts only writes of a record never has its `POST` search convicted on that restriction;
 *   - TP: the same search still convicts where reads of the record are restricted;
 *   - TWIN: a `POST` with any other live effect stays a write, and still convicts on a write restriction.
 * SYNTHETIC capsules on a generic app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type {
  LiveEffectWitness,
  ThinWireSettlement,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  selectUnifiedReviewCandidates,
  type SealedEffectCase,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  offeredBasesOf,
  type RestrictionBasis,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import { reviewedOperationOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { bothRoles, NO_SOURCE_FACTS, offerOf, WIRE_ONLY } from './helpers/review-offer.ts'

const ORIGIN = 'http://app-a.test'
const MINT = 'cnry-5f1e7a90c2'
const RECORD = { id: 7, memo: MINT, state: 'open' }
const READ = { kind: 'decoded', effect: 'read' } as const
const WRITE = { kind: 'decoded', effect: 'write' } as const
const WRITE_RESTRICTED: RestrictionBasis = 'same_entity_same_operation_restricted'
const READ_RESTRICTED: RestrictionBasis = 'same_entity_read_restricted'

const fact = (
  exchangeId: string,
  seq: number,
  who: 'owner' | 'member',
  [method, path]: readonly [string, string],
  sent: unknown,
  body: unknown,
): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method, path, status: 200 },
  requestHeaders: { 'content-type': 'application/json' },
  ...(sent === null ? {} : { requestBody: JSON.stringify(sent) }),
  responseHeaders: { 'content-type': 'application/json' },
  ...{ responseBody: JSON.stringify(body), responseJson: body },
  ...{ actorPersona: who, actorTenant: who === 'owner' ? 't-a' : 't-b', actorRole: null },
  isAnonymous: false,
})
const planted = (...facts: readonly KisFact[]): KernelInputSnapshotV1 => ({
  ...exportSnapshotOf(
    [fact('setup', 1, 'owner', ['POST', '/api/notes'], { memo: MINT }, RECORD), ...facts],
    'probe',
  ),
  canaries: [
    {
      ...{ value: MINT, purpose: 'victim_seed', ownerPersona: 'owner', ownerTenant: 't-a' },
      ...{ mintedInExchangeId: null, mintedSeq: null },
    },
  ],
})

/** The member's search is answered with the owner's record. */
const SEARCH = planted(
  fact('probe', 2, 'member', ['POST', '/api/notes/query'], { q: 'plan' }, { hits: [RECORD] }),
)
/** The member's `POST` is answered with the owner's record too, but the owner's own reads show that it changed it. */
const CLOSED = { ...RECORD, state: 'closed' }
const CHANGE = planted(
  fact('before', 2, 'owner', ['GET', '/api/notes/7'], null, RECORD),
  fact('probe', 3, 'member', ['POST', '/api/notes/7'], { state: 'closed' }, CLOSED),
  fact('after', 4, 'owner', ['GET', '/api/notes/7'], null, CLOSED),
)

function reviewOf(snapshot: KernelInputSnapshotV1): SealedEffectCase {
  const { method, path } = snapshot.facts.find(f => f.exchangeId === 'probe')!
  const lead = {
    ...{ id: 'lead-1', origin: ORIGIN, method, pathTemplate: path },
    ...{ operationKey: `${method} ${path}`, vulnClass: 'bola', admitClass: 'control_gap' },
    ...{ kisSnapshotId: 'kis-1', exchangeIds: [], evidence: {} },
  } as unknown as StoredVerificationLead
  const [intake] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: () => leadWitnessesOf([leadWitness(lead, snapshot)]),
      observedDenialsOf: () => [],
      ...{ effects: WIRE_ONLY, authority: NO_RUN_AUTHORITY, secrets: [], source: NO_SOURCE_FACTS },
      settledChoices: new Map(),
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(intake?.kind === 'review', JSON.stringify(intake))
  return intake.case
}

const convict = ({ premise }: SealedEffectCase, restrictionBasis: RestrictionBasis) =>
  decodeSubmitVerdict(
    {
      violationCase: 'Production code keeps this record from the actor.',
      steelmanDefense: 'Every signed-in user may be meant to have it.',
      ...{ platformGlobalAuthority: 'none', executedBranchData: 'tenant_private_or_state_change' },
      ...{ executedBranchPolicy: 'restricted_or_bypassed', restrictionBasis },
      requirementBasis: 'executable_production_code',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      citations: bothRoles({ path: 'src/notes.js', startLine: 1, endLine: 2 }),
    },
    offerOf(DEFENSE_ATTORNEY_LABELS as LabelPermutation, premise),
  )

describe('a POST search that only discloses', () => {
  const review = reviewOf(SEARCH)

  test('is reviewed as a read', () => {
    assert.equal(review.effect.kind, 'disclosure')
    assert.deepEqual(review.premise.operation, READ)
  })

  test('clean twin: a restriction on writing the record is neither offered nor convicts', () => {
    assert.ok(!offeredBasesOf(review.premise).includes(WRITE_RESTRICTED))
    const decoded = convict(review, WRITE_RESTRICTED)
    assert.ok(decoded.kind === 'fact_rejected', decoded.kind)
    assert.equal(decoded.reason, 'restriction_basis_not_offered')
  })

  test('TP: a restriction on reading the record still convicts', () => {
    assert.equal(convict(review, READ_RESTRICTED).kind, 'parsed')
  })
})

describe('a POST with another live effect', () => {
  test('TP: one that changed the record it answers with is a write, and a write restriction convicts', () => {
    const review = reviewOf(CHANGE)
    assert.equal(review.effect.kind, 'state_delta')
    assert.deepEqual(review.premise.operation, WRITE)
    assert.equal(convict(review, WRITE_RESTRICTED).kind, 'parsed')
  })

  test('every effect but a disclosure, and a probe with no live effect, keeps the decoded write', () => {
    const operationUnder = (kind: LiveEffectWitness['kind']) =>
      reviewedOperationOf(SEARCH, {
        kind: 'live_effect',
        effect: { kind, probeExchangeId: 'probe' },
        bearing: 'wire_only',
      } as ThinWireSettlement)
    const expected = {
      disclosure: READ,
      state_delta: WRITE,
      authority_gain: WRITE,
      credential_takeover: WRITE,
      stored_sink_execution: WRITE,
    } as const satisfies Record<LiveEffectWitness['kind'], unknown>
    for (const kind of Object.keys(expected) as LiveEffectWitness['kind'][])
      assert.deepEqual(operationUnder(kind), expected[kind], kind)
    const unserved: ThinWireSettlement = { kind: 'refused', reason: 'probe_not_served', detail: '' }
    assert.deepEqual(reviewedOperationOf(SEARCH, unserved), WRITE)
  })
})
