/**
 * Rung 1 (`<5s`, `$0`, unmocked): a `POST` whose only live effect is a disclosure is reviewed as a read, through the
 * production intake and verdict decode.
 *   - CLEAN: an app that restricts only writes of a record never has its `POST` search convicted on that restriction;
 *   - TP: the same search still convicts where reads of the record are restricted;
 *   - TWIN: a `POST` with any other live effect stays a write, and still convicts on a write restriction;
 *   - TWIN: so does a write that answers with the record it changed, where a DB sensor attests the change, and one whose
 *     disclosure only a later read or a delivery shows;
 *   - CLEAN: a request that says it writes, and shows only what it answered, attests no write: its data convicts as disclosed;
 *   - CLEAN: a persisted GraphQL operation never says that it writes, since nobody read its document.
 * SYNTHETIC capsules on a generic app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { SealedDbEffectFact } from '../src/server/core/ports/sealed-effect-witness.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type {
  LiveEffectWitness,
  SealedEffectSource,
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
import {
  bothRoles,
  NO_SOURCE_FACTS,
  offerOf,
  SENSOR_SAW_MUTATION,
  WIRE_ONLY,
} from './helpers/review-offer.ts'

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

function reviewOf(
  snapshot: KernelInputSnapshotV1,
  effects: SealedEffectSource = WIRE_ONLY,
): SealedEffectCase {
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
      ...{ effects, authority: NO_RUN_AUTHORITY, secrets: [], source: NO_SOURCE_FACTS },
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
        effect: {
          ...{ kind, probeExchangeId: 'probe' },
          ...(kind === 'disclosure' ? { carrier: { kind: 'decoded_leaves', leafCount: 1 } } : {}),
        },
        bearing: 'wire_only',
      } as ThinWireSettlement)
    const expected = {
      disclosure: READ,
      state_delta: WRITE,
      authority_gain: WRITE,
      credential_takeover: WRITE,
      minted_credential_reach: WRITE,
      stored_sink_execution: WRITE,
    } as const satisfies Record<LiveEffectWitness['kind'], unknown>
    for (const kind of Object.keys(expected) as LiveEffectWitness['kind'][])
      assert.deepEqual(operationUnder(kind), expected[kind], kind)
    const unserved: ThinWireSettlement = { kind: 'refused', reason: 'probe_not_served', detail: '' }
    assert.deepEqual(reviewedOperationOf(SEARCH, unserved), WRITE)
  })
})

describe('a write that answers with the record it changed, and no owner read beside it', () => {
  const echo = (method: string, path = '/api/notes/7', sent: unknown = { state: 'closed' }) =>
    planted(fact('probe', 2, 'member', [method, path], sent, CLOSED))
  const isWriteReview = (review: SealedEffectCase, name: string): void => {
    assert.deepEqual(review.premise.operation, WRITE, name)
    assert.ok(offeredBasesOf(review.premise).includes(WRITE_RESTRICTED), name)
    assert.equal(convict(review, WRITE_RESTRICTED).kind, 'parsed', name)
  }

  /** The request states a write, the host saw none: the record it served is the one thing a conviction can rest on. */
  const isUnattestedWrite = (review: SealedEffectCase, name: string): void => {
    assert.deepEqual(review.premise.operation, WRITE, name)
    assert.ok(!offeredBasesOf(review.premise).includes(WRITE_RESTRICTED), name)
    assert.equal(convict(review, WRITE_RESTRICTED).kind, 'fact_rejected', name)
    assert.equal(convict(review, READ_RESTRICTED).kind, 'parsed', name)
  }

  test('TP: a change the DB sensor attests is the effect, and a write restriction convicts', () => {
    for (const method of ['POST', 'PUT', 'PATCH']) {
      const review = reviewOf(echo(method), SENSOR_SAW_MUTATION)
      assert.equal(review.effect.kind, 'state_delta', method)
      isWriteReview(review, method)
    }
  })

  test('with no sensor, a request that itself says it writes backs the disclosure, never the write', () => {
    for (const method of ['PUT', 'PATCH']) {
      const review = reviewOf(echo(method))
      assert.equal(review.effect.kind, 'disclosure', method)
      isUnattestedWrite(review, method)
    }
    const query = 'mutation Close($id: ID!) { closeNote(id: $id) { id memo state } }'
    const mutation = echo('POST', '/graphql', { query, variables: { id: '7' } })
    isUnattestedWrite(reviewOf(mutation), 'graphql mutation')
  })

  test('clean twin: a sensor whose fact is intruded or a no-op leaves a POST search a read', () => {
    const custody = {
      plane: 'db_row',
      captureIntegrity: 'complete',
      attestationSha256: 'd'.repeat(64),
    } as const
    const sensed = (effectOf: (probeExchangeId: string) => SealedDbEffectFact) =>
      reviewOf(SEARCH, {
        runId: 'run',
        port: { kind: 'bound', effectForProbe: (_run, id) => effectOf(id) },
      })
    const noop = sensed(probeExchangeId => ({
      ...{ ...custody, probeExchangeId, kind: 'db_row_noop', custody: 'bracketed_clean' },
    }))
    const intruded = sensed(probeExchangeId => ({
      ...{ ...custody, probeExchangeId, kind: 'db_row_mutation', custody: 'window_intruded' },
      ...{ table: 'notes', rowKeyDigest: 'k', changedColumns: ['state'] },
    }))
    for (const review of [noop, intruded]) {
      assert.equal(review.effect.kind, 'disclosure')
      assert.deepEqual(review.premise.operation, READ)
      assert.equal(convict(review, WRITE_RESTRICTED).kind, 'fact_rejected')
    }
  })
})

describe('a GraphQL POST says that it writes only through a mutation document the host read', () => {
  const graphql = (sent: unknown) =>
    planted(fact('probe', 2, 'member', ['POST', '/graphql'], sent, { data: { notes: [RECORD] } }))
  const byId = (sha256Hash: string) => ({
    variables: { q: 'plan' },
    extensions: { persistedQuery: { version: 1, sha256Hash } },
  })
  const HASHED = byId('a'.repeat(64))
  const MUTATION = { query: 'mutation { closeNotes { id memo } }' }
  const UNREAD = {
    'sha256 id': HASHED,
    'text id': byId('notes-search-v1'),
    'ill-formed id': byId('notes-\ud800'),
    'named operation': { operationName: 'SearchNotes', variables: { q: 'plan' } },
    'batch of persisted operations': [HASHED, byId('notes-search-v1')],
    'persisted operation beside a query': [HASHED, { query: '{ notes { id memo } }' }],
    subscription: { query: 'subscription { notes { id memo } }' },
  }

  test('clean twin: one that only discloses is a read, and no write restriction convicts', () => {
    for (const [name, sent] of Object.entries(UNREAD)) {
      const review = reviewOf(graphql(sent))
      assert.equal(review.effect.kind, 'disclosure', name)
      assert.deepEqual(review.premise.operation, READ, name)
      assert.ok(!offeredBasesOf(review.premise).includes(WRITE_RESTRICTED), name)
      assert.equal(convict(review, WRITE_RESTRICTED).kind, 'fact_rejected', name)
      assert.equal(convict(review, READ_RESTRICTED).kind, 'parsed', name)
    }
  })

  test('TP: a change the DB sensor attests makes a persisted operation a write', () => {
    for (const [name, sent] of Object.entries(UNREAD)) {
      const review = reviewOf(graphql(sent), SENSOR_SAW_MUTATION)
      assert.equal(review.effect.kind, 'state_delta', name)
      assert.deepEqual(review.premise.operation, WRITE, name)
      assert.equal(convict(review, WRITE_RESTRICTED).kind, 'parsed', name)
    }
  })

  test('with no sensor, a mutation document states a write that only a disclosure answers: no write convicts', () => {
    for (const sent of [MUTATION, { ...HASHED, ...MUTATION }, [HASHED, MUTATION]]) {
      const review = reviewOf(graphql(sent))
      assert.equal(review.effect.kind, 'disclosure')
      assert.deepEqual(review.premise.operation, WRITE)
      assert.equal(convict(review, WRITE_RESTRICTED).kind, 'fact_rejected')
      assert.equal(convict(review, READ_RESTRICTED).kind, 'parsed')
    }
  })
})

describe('a POST whose disclosure rests on what it wrote', () => {
  const own = (id: string, seq: number, body: unknown) =>
    fact(id, seq, 'member', ['GET', '/api/my/notes'], null, body)
  const IMPORT = planted(
    own('before', 2, { notes: [] }),
    fact('probe', 3, 'member', ['POST', '/api/imports'], { file: 'f-1' }, { ok: true }),
    own('after', 4, { notes: [RECORD] }),
  )

  test('TP: an import the prober only later reads back is a write, and a write restriction convicts', () => {
    const review = reviewOf(IMPORT)
    assert.ok(review.effect.kind === 'disclosure')
    assert.equal(review.effect.carrier.kind, 'later_read_leaves')
    assert.deepEqual(review.premise.operation, WRITE)
    assert.equal(convict(review, WRITE_RESTRICTED).kind, 'parsed')
  })

  test('TP: data that left in a mail the probe caused is a write', () => {
    const settled: ThinWireSettlement = {
      ...{ kind: 'live_effect', bearing: 'wire_only' },
      effect: {
        ...{ kind: 'disclosure', probeExchangeId: 'probe' },
        bearing: { kind: 'principal', mint: 'counterparty' },
        carrier: {
          kind: 'sealed_delivery',
          delivery: {
            ...{ forkId: 'f', causeExchangeId: 'probe', plane: 'smtp', deliveryId: 'd-1' },
            ...{ contentSha256: 'a'.repeat(64), link: 'cause_only_address' },
          },
        },
      },
    }
    assert.deepEqual(reviewedOperationOf(SEARCH, settled), WRITE)
  })
})
