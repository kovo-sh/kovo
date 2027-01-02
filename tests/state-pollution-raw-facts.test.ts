/**
 * Rung-1 (<5s, $0, no network, SYNTHETIC generic app): what an earlier write of the run does to a Tier 2 lead.
 *
 *   TP     with no proven flip, a control write on a user record, a GraphQL upload and the actor's own token write never
 *          refuse the lead: the reviewer reads each raw exchange in the case file;
 *   TP     a read whose route merely spells a role or a group is no grant at all;
 *   CLEAN  a write across which the persona's same request was refused, then served, still refuses the lead at $0, and so do
 *          a run that cannot be read and a round whose own before / after reads another write spoiled.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  authorityFlipReader,
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  RUN_CAPSULE_UNREADABLE,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { priorExchangeBodiesOf } from '../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantReadingOf } from './helpers/earlier-grants.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
const [ACTOR, ADMIN, PEER] = ['member_b', 'admin_a', 'manager_c']
const JSON_TYPE = { 'content-type': 'application/json' }

const fact = (
  exchangeId: string,
  at: number,
  who: string,
  [method, path]: readonly [method: string, path: string],
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: at, origin: ORIGIN, method, path, status },
  ...{ sentOrder: at * 10, doneOrder: at * 10 + 1, stateUniverse: { kind: 'canonical' } },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
  ...over,
})
const sending = (body: unknown, answer: unknown): Partial<KisFact> => ({
  requestBody: JSON.stringify(body),
  responseBody: JSON.stringify(answer),
})

const PROBE = fact('p', 90, ACTOR, ['GET', DOC], 200, {
  responseBody: '{"id":7,"title":"Quarterly plan"}',
})
/** The actor is served a record a higher-ranked peer is refused, after `before`. */
function round(before: readonly KisFact[], reasonCode = 'effect_policy_open', cites = '') {
  const peer = fact('peer', 91, PEER, ['GET', DOC], 403, { responseBody: '{}' })
  const ranks = rankedAbove(peer, PROBE).map(f => ({ ...f, stateUniverse: PROBE.stateUniverse }))
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [...before, PROBE, peer, ...ranks],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], priorRunGrants: [] },
      transcript: [...before.map(f => f.exchangeId), 'p', 'peer'],
    },
    verdict: {
      ...{ confirmed: false, reasonCode, rejectedBy: reasonCode },
      reason: `${reasonCode}: ${cites}`,
    },
  } as unknown as KernelInputSnapshotV1
}

/** What the production intake decides on the one lead of `s`. */
function decide(s: KernelInputSnapshotV1, authority: RunAuthority = NO_RUN_AUTHORITY) {
  const lead = {
    ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
    ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'effect_policy_open', admitClass: 'premise_gap', kisSnapshotId: 'kis-0' },
  } as StoredVerificationLead
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, s, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  return entry
}
/** The codes that end the lead before any review. */
function refusalOf(s: KernelInputSnapshotV1, authority?: RunAuthority): readonly string[] {
  const entry = decide(s, authority)
  assert.ok(entry.kind === 'excluded' && entry.reason === 'state_pollution', entry.kind)
  return entry.pollution.map(p => p.code)
}

/** An admin raises the actor's role on its user record. */
const PROMOTE = fact(
  'promote',
  10,
  ADMIN,
  ['PATCH', '/api/users/2'],
  200,
  sending({ user: ACTOR, role: 'editor' }, { ok: true }),
)

describe('TP: an earlier write with no proven flip is a raw fact for the reviewer', () => {
  const UPLOAD = {
    query: 'mutation ($id: ID!) { shareThumbnail(docId: $id, visibility: "public") { id } }',
    variables: { id: '7' },
  }
  const writes: readonly (readonly [string, KisFact])[] = [
    ['a control write on a user record', PROMOTE],
    [
      'a GraphQL upload',
      fact(
        'upload',
        11,
        ADMIN,
        ['POST', '/graphql'],
        200,
        sending(UPLOAD, { data: { shareThumbnail: { id: 'th-41' } } }),
      ),
    ],
    [
      "the actor's own token write",
      fact(
        'token',
        12,
        ACTOR,
        ['POST', '/api/me/access-tokens'],
        201,
        sending({ name: 'ci', grants: ['docs:read'] }, { id: 31, name: 'ci' }),
      ),
    ],
  ]
  for (const [name, write] of writes)
    test(`${name}: nothing refuses the lead, and the case file holds the exchange verbatim`, () => {
      assert.ok(isGrantOnWire(write), 'the kernel reads the write as a grant')
      const s = round([write])
      const { refused, shown } = grantReadingOf(s)
      assert.equal(refused, null)
      assert.deepEqual(shown?.exchangeIds, [write.exchangeId])

      const entry = decide(s)
      assert.ok(entry.kind === 'review', JSON.stringify(entry))
      assert.deepEqual(entry.suspectedGrantIds, [write.exchangeId])
      const { doc } = entry.case
      const [step] = doc.suspectedGrants
      assert.ok(projectDefenseCaseFile(doc).includes(`none provably after the probe): ${step}\n`))
      const row = doc.exchanges.find(x => `x${x.step}` === step)
      assert.deepEqual(row?.request, { kind: 'full', text: write.requestBody })
      assert.deepEqual(row?.response, { kind: 'full', text: write.responseBody })
      const text = projectDefenseCaseFile(doc) + JSON.stringify(priorExchangeBodiesOf(doc))
      assert.ok(text.includes(write.path), write.path)
    })

  test('beside one another, every one of them is shown', () => {
    const entry = decide(round(writes.map(([, write]) => write)))
    assert.ok(entry.kind === 'review', JSON.stringify(entry))
    assert.deepEqual(entry.suspectedGrantIds, ['promote', 'upload', 'token'])
  })

  test('a change the kernel itself cites is shown by its exchange', () => {
    for (const code of ['intervening_share_or_grant', 'prior_run_grant_veto']) {
      const entry = decide(round([PROMOTE], code, 'promote'))
      assert.ok(entry.kind === 'review', `${code}: ${JSON.stringify(entry)}`)
      assert.deepEqual(entry.suspectedGrantIds, ['promote'], code)
    }
  })
})

test('TP: a read whose route merely spells a role, a group or a grant is no grant', () => {
  for (const path of [
    '/api/v1/roles/3/permissions',
    '/api/groups/3/members/42',
    '/api/permissions/summary',
    '/access/create',
    '/members/add',
  ])
    for (const who of [ACTOR, ADMIN]) {
      const read = fact('g', 10, who, ['GET', path], 200, { responseBody: '{"total":3}' })
      const entry = decide(round([read]))
      assert.ok(entry.kind === 'review', `${who} ${path}`)
      assert.deepEqual(entry.suspectedGrantIds, [], `${who} ${path}`)
    }
})

describe('CLEAN: what the host proves still refuses the lead at $0', () => {
  const refused = fact('r', 5, ACTOR, ['GET', DOC], 403, { responseBody: '{}' })
  const rowOf = (f: KisFact) => ({
    ...{ id: f.exchangeId, origin: ORIGIN, method: f.method, pathAndQuery: f.path },
    ...{ personaHandle: f.actorPersona, status: f.status, forkId: CANONICAL_UNIVERSE },
  })
  const runOf = (facts: readonly KisFact[]): RunAuthority => ({
    ...NO_RUN_AUTHORITY,
    flips: authorityFlipReader(wireSummariesOf(facts.map(rowOf))),
  })

  test('a persona refused before a role write and served after it, on the record of the run', () => {
    const run = runOf([refused, PROMOTE, PROBE])
    // The capsule holds the write or nothing of it: the run alone proves the flip.
    for (const before of [[PROMOTE], []])
      assert.deepEqual(refusalOf(round(before), run), [PERSONA_AUTHORITY_CHANGED])
    const served = { ...refused, status: 200 }
    assert.equal(decide(round([PROMOTE]), runOf([served, PROMOTE, PROBE])).kind, 'review', 'TP')
  })

  test('the same flip, whole in the capsule, with no run recorded around it', () => {
    assert.deepEqual(refusalOf(round([refused, PROMOTE])), [PERSONA_AUTHORITY_CHANGED])
    const others: readonly (readonly [string, KisFact])[] = [
      ['somebody else was refused', { ...refused, actorPersona: 'viewer_z' }],
      ['another record was refused', { ...refused, path: '/api/docs/8' }],
      ['refused after the write', { ...refused, seq: 11, sentOrder: 110, doneOrder: 111 }],
      ['a server failure', { ...refused, status: 500 }],
      [
        'refused on another fork',
        { ...refused, stateUniverse: { kind: 'fork', forkId: 'fork-a' } },
      ],
    ]
    for (const [name, other] of others)
      assert.equal(decide(round([other, PROMOTE])).kind, 'review', `TP: ${name}`)
  })

  test('a run that cannot be read, whatever else it shows', () => {
    for (const before of [[], [PROMOTE]])
      assert.deepEqual(refusalOf(round(before, RUN_CAPSULE_UNREADABLE)), [RUN_CAPSULE_UNREADABLE])
  })

  test("a write between the round's own before and after reads", () => {
    const code = 'intervening_mutation'
    const rename = fact('w', 20, ADMIN, ['PATCH', DOC], 200, sending({ title: 'x' }, { ok: true }))
    assert.deepEqual(refusalOf(round([rename], code, 'w')), [code])
  })
})
