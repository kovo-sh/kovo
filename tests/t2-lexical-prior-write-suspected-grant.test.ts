/**
 * Rung-1 (<5s, $0, no network): the kernel's run-wide scan cites any earlier write whose words read as a grant
 * (`{"discoveryType":"local"}`). Tier 1 stays rejected; Tier 2 decides what the write is worth.
 *
 *   TP     a cited write no recorded fact ties to the probe is shown to the reviewer raw, and the lead is argued;
 *   CLEAN  a cited write tied to the object, the actor or a value the actor presented, an authority flip, a tied grant the
 *          kernel did not cite, an attested epoch and a `grant_window` exchange keep the lead out of review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  statePollutionOf,
  type RunAuthority,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type ReviewIntake,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { shownEventsOf, withProvenFlip } from './helpers/earlier-grants.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const ITEM = '/api/items/n2048'
const ACTOR = 'principal_b'
const CITED = 'intervening_share_or_grant'
const LIVE: StateUniverse = { kind: 'canonical' }
const JSON_TYPE = { 'content-type': 'application/json' }

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status, stateUniverse: LIVE },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})
/** The owner's earlier write `w`. */
const write = (
  path: string,
  body: unknown,
  { method = 'PATCH', ...over }: Partial<KisFact> = {},
): KisFact =>
  fact('w', 'owner_a', method, path, 200, {
    ...{ requestHeaders: JSON_TYPE, requestBody: JSON.stringify(body) },
    ...{ responseHeaders: JSON_TYPE, responseBody: '{"ok":true}' },
    ...over,
  })

interface Round {
  readonly code?: string
  /** Other run-wide exchanges the verdict does not cite. */
  readonly beside?: readonly KisFact[]
  readonly probed?: Partial<KisFact>
  readonly capsule?: Partial<KernelInputSnapshotV1>
}

/** The actor is served a record a higher-ranked peer is refused; the kernel rejected the round over the earlier `w`. */
function round(w: KisFact, { code = CITED, beside = [], probed, capsule }: Round = {}) {
  const probe = fact('p', ACTOR, 'GET', ITEM, 200, {
    ...{ responseHeaders: JSON_TYPE, responseBody: '{"id":"n2048","title":"Plan"}' },
    ...probed,
  })
  const peer = fact('peer', 'principal_c', 'GET', probe.path, 403)
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: LIVE }))
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [w, ...beside, probe, peer, ...ranks],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], transcript: ['p', 'peer'] },
      priorRunGrants: [w, ...beside].map(f => f.exchangeId),
    },
    verdict: {
      ...{ confirmed: false, reasonCode: code, rejectedBy: code },
      reason: `${code}: run-wide grant w`,
    },
    ...capsule,
  } as KernelInputSnapshotV1
}

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/items/{id}' },
  ...{ operationKey: 'GET /api/items/:id', vulnClass: 'intra_tenant_rbac' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  kisSnapshotId: 'kis-0',
} as StoredVerificationLead

function decide(s: KernelInputSnapshotV1, authority: RunAuthority = NO_RUN_AUTHORITY) {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, s, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  return entry
}
const outcomeOf = (entry: ReviewIntake): string =>
  entry.kind === 'excluded' ? entry.reason : entry.kind

const CONFIG_WRITES: readonly (readonly [path: string, body: unknown])[] = [
  ['/api/settings', { discoveryType: 'local' }],
  ['/api/saved-filters', { searchText: 'foo' }],
  ['/api/catalog/pricing', { listedPrice: 9 }],
  ['/api/catalog/import', { publisherId: '1' }],
]

describe('TP: a cited write that only its words make a grant is shown, not dropped', () => {
  for (const [path, body] of CONFIG_WRITES)
    test(`${path} ${JSON.stringify(body)}`, () => {
      const w = write(path, body)
      assert.ok(isGrantOnWire(w), 'the kernel reads the write as a grant')
      const s = round(w)
      const entry = decide(s)
      assert.ok(entry.kind === 'review', JSON.stringify(entry))
      assert.deepEqual(entry.suspectedGrantIds, ['w'])
      const { doc } = entry.case
      const [shown] = doc.timeline.filter(t => doc.suspectedGrants.includes(t.exchangeId))
      assert.equal(shown?.path, path)
      const row = doc.exchanges.find(x => x.slot === 'prior')
      assert.deepEqual(row?.request, { kind: 'full', text: JSON.stringify(body) })

      const told: SuspectedGrantFact[] = []
      const onSuspected = (g: SuspectedGrantFact): void => void told.push(g)
      const shownTo = { kind: 'shown_to_reviewer', onSuspected } as const
      assert.equal(statePollutionOf(s, { ...NO_RUN_AUTHORITY, windowGrants: shownTo }), null)
      assert.deepEqual(told, [{ code: CITED, forkScope: [], exchangeIds: ['w'] }])
      assert.deepEqual(shownEventsOf(s, told[0]!), [`PATCH ${path} -> 200`])
    })
})

describe('what names the actor or the record is shown as well', () => {
  const CONFIG = write('/api/settings', { discoveryType: 'local' })
  const token = 'zq81-Kd93x'
  const invite = write('/api/invites', { audience: 'link' }, { method: 'POST' })
  const handed = { ...invite, responseBody: JSON.stringify({ token }) }
  const slug = { path: '/api/items/road-map' }
  const identities = (persona: string) => ({
    runGrantCustody: {
      personaIdentities: [{ persona, kind: 'attested', identities: ['user-9'] }],
    } as unknown as NonNullable<KernelInputSnapshotV1['runGrantCustody']>,
  })
  const member = write('/api/groups/3/members', { member: 'user-9' }, { method: 'POST' })
  const redeemed = fact('r', ACTOR, 'POST', `/api/join/${token}`, 200)
  const refused = fact('d', ACTOR, 'GET', ITEM, 403)

  const cases: readonly (readonly [string, KernelInputSnapshotV1])[] = [
    ['opens the probed record', round(write(ITEM, { publish_to: 'everyone' }))],
    ['names the probed record', round(write('/api/publish', { itemId: 'n2048', to: 'everyone' }))],
    [
      'opens the probed record, named by a slug',
      round(write(slug.path, { publish_to: 'everyone' }), { probed: slug }),
    ],
    [
      'opens what holds the probed record',
      round(write('/api/spaces/road-map', { visibility: 'public' }), {
        probed: { path: '/api/spaces/road-map/items/n2048' },
      }),
    ],
    [
      'answered with the probed record',
      round(write('/api/publish', { to: 'everyone' }, { responseBody: '{"item":"n2048"}' })),
    ],
    ['shares it on another path', round(write('/api/share/n2048', {}, { method: 'POST' }))],
    ['names the actor', round(write('/api/settings', { share_with: ACTOR }))],
    ['names an attested identity of the actor', round(member, { capsule: identities(ACTOR) })],
    ['sent by the actor', round({ ...CONFIG, actorPersona: ACTOR })],
    ['sent by nobody recorded', round({ ...CONFIG, actorPersona: null })],
    ['flagged by the host', round({ ...CONFIG, isShareOrGrantMutation: true })],
    ['handed the probe a token', round(handed, { probed: { requestHeaders: { 'x-key': token } } })],
    ['handed the actor a token it redeemed', round(handed, { beside: [redeemed] })],
    [
      'a tied share the kernel did not cite',
      round(CONFIG, { beside: [{ ...write(ITEM, { publish_to: 'everyone' }), exchangeId: 'w2' }] }),
    ],
    [
      'an invite the actor redeemed, which the kernel did not cite',
      round(CONFIG, { beside: [{ ...handed, exchangeId: 'w2' }, redeemed] }),
    ],
  ]
  for (const [name, s] of cases)
    test(name, () => {
      const entry = decide(s)
      assert.ok(entry.kind === 'review', outcomeOf(entry))
      const shown = s.facts.filter(f => f.exchangeId.startsWith('w')).map(f => f.exchangeId)
      assert.deepEqual(
        entry.suspectedGrantIds.filter(id => id !== 'r').toSorted(),
        shown.toSorted(),
      )
    })

  test('CLEAN: the actor was refused the record, then served it across the write', () => {
    const s = withProvenFlip(round(CONFIG), 'w')
    assert.equal(outcomeOf(decide(s)), 'state_pollution')
    const unplaced = round(CONFIG, { beside: [refused] })
    assert.equal(outcomeOf(decide(unplaced)), 'review', 'at no provable time it is shown')
  })

  test('the same writes about something else', () => {
    for (const s of [
      round(write('/api/items/n4096', { publish_to: 'everyone' })),
      round(member, { capsule: identities('viewer_z') }),
      round(handed),
      round(CONFIG, {
        beside: [{ ...write('/api/theme', { audience: 'all' }), exchangeId: 'w2' }],
      }),
    ])
      assert.equal(outcomeOf(decide(s)), 'review')
  })

  test('an attested epoch, a grant-window exchange and any other authority code that cites it', () => {
    for (const code of [
      ...['prior_run_grant_veto', 'intervening_role_mutation', 'causal_intervening_grant'],
      ...['grant_window_write', 'grant_window_token_relay', 'grant_window_single_use_redemption'],
    ]) {
      const entry = decide(round(CONFIG, { code }))
      assert.ok(entry.kind === 'review', `${code}: ${outcomeOf(entry)}`)
      assert.deepEqual(entry.suspectedGrantIds, ['w'], code)
    }
    const both = { ...round(CONFIG), failedStage: 'grant_window_token_relay' }
    assert.equal(outcomeOf(decide(both)), 'review')
  })

  test('CLEAN: a code that cites no exchange leaves nothing to show', () => {
    const s = round(CONFIG)
    const uncited = { ...s, verdict: { ...s.verdict, reason: `${CITED}: a grant` } }
    assert.equal(outcomeOf(decide(uncited)), 'state_pollution')
  })

  test('an authority flip beside the untied write', () => {
    const event = `GET ${ITEM} answered one persona 403, then 200, across a served write`
    const flip = {
      ...{ persona: ACTOR, origin: ORIGIN, forkId: 'canonical', path: ITEM, event },
      ...{ target: { objectKey: null, document: null, calls: [] }, reach: 'exact_target' },
    } as unknown as Extract<ReturnType<RunAuthority['flips']>, { kind: 'flipped' }>['flip']
    const entry = decide(round(CONFIG), {
      ...NO_RUN_AUTHORITY,
      flips: () => ({ kind: 'flipped', flip, causedBy: ['w'] }),
    })
    assert.ok(entry.kind === 'excluded' && entry.reason === 'state_pollution', outcomeOf(entry))
    assert.deepEqual(
      entry.pollution.map(p => p.code),
      [PERSONA_AUTHORITY_CHANGED],
    )
  })
})
