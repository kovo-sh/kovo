/**
 * Rung-1 (<5s, $0, no network): a round whose policy the wire left open names no pollution code, so the capsule's own grant
 * scan (`SEALED_GRANT_BEFORE_PROBE`) decides which earlier writes are shown. The app sends the id of one namespace on every
 * request, and that id alone ties no write to the probed read.
 *
 *   TP     a write on another resource that shares only the namespace id is shown to the reviewer raw;
 *          so is one that names the actor or the probed record, opens the probed path or hands the actor a value;
 *   CLEAN  one across which the actor's authority provably flipped keeps the lead out of review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type RunAuthority,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type ReviewIntake,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { probeReachOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantReadingOf, withProvenFlip } from './helpers/earlier-grants.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const NS = '3f2b8c1e-5d47-4a90-9c16-7be0d2a4f815'
const READ = `/resource-b?namespaceId=${NS}`
const ACTOR = 'principal_b'
const OPEN = 'effect_policy_open'
const JSON_TYPE = { 'content-type': 'application/json' }
const LOCAL = { discovery: { discoveryType: 'local' } }

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status },
  ...{ stateUniverse: { kind: 'canonical' }, actorPersona: who },
  ...{ actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})
/** The owner's earlier write `w`. */
const write = (path: string, body: unknown, over: Partial<KisFact> = {}): KisFact =>
  fact('w', 'owner_a', 'POST', path, 200, {
    ...{ requestHeaders: JSON_TYPE, requestBody: JSON.stringify(body) },
    ...{ responseHeaders: JSON_TYPE, responseBody: '{"ok":true}' },
    ...over,
  })

interface Round {
  readonly code?: string
  readonly beside?: readonly KisFact[]
  readonly probed?: Partial<KisFact>
}

/** The actor is served what a higher-ranked peer is refused, some time after `w`. */
function round(w: KisFact, { code = OPEN, beside = [], probed }: Round = {}) {
  const probe = fact('p', ACTOR, 'GET', READ, 200, {
    ...{ responseHeaders: JSON_TYPE, responseBody: '{"rows":[{"id":"r-1","title":"Plan"}]}' },
    ...probed,
  })
  const peer = fact('peer', 'principal_c', 'GET', probe.path, 403)
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [w, ...beside, probe, peer, ...rankedAbove(peer, probe)],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], transcript: ['p', 'peer'] },
      priorRunGrants: [w, ...beside].map(f => f.exchangeId),
    },
    verdict: {
      ...{ confirmed: false, reasonCode: code, rejectedBy: code },
      reason: code === OPEN ? OPEN : `${code}: run-wide grant w`,
    },
  } as unknown as KernelInputSnapshotV1
}

function decide(s: KernelInputSnapshotV1, authority: RunAuthority = NO_RUN_AUTHORITY) {
  const probe = s.facts.find(f => f.exchangeId === 'p')!
  const pathTemplate = probe.path.split('?', 1)[0]!
  const lead = {
    ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate },
    ...{ operationKey: `GET ${pathTemplate}`, vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
    kisSnapshotId: 'kis-0',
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
const outcomeOf = (entry: ReviewIntake): string =>
  entry.kind === 'excluded' ? entry.reason : entry.kind

const SCOPED = write('/resource-a/add', { namespaceId: NS, ...LOCAL })

describe('TP: a write that shares only the namespace id is shown, not dropped', () => {
  test('the open round: the write is told as a suspected grant and its raw exchange reaches the reviewer', () => {
    assert.ok(isGrantOnWire(SCOPED), 'the kernel reads the write as a grant')
    const s = round(SCOPED)
    const reach = probeReachOf(
      s,
      s.facts.find(f => f.exchangeId === 'p')!,
    )
    assert.deepEqual(
      [reach.actor(SCOPED), reach.object(SCOPED), reach.onlyScope(SCOPED)],
      [false, true, true],
    )

    const told: SuspectedGrantFact[] = []
    const onSuspected = (g: SuspectedGrantFact): void => void told.push(g)
    const shownTo = { kind: 'shown_to_reviewer', onSuspected } as const
    assert.equal(statePollutionOf(s, { ...NO_RUN_AUTHORITY, windowGrants: shownTo }), null)
    assert.deepEqual(
      told.map(g => [g.code, g.exchangeIds]),
      [[SEALED_GRANT_BEFORE_PROBE, ['w']]],
    )

    const entry = decide(s)
    assert.ok(entry.kind === 'review', JSON.stringify(entry))
    assert.deepEqual(entry.suspectedGrantIds, ['w'])
    const { doc } = entry.case
    const [shown] = doc.timeline.filter(t => doc.suspectedGrants.includes(t.exchangeId))
    assert.equal(shown?.path, '/resource-a/add')
  })

  const scopedRow = JSON.stringify({ rows: [{ id: 'r-1', namespaceId: NS }] })
  const others: readonly (readonly [string, KernelInputSnapshotV1])[] = [
    ['the kernel cited the write', round(SCOPED, { code: 'intervening_share_or_grant' })],
    ['the write echoes the namespace', round({ ...SCOPED, responseBody: scopedRow })],
    ['each row states its namespace', round(SCOPED, { probed: { responseBody: scopedRow } })],
    [
      'both paths open with the same words',
      round(write('/api/v1/resource-a/add', { namespaceId: NS, ...LOCAL }), {
        probed: { path: `/api/v1${READ}` },
      }),
    ],
    [
      'a small namespace number',
      round(write('/resource-a/add', { namespace_id: 7, ...LOCAL }), {
        probed: { path: '/resource-b?namespace_id=7' },
      }),
    ],
    ['two such writes', round(SCOPED, { beside: [{ ...SCOPED, exchangeId: 'w2' }] })],
  ]
  for (const [name, s] of others) test(name, () => assert.equal(outcomeOf(decide(s)), 'review'))
})

describe('what names the actor or the record is shown as well', () => {
  const token = 'zq81-Kd93x'
  const body = { namespaceId: NS, ...LOCAL }
  const record = { probed: { path: '/records/rec-42', responseBody: '{"title":"Plan"}' } }
  const redeemed = fact('r', ACTOR, 'POST', `/join/${token}`, 200)
  const handed = { ...SCOPED, responseBody: JSON.stringify({ token }) }
  const cases: readonly (readonly [string, KernelInputSnapshotV1])[] = [
    ['names the actor', round(write('/resource-a/add', { ...body, member: ACTOR }))],
    ['shares the probed record', round(write('/shares', { recordId: 'rec-42' }), record)],
    [
      'opens the probed record from another path',
      round(write('/settings', { recordId: 'rec-42', visibility: 'public' }), record),
    ],
    [
      'opens a record the probe names in its query',
      round(write('/settings', { recordId: 'rec-42', visibility: 'public' }), {
        probed: { path: '/records?recordId=rec-42' },
      }),
    ],
    [
      'the answer states the shared id as its own',
      round(write('/settings', { docId: NS, visibility: 'public' }), {
        probed: { path: `/export?docId=${NS}`, responseBody: JSON.stringify({ id: NS }) },
      }),
    ],
    ['on the probed path', round(write('/resource-b', body))],
    ['beneath the probed path', round(write('/resource-b/settings', body))],
    [
      'on a record of the probed collection',
      round(write('/resource-b/r-1/publish', body), {
        probed: { path: `/resource-b/search?namespaceId=${NS}` },
        beside: [fact('g', 'owner_a', 'GET', '/resource-b/42', 200)],
      }),
    ],
    ['shares the whole namespace by its route', round(write('/shares', body))],
    ['flagged by the host', round({ ...SCOPED, isShareOrGrantMutation: true })],
    ['sent by the actor', round({ ...SCOPED, actorPersona: ACTOR })],
    ['handed the actor a token it redeemed', round(handed, { beside: [redeemed] })],
    [
      'a tied write beside it',
      round(SCOPED, { beside: [{ ...write('/resource-b', body), exchangeId: 'w2' }] }),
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

  test('a write beside an answer that was cut is shown, though the cut answer witnesses nothing', () => {
    const s = round(SCOPED, {
      probed: { responseHeaders: { ...JSON_TYPE, [BROKER_CUT_MARK_HEADER]: 'true' } },
    })
    assert.deepEqual(grantReadingOf(s).shown?.exchangeIds, ['w'])
    assert.equal(outcomeOf(decide(s)), 'unwitnessed_source_only')
  })

  test('CLEAN: the actor was refused the read, then served it across the write', () => {
    assert.equal(outcomeOf(decide(withProvenFlip(round(SCOPED), 'w'))), 'state_pollution')
  })

  test('a grant-window exchange the kernel cites', () => {
    for (const code of ['grant_window_write', 'grant_window_token_relay'])
      assert.equal(outcomeOf(decide(round(SCOPED, { code }))), 'review', code)
  })

  test('an authority flip across the write', () => {
    const event = `GET ${READ} answered one persona 403, then 200, across a served write`
    const flip = {
      ...{ persona: ACTOR, origin: ORIGIN, forkId: 'canonical', path: READ, event },
      ...{ target: { objectKey: null, document: null, calls: [] }, reach: 'exact_target' },
    } as unknown as Extract<ReturnType<RunAuthority['flips']>, { kind: 'flipped' }>['flip']
    const entry = decide(round(SCOPED), {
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
