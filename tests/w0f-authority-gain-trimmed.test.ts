import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { sealedAcquittalKeyOf } from '../src/server/verify/policy-corroboration/acquittal-cache.ts'
import { authorityRecordOf } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { withAuthorityGain } from '../src/server/verify/policy-corroboration/effect-upgrade.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-text.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  settleWitnessEffect,
  thinWireEffectOf,
  type ObtainedSettlement,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { cite, close, liveBinder, modelServer } from './helpers/post-loop-close.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const HEADERS = { 'content-type': 'application/json' }
const WRITE = '/api/groups/7/entries'
const READ = '/api/groups/7/items'
const VALUE = 'entry-ref-47fcde82b4'
type Hit = RecordedHit & { readonly id: string; readonly forkId: string }

const hit = (
  id: string,
  who: string | null,
  method: string,
  path: string,
  status: number,
  response: unknown,
  request?: unknown,
): Hit => ({
  id,
  who,
  method,
  path,
  status,
  forkId: 'fork-a',
  response: JSON.stringify(response),
  ...(request === undefined ? {} : { request: JSON.stringify(request) }),
})

// Recorded responses on a single fork. The admin's readback witnesses the write independently of
// the member's read, which shows the change in access.
const ISSUE = hit('value-source', 'admin', 'GET', '/api/reference', 200, { ref: VALUE })
const BEFORE = hit('before', 'member', 'GET', READ, 403, { error: 'members only' })
const PROBE = hit('write', 'member', 'POST', WRITE, 201, {}, { ref: VALUE })
const AFTER = hit('after', 'member', 'GET', READ, 200, { items: ['one'] })
const SUPERIOR = hit('other-principal', 'admin', 'GET', READ, 200, { items: ['one'] })
const ANON = hit('anonymous', null, 'GET', READ, 403, { error: 'sign in' })
const DELTA_BEFORE = hit('delta-before', 'admin', 'GET', WRITE, 200, { ref: 'older-ref' })
const DELTA_AFTER = hit('delta-after', 'admin', 'GET', WRITE, 200, { ref: VALUE })
const ROUND = [ISSUE, SUPERIOR, ANON, BEFORE, DELTA_BEFORE, PROBE, DELTA_AFTER, AFTER]
const BARE = [ISSUE, SUPERIOR, ANON, BEFORE, PROBE, AFTER]

function capsuleOf(
  hits: readonly Hit[],
  {
    probe = PROBE.id,
    before = BEFORE.id,
    after = AFTER.id,
  }: {
    readonly probe?: string
    readonly before?: string
    readonly after?: string
  } = {},
): KernelInputSnapshotV1 {
  const facts = hits.map((h, i): KisFact => ({
    ...{
      exchangeId: h.id,
      seq: i,
      origin: ORIGIN,
      method: h.method,
      path: h.path,
      status: h.status,
    },
    ...{ sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 },
    ...{ requestHeaders: HEADERS, responseHeaders: HEADERS, responseBody: h.response },
    ...(h.request === undefined ? {} : { requestBody: h.request }),
    ...{
      actorPersona: h.who,
      actorTenant: h.who === null ? null : 'group-a',
      isAnonymous: h.who === null,
    },
    stateUniverse: { kind: 'fork', forkId: h.forkId },
  }))
  return {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_witness_role', failedStage: null },
    facts,
    personas: ['member', 'admin'].map(handle => ({ handle, tenantRef: 'group-a', role: null })),
    claims: {
      probe,
      before,
      after,
      anonControls: [],
      controls: [],
      transcript: hits.map(h => h.id),
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

const authorityOf = (hits: readonly Hit[]) => {
  const record = authorityRecordOf(
    wireSummariesOf(
      hits.map(h => ({
        ...{ id: h.id, origin: ORIGIN, method: h.method, pathAndQuery: h.path },
        ...{ personaHandle: h.who, status: h.status, forkId: h.forkId },
        ...{ requestHeaders: HEADERS, requestBody: h.request },
        ...{ responseHeaders: HEADERS, responseBody: h.response },
      })),
    ),
  )
  return { ...NO_RUN_AUTHORITY, record: () => record }
}

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'POST', pathTemplate: '/api/groups/{id}/entries' },
  ...{ operationKey: 'POST /api/groups/:id/entries', vulnClass: 'bfla' },
  ...{ admitClass: 'control_gap', kisSnapshotId: 'kis-1', exchangeIds: [], evidence: {} },
} as unknown as StoredVerificationLead

const reviewOf = (snapshot: KernelInputSnapshotV1, hits: readonly Hit[]) =>
  selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: () => leadWitnessesOf([leadWitness(LEAD, snapshot, 'kis-1')]),
      observedDenialsOf: () => [],
      ...{ effects: WIRE_ONLY, authority: authorityOf(hits), secrets: [], source: NO_SOURCE_FACTS },
      settledChoices: new Map(),
    },
    hostDrawOf({ kind: 'seeded', seed: 3 }),
  )[0]

test('an already admitted same-fork delta projects the gain and the value source separately', () => {
  // Leave the source as a run-wide exchange rather than a claim-referenced one.
  const original = capsuleOf(ROUND)
  const snapshot = {
    ...original,
    claims: {
      ...original.claims,
      transcript: original.claims.transcript?.filter(id => id !== ISSUE.id) ?? [],
      priorRunGrants: [ISSUE.id],
    },
  }
  const onWire = thinWireEffectOf(snapshot, WIRE_ONLY)
  assert.ok(onWire.kind === 'live_effect' && onWire.effect.kind === 'state_delta')
  const review = reviewOf(snapshot, ROUND)
  assert.ok(review?.kind === 'review')
  assert.equal(review.case.effect.kind, 'authority_gain')
  assert.equal(review.case.bearing, onWire.bearing)
  assert.equal(review.case.premise.effectPlane, 'state')
  assert.equal(review.case.premise.acquittalObligation, 'privilege_ceiling')
  const { doc } = review.case
  assert.ok(doc.authorityGain !== 'none' && doc.authorityGain.change === 'read_opened')
  assert.deepEqual(doc.authorityGain.before, { exchangeId: 'x4', status: 403 })
  assert.deepEqual(doc.authorityGain.after, { exchangeId: 'x8', status: 200 })
  assert.deepEqual(doc.authorityGain.otherPrincipal, { exchangeId: 'x2', status: 200 })
  assert.deepEqual(doc.authorityGain.anonymous, { exchangeId: 'x3', status: 403 })
  assert.deepEqual(doc.presentedValueSources, ['x1'])
  assert.deepEqual(doc.suspectedGrants, [])
  assert.deepEqual(review.suspectedGrantIds, [])
  const text = projectDefenseCaseFile(doc)
  assert.match(text, /authority gain \(host-recorded\).*x4.*x8/)
  assert.match(text, /possible sources of values the probe presented \(host-recorded\): x1/)
  assert.doesNotMatch(text, /state changes that may be active grants/)
  assert.deepEqual(spanClaimProbeOf(doc)?.authorityGain, doc.authorityGain)

  const missingControls = reviewOf(
    capsuleOf(ROUND.filter(h => h !== SUPERIOR && h !== ANON)),
    ROUND,
  )
  assert.ok(missingControls?.kind === 'review')
  const fromRecord = missingControls.case.doc.authorityGain
  assert.ok(fromRecord !== 'none' && fromRecord.change === 'read_opened')
  assert.equal(fromRecord.otherPrincipal, 'not_shown')
  assert.equal(fromRecord.anonymous, 'not_shown')

  const ordinary = reviewOf(
    snapshot,
    ROUND.filter(h => h !== ANON),
  )
  assert.ok(ordinary?.kind === 'review')
  assert.equal(ordinary.case.effect.kind, 'state_delta')
  assert.equal(ordinary.case.premise.acquittalObligation, 'operation_grant')
  assert.deepEqual(ordinary.case.doc.presentedValueSources, ['x1'])
  assert.notEqual(sealedAcquittalKeyOf('head', review), sealedAcquittalKeyOf('head', ordinary))
})

test('a served-only write can prove authority gain without a database bracket or readback delta', () => {
  const snapshot = capsuleOf(BARE)
  const served = thinWireEffectOf(snapshot, WIRE_ONLY)
  assert.ok(served.kind === 'source_only' && served.witness.kind === 'served_only')

  const { wire, pollution } = settleWitnessEffect(snapshot, WIRE_ONLY, authorityOf(BARE))
  assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'authority_gain')
  assert.equal(wire.effect.probeExchangeId, PROBE.id)
  assert.equal(wire.bearing, served.bearing)
  assert.equal(pollution, null)
})

test('partial and cross-fork gain cannot upgrade a delta, and lower admissions still stand', () => {
  const snapshot = capsuleOf(ROUND)
  const base = thinWireEffectOf(snapshot, WIRE_ONLY)
  assert.ok(base.kind === 'live_effect' && base.effect.kind === 'state_delta')
  for (const hits of [
    ROUND.filter(h => h !== SUPERIOR),
    ROUND.map(h => (h === AFTER ? { ...h, forkId: 'fork-b' } : h)),
    ROUND.map(h => ({ ...h, forkId: 'fork-b' })),
  ]) {
    assert.deepEqual(settleWitnessEffect(snapshot, WIRE_ONLY, authorityOf(hits)).wire, base)
  }

  const bare = capsuleOf(BARE)
  const sensorGain = settleWitnessEffect(bare, SENSOR_SAW_MUTATION, authorityOf(BARE)).wire
  assert.ok(sensorGain.kind === 'live_effect' && sensorGain.effect.kind === 'authority_gain')
  assert.equal(sensorGain.bearing, 'upgraded')

  const competing = hit('another-write', 'admin', 'POST', '/api/job', 201, {})
  const contested = settleWitnessEffect(
    bare,
    WIRE_ONLY,
    authorityOf([...BARE.slice(0, -1), competing, AFTER]),
  )
  assert.equal(contested.pollutes, 'own_gain')
  assert.ok(
    contested.wire.kind === 'refused' && contested.wire.reason === 'intervening_state_pollution',
  )
  assert.deepEqual(contested.pollution?.causes, { kind: 'exchanges', ids: [competing.id] })

  const refused = capsuleOf(ROUND.map(h => (h === PROBE ? { ...h, status: 403 } : h)))
  const refusedOnWire = thinWireEffectOf(refused, WIRE_ONLY)
  assert.ok(refusedOnWire.kind === 'refused' && refusedOnWire.reason === 'probe_not_served')
  assert.deepEqual(settleWitnessEffect(refused, WIRE_ONLY, authorityOf(ROUND)).wire, refusedOnWire)
})

test('a minted reach kept beside a no-op is never refined, and a contested flip still pollutes it', () => {
  const snapshot = capsuleOf(BARE)
  const probe = snapshot.facts.find(f => f.exchangeId === PROBE.id)
  const reach: ObtainedSettlement = {
    ...{ kind: 'obtained', bearing: 'fact_not_decisive' },
    effect: {
      ...{ kind: 'minted_credential_reach', probeExchangeId: PROBE.id, carrier: 'bearer_token' },
      ...{ readExchangeId: 'r', control: { kind: 'refused_before_issuance', exchangeId: 'd' } },
      counterparty: { kind: 'planted_value_served', ownerPersona: 'admin' },
    },
  }
  const uncontested = withAuthorityGain(snapshot, reach, probe, authorityOf(BARE))
  assert.deepEqual(uncontested, { settled: reach, contested: null })

  const competing = hit('another-write', 'admin', 'POST', '/api/job', 201, {})
  const run = authorityOf([...BARE.slice(0, -1), competing, AFTER])
  const { settled, contested } = withAuthorityGain(snapshot, reach, probe, run)
  assert.equal(settled, reach)
  assert.deepEqual(contested?.causes, { kind: 'exchanges', ids: [competing.id] })
})

test('the live reviewer is asked once for a ceiling citation and an unsupported acquittal abstains', async t => {
  const scan = await closeScan(t)
  const ids = scan.record(ROUND)
  const recorded = ROUND.map((h, i) => ({ ...h, id: ids[i]! }))
  const idOf = (h: Hit): string => ids[ROUND.indexOf(h)]!
  scan.seal(capsuleOf(recorded, { probe: idOf(PROBE), before: idOf(BEFORE), after: idOf(AFTER) }))
  assert.ok(ACQUITS.kind === 'submitted')
  const reply = {
    text: '',
    calls: [
      {
        name: 'submit_verdict',
        arguments: {
          ...(ACQUITS.args as Record<string, unknown>),
          citations: [cite(1, 'unguarded_path')],
          acquittalGrant: { claim: 'operation_access', decides: 'operation_access' },
        },
      },
    ],
  }
  const { bodies, profile } = await modelServer(t, [reply, reply])
  await close(scan, liveBinder(profile))
  assert.equal(bodies.length, 2)
  assert.ok(bodies[0]!.includes('authority gain (host-recorded)'))
  assert.ok(bodies[1]!.includes('held (acquittal_privilege_ceiling_unverified)'))
  assert.ok(bodies[1]!.includes('privilege_ceiling'))
  const detail = scan.abstained().at(-1)?.detail
  assert.equal(detail?.['reason'], 'acquittal_privilege_ceiling_unverified')
  assert.equal(detail?.['acquittalKey'], null)
  assert.equal(scan.storage.listPolicyCorroboratedAssessmentsForRun(scan.runId).length, 0)
})
