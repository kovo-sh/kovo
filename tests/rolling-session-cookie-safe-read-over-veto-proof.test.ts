/**
 * Proof (rung 1, `<5s`, `$0`, no network, SYNTHETIC generic app): the actor's own page view that re-issues the session
 * cookie it already sent is no new authority. The probe runs under that very cookie, so the page
 * ties no grant to it: without that cookie the host counts the same page as no grant at all.
 *
 *   TP     the app serves the actor a record a higher-ranked peer is refused: the lead is argued;
 *   CLEAN  the app refuses the actor too: nothing to argue; and an invite link whose cookie installs the session the
 *          probe then presents still keeps the lead out.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import type { StateUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
const LIVE: StateUniverse = { kind: 'canonical' }
const [ACTOR, PEER] = ['principal_b', 'principal_c']
const SESSION = 'k7Qm2Xv9Rp4LtB8sWn3Z'
const OTHER_SESSION = 'h5Dc1Yg6Ja0VuE2qMx7F'

const signedIn = (session: string): Partial<KisFact> => ({
  requestHeaders: { cookie: `sid=${session}` },
  attestedAuthHeaders: ['cookie'],
})
const setting = (session: string): Record<string, string> => ({
  'set-cookie': `sid=${session}; Path=/; HttpOnly; SameSite=Lax`,
})

const fact = (
  exchangeId: string,
  who: string,
  path: string,
  status: number,
  over: Partial<KisFact>,
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method: 'GET', path, status, stateUniverse: LIVE },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  responseHeaders: { 'content-type': 'application/json' },
  ...over,
})

/** The actor opens the page of a role, its session cookie sent along. */
const page = (cookie: Record<string, string>, path = '/admin/roles/3/edit_form.php'): KisFact =>
  fact('g', ACTOR, path, 200, {
    ...signedIn(SESSION),
    seq: 1,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...cookie },
    responseBody: '<html><body><h1>Edit role</h1><p>Editors of the team</p></body></html>',
  })

/** The capsule of a round as production seals it: `before`, then the actor's probe under `session`. */
function round(before: KisFact, served: boolean, session = SESSION): KernelInputSnapshotV1 {
  const probe = fact('p', ACTOR, DOC, served ? 200 : 403, {
    ...signedIn(session),
    seq: 2,
    responseBody: JSON.stringify(served ? { id: 7, title: 'Plan' } : { error: 'forbidden' }),
  })
  const peer = fact('peer', PEER, DOC, 403, { ...signedIn('w9Tf4Rb2Ks6HzN1pCy8G'), seq: 3 })
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: LIVE }))
  return sanitizeKernelInputSnapshot({
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [before, probe, peer, ...ranks],
    personas: [],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], priorRunGrants: [] },
      transcript: ['g', 'p', 'peer'],
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  })
}

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
  ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  ...{ kisSnapshotId: 'kis-0', operatorDisposition: 'open' },
} as StoredVerificationLead

/** `review:<probe>[+shown grants]`, or why the lead goes to no reviewer. */
function decide(s: KernelInputSnapshotV1): string {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, s)]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], secrets: [] },
      ...{ authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY, source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  switch (entry.kind) {
    case 'review':
      return [`review:${entry.case.effect.probeExchangeId}`, ...entry.suspectedGrantIds].join('+')
    case 'refused':
      return entry.refusal.reason
    case 'excluded':
      return entry.reason
    case 'snapshot_unresolved':
      return entry.kind
  }
}

describe("the actor's own page view before the probe", () => {
  test('control: with no cookie on its answer the page is no grant and the lead is argued', () => {
    assert.equal(decide(round(page({}), true)), 'review:p')
  })

  test('TP: re-issuing the cookie the probe also sends changes nothing', () => {
    // Whether the page is also shown to the reviewer (`+g`) is the fix's choice.
    assert.match(decide(round(page(setting(SESSION)), true)), /^review:p(?:\+g)?$/)
  })

  test('CLEAN: the app refuses the actor as well, so no lead is argued', () => {
    for (const cookie of [{}, setting(SESSION)])
      assert.doesNotMatch(decide(round(page(cookie), false)), /^review:/)
  })

  test('CLEAN: an invite link that installed the session the probe presents', () => {
    const invite = page(setting(OTHER_SESSION), '/invitations/3/accept')
    assert.equal(decide(round(invite, true, OTHER_SESSION)), 'state_pollution')
  })
})
