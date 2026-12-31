/**
 * Rung-1 (<5s, $0, no network): a sibling refusal recorded on one lab fork, beside a probe served on another, weighed
 * against what was written on either fork before. Through the production denial index, flip reader and review intake.
 *   TP     the refusal of an earlier round's fork reaches the review of a proof round's own fork;
 *   CLEAN  a refusal that a write on its own fork brought about, after the run saw the actor served there, is not shown;
 *          a grant on the proof fork, which may be why the probe was served, sends the lead to no reviewer.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const DOC = '/api/docs/7'
const HISTORY = `${DOC}/history`
const [ACTOR, OWNER, PEER] = ['principal_b', 'owner_a', 'principal_c']
const [EXPLORE, PROOF] = ['fork-1', 'fork-2']
const TEMPLATE = '/api/docs/{id}'
const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: TEMPLATE },
  ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac', kisSnapshotId: 'kis-0' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
} as StoredVerificationLead

const hit = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  forkId: string,
  sent?: unknown,
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...{ stateUniverse: { kind: 'fork', forkId }, responseHeaders: {} },
  responseBody: JSON.stringify({ id: 7, title: 'Plan' }),
  ...(sent === undefined
    ? {}
    : {
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify(sent),
      }),
})

function rowOf(f: KisFact, wireSeq: number): RunWireSummary {
  const { origin, method, path: pathAndQuery, status, actorPersona: personaHandle } = f
  assert.ok(f.stateUniverse?.kind === 'fork' && status !== null)
  const row = {
    ...{ origin, method, pathAndQuery, status, personaHandle },
    ...{ requestHeaders: f.requestHeaders ?? {}, requestBody: f.requestBody },
  }
  const wire = decodedWireOf({ ...row, responseHeaders: {}, responseBody: f.responseBody })
  assert.ok(wire !== null)
  const { forkId } = f.stateUniverse
  return { ...wire, ...{ id: f.exchangeId, wireSeq, forkId, finalOrigin: null }, ...row }
}

const PROBE = hit('p', ACTOR, 'GET', DOC, 200, PROOF)
const REFUSED = hit('r', ACTOR, 'GET', HISTORY, 403, EXPLORE)
const SERVED = hit('s', OWNER, 'GET', HISTORY, 200, EXPLORE)

/** The review of the proof round behind `before`; `grants`: the earlier exchanges its capsule seals beside its own. */
function reviewAfter(before: readonly KisFact[], grants: readonly KisFact[] = []) {
  const refusedPeer = hit('peer', PEER, 'GET', DOC, 403, PROOF)
  const ranks = rankedAbove(refusedPeer, PROBE).map(f => ({
    ...f,
    stateUniverse: PROBE.stateUniverse,
  }))
  const code = 'missing_role_restriction_premise'
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [PROBE, refusedPeer, ...ranks, ...grants],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], transcript: ['p', 'peer'] },
      priorRunGrants: grants.map(g => g.exchangeId),
    },
    verdict: { confirmed: false, reasonCode: code, rejectedBy: code, reason: code },
  }
  const rows = [...before, ...grants, PROBE, refusedPeer].map(rowOf)
  const flips = authorityFlipReader(rows)
  const personas = [ACTOR, OWNER, PEER].map(h => [h, { tenantRef: 'team-a' }] as const)
  const observedDenialsOf = siblingFactIndexOf({
    ...{ rows, flips, personas: new Map(personas), identities: new Map() },
    routes: [TEMPLATE, `${TEMPLATE}/history`].map(pathTemplate => ({
      ...{ origin: ORIGIN, method: 'GET', pathTemplate },
    })),
    readExchange: () => null,
  })
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, snapshot, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf },
      authority: { ...NO_RUN_AUTHORITY, flips },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry !== undefined)
  if (entry.kind === 'excluded') return entry.reason
  assert.ok(entry.kind === 'review', entry.kind)
  return entry.case.doc.observedDenials.map(
    d => `${d.operation} ${d.refused.status} ${d.refusedParty} ${d.scope}`,
  )
}

const SHOWN = [`GET ${TEMPLATE}/history 403 self same_object`]

describe('a refusal on another fork than the probe', () => {
  test('TP: reaches the review of the proof round', () => {
    assert.deepEqual(reviewAfter([REFUSED, SERVED]), SHOWN)
  })

  test('CLEAN: not once a write on its own fork took away what the actor was served there', () => {
    const allowed = hit('a', ACTOR, 'GET', HISTORY, 200, EXPLORE)
    const revoke = hit('w', OWNER, 'DELETE', `${DOC}/members/2`, 204, EXPLORE)
    assert.deepEqual(reviewAfter([allowed, revoke, REFUSED, SERVED]), [])
    // The same revocation after the refusal explains nothing of it.
    assert.deepEqual(reviewAfter([REFUSED, SERVED, revoke]), SHOWN)
  })

  test('CLEAN: a grant on the proof fork before the probe sends the lead to no reviewer', () => {
    for (const [path, sent] of [
      [`${DOC}/shares`, { to: ACTOR }],
      ['/api/teams/1/members', { user: ACTOR }],
    ] as const) {
      const grant = hit('g', OWNER, 'POST', path, 201, PROOF, sent)
      assert.equal(reviewAfter([REFUSED, SERVED], [grant]), 'state_pollution', path)
    }
  })
})
