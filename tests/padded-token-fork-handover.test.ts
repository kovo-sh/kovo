/**
 * PROOF (rung 1, `<5s`, `$0`, SYNTHETIC generic app): a base64 token that keeps its `=` padding, issued on one lab fork and
 * presented on another, is a value handed over. The capsule is sealed as the host saves it, then read by the review intake.
 *   BUG    the padded token counts as a handover and keeps the probe out of review, as its unpadded spelling does;
 *   TWIN   a date, a slug, a small number or a word on both forks counts as none, with or without a trailing `=`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { NO_DECLARED_ROUTES } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  forkScopeClauseOf,
  NO_OWN_STATE,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  type KernelInputSnapshotV1,
  type KisFact,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const DOC = '/api/docs/7'
const base64 = (text: string): string => Buffer.from(text, 'utf8').toString('base64')
/** Stateless invites, so a token of one fork reads the same on the next: encoded claims, and a 16-byte digest. */
const PADDED = [base64('{"doc":7,"to":"viewer"}'), 'k7Qm2Xv9Rp4LtB8sWz3NcA==']
const PLAIN = ['2026-01-01', 'member-account', '1042', 'alice', 'member-account=', '2026-01-01==']

const fact = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  forkId: string,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status },
  ...{ stateUniverse: { kind: 'fork', forkId }, requestHeaders: {} },
  ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'member' },
  ...over,
})

/** The owner shares the document on fork A and is answered `value`; the probe on fork B sends `value`. */
function sealedRound(value: string): KernelInputSnapshotV1 {
  const grant = fact('g', 'owner_a', 'POST', `${DOC}/shares`, 201, 'fork-a', {
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"to":"principal_b"}',
    responseBody: JSON.stringify({ invite: value }),
  })
  const probe = fact('p', 'principal_b', 'GET', DOC, 200, 'fork-b', {
    query: { invite: value },
    responseBody: '{"id":7,"title":"Plan"}',
  })
  const peer = fact('peer', 'principal_c', 'GET', DOC, 403, 'fork-b')
  const ranks = rankedAbove(peer, probe).map(f => ({ ...f, stateUniverse: probe.stateUniverse! }))
  return sanitizeKernelInputSnapshot({
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_role_restriction_premise', failedStage: null },
    facts: [probe, peer, ...ranks, grant],
    personas: [],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], transcript: ['p', 'peer'] },
      priorRunGrants: ['g'],
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  })
}

const clauseOf = ({ facts }: KernelInputSnapshotV1) => {
  const [grant, probe] = ['g', 'p'].map(id => facts.find(f => f.exchangeId === id)!)
  return forkScopeClauseOf(grant!, [probe!], NO_DECLARED_ROUTES, NO_OWN_STATE)
}

const LEAD = {
  ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/{id}' },
  ...{ operationKey: 'GET /api/docs/:id', vulnClass: 'intra_tenant_rbac' },
  ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  kisSnapshotId: 'kis-0',
} as StoredVerificationLead

/** `review`, and the earlier grants shown beside the probe; else why the intake left it out. */
function intakeOf(snapshot: KernelInputSnapshotV1): string {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [LEAD],
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, snapshot, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], secrets: [] },
      ...{ authority: NO_RUN_AUTHORITY, effects: WIRE_ONLY, source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  if (entry.kind === 'review') return ['review', ...entry.suspectedGrantIds].join('+')
  return entry.kind === 'excluded' ? entry.reason : entry.kind
}

describe('a value issued on one fork and sent on another', () => {
  for (const token of PADDED) {
    test(`BUG: the padded token ${token} is a handover`, () => {
      assert.equal(clauseOf(sealedRound(token)), 'shown_value_presented')
    })

    test(`BUG: a probe that presents the padded token ${token} is argued beside the write that issued it`, () => {
      assert.match(intakeOf(sealedRound(token)), /^review\+/)
    })

    test(`CONTROL: ${token} without its padding is a handover, and is shown alike`, () => {
      const round = sealedRound(token.replaceAll('=', ''))
      assert.equal(clauseOf(round), 'shown_value_presented')
      assert.match(intakeOf(round), /^review\+/)
    })
  }

  test('TWIN: a date, a slug, a small number or a word is none, and the probe is argued', () => {
    for (const value of PLAIN) {
      const round = sealedRound(value)
      assert.equal(clauseOf(round), null, value)
      assert.equal(intakeOf(round), 'review', value)
    }
  })
})
