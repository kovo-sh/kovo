/**
 * The one review prompt keeps every rule about recorded exchanges, and only a sealed effect is ever briefed with it.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { PinnedRepo } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { WIRE_READING_GUIDE } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { capsule } from './helpers/non-authz-twins.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const ORIGIN = 'http://app-a.test'
const BASIS_WIRE_RULE = "read only from that actor's own recorded exchanges"
const WIRE_ROLE_RULE = 'rank or tier the wire does not establish for this actor, the label MUST be'
const SOURCE_ROLE_RULE =
  'production code proving that a concrete role or non-owner principal class defined in the application can invoke'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const timesIn = (prompt: string, rule: string): number => flat(prompt).split(flat(rule)).length - 1
const WIRE_RULES = [WIRE_READING_GUIDE, BASIS_WIRE_RULE, WIRE_ROLE_RULE]

test('a review of a sealed effect reads every rule about recorded exchanges, and no source role rule', () => {
  for (const rule of WIRE_RULES)
    assert.equal(timesIn(defenseAttorneySystemPromptOf(), rule), 1, rule)
  assert.equal(timesIn(defenseAttorneySystemPromptOf(), SOURCE_ROLE_RULE), 0)
})

const leadOf = (id: string, oracle: string): StoredVerificationLead => ({
  id,
  runId: 'run',
  origin: ORIGIN,
  method: 'GET',
  pathTemplate: `/${id}`,
  operationKey: `GET /${id}`,
  vulnClass: oracle,
  oracle,
  rejectCode: 'host_gap',
  admitClass: 'premise_gap',
  missingFact: null,
  witnessKind: 'probe',
  kisSnapshotId: `kis-${id}`,
  exchangeIds: ['probe'],
  evidence: { leadId: id },
  attemptCount: 1,
  supersededByFindingId: null,
  operatorDisposition: 'open',
  operatorNote: null,
  createdAt: 0,
  updatedAt: 0,
})

/** A `200` that carried no body: it proves no effect. */
function bareStatus(snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const facts = snapshot.facts.map(f => ({ ...f, responseBody: '' }))
  return { ...snapshot, facts }
}

test('the review pass briefs the sealed effect alone, with the prompt of its own evidence', async () => {
  const served = capsule('missing_authentication', 'json', 'GET')
  const snapshots = new Map([
    ['sealed', served],
    ['rejected', bareStatus(served)],
  ])
  const briefs = new Map<string, AttorneyBrief>()
  await runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    // No verdict is submitted, so no citation is ever resolved against it.
    repo: { intakeHeadSha: 'a'.repeat(40) } as PinnedRepo,
    leads: [...snapshots.keys()].map(id => leadOf(id, 'missing_authentication')),
    snapshotOf: lead => snapshots.get(lead.id) ?? null,
    settledChoices: new Map(),
    observedDenialsOf: () => [],
    source: {
      ...NO_SOURCE_FACTS,
      boardLeads: [
        {
          id: 'claimed',
          area: 'src',
          route: 'GET /claimed',
          origin: null,
          routePath: null,
          oracle: 'intra_tenant_rbac',
          text: 'A viewer can export what only an editor may.',
        },
      ],
      routes: [{ origin: ORIGIN, method: 'GET', pathTemplate: '/claimed' }],
    },
    effects: WIRE_ONLY,
    authority: NO_RUN_AUTHORITY,
    record: () => assert.fail('no verdict was submitted'),
    onAbstain: () => undefined,
    attorney: {
      argue: async brief => {
        briefs.set(brief.leadId, brief)
        return { kind: 'no_verdict', detail: 'scripted' }
      },
      spanClaims: { verify: async () => assert.fail('no conviction to check') },
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 7 },
    secrets: [],
    lanes: 1,
    onProviderStrain: () => () => undefined,
    signal: new AbortController().signal,
  })
  assert.deepEqual([...briefs.keys()], ['sealed'])
  assert.equal(briefs.get('sealed')!.system, defenseAttorneySystemPromptOf())
})
