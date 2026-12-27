/**
 * Every review prompt is built from evidence-tagged sections (`review-prompt.ts`). A board lead has no recorded exchange, so
 * a rule that settles a role by the wire would abstain on every real role finding: it reads none, by the pass that briefs
 * it and by type. A review that does have recorded exchanges keeps them all.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  buildReviewPrompt,
  everyReview,
  sourceClaimReview,
  wireReview,
  type ReviewEvidence,
  type ReviewPrompt,
} from '../src/server/verify/policy-corroboration/review-prompt.ts'
import { sourceReviewerSystemPromptOf } from '../src/server/verify/policy-corroboration/source-only-case.ts'
import type { PinnedRepo } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  DEFECT_WIRE_READING_GUIDE,
  WIRE_READING_GUIDE,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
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

function assertReads(prompt: string, evidence: ReviewEvidence): void {
  const wire = evidence === 'source_claim' ? 0 : 1
  for (const rule of WIRE_RULES) assert.equal(timesIn(prompt, rule), wire, `${evidence}: ${rule}`)
  assert.equal(timesIn(prompt, SOURCE_ROLE_RULE), 1 - wire, `${evidence}: source role rule`)
}

describe('buildReviewPrompt', () => {
  const SECTIONS = [everyReview('a'), wireReview('b'), sourceClaimReview('c'), everyReview('d')]

  test('each evidence reads exactly its own sections, in order and verbatim', () => {
    assert.equal(buildReviewPrompt('sealed_wire', SECTIONS), 'abd')
    assert.equal(buildReviewPrompt('recorded_wire_unproved', SECTIONS), 'abd')
    assert.equal(buildReviewPrompt('source_claim', SECTIONS), 'acd')
  })

  test('a prompt of one evidence, or a raw string, does not type as a source claim prompt', () => {
    const claim: ReviewPrompt<'source_claim'> = buildReviewPrompt('source_claim', SECTIONS)
    // @ts-expect-error a sealed prompt may hold rules about recorded exchanges
    const sealed: ReviewPrompt<'source_claim'> = buildReviewPrompt('sealed_wire', SECTIONS)
    // @ts-expect-error so may a prompt over recorded exchanges that prove nothing
    const recorded: ReviewPrompt<'source_claim'> = sourceReviewerSystemPromptOf(
      'access_control',
      'recorded_wire_unproved',
    )
    // @ts-expect-error only `buildReviewPrompt` mints one
    const raw: ReviewPrompt<'source_claim'> = `${claim}`
    assert.equal(new Set([claim, sealed, recorded, raw]).size, 3)
  })
})

describe('rendered prompts', () => {
  test('TP twin: a source claim reads no rule about recorded exchanges', () => {
    const claim = sourceReviewerSystemPromptOf('access_control', 'source_claim')
    assertReads(claim, 'source_claim')
    assert.match(claim, /as restrictionBasis: [^\n]+\)\.\n/, 'the basis definitions stay whole')
    const defect = sourceReviewerSystemPromptOf('not_access_control', 'source_claim')
    assert.equal(timesIn(defect, DEFECT_WIRE_READING_GUIDE), 0)
  })

  test('clean twin: a review with recorded exchanges reads every one of them', () => {
    assertReads(defenseAttorneySystemPromptOf('access_control'), 'sealed_wire')
    assertReads(
      sourceReviewerSystemPromptOf('access_control', 'recorded_wire_unproved'),
      'recorded_wire_unproved',
    )
    for (const prompt of [
      defenseAttorneySystemPromptOf('not_access_control'),
      sourceReviewerSystemPromptOf('not_access_control', 'recorded_wire_unproved'),
    ])
      assert.equal(timesIn(prompt, DEFECT_WIRE_READING_GUIDE), 1)
  })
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

test('the review pass briefs each case with the prompt of its own evidence', async () => {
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
      approvedOrigins: [ORIGIN],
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
  assert.equal(briefs.size, 3, JSON.stringify([...briefs.keys()]))
  const claim = [...briefs.values()].find(b => b.caseFile.includes('No HTTP exchange was recorded'))
  assert.ok(claim !== undefined)
  assertReads(claim.system, 'source_claim')
  const sealed = briefs.get('sealed')!
  assert.equal(sealed.system, defenseAttorneySystemPromptOf('access_control'))
  const rejected = [...briefs.values()].find(b => b !== claim && b !== sealed)!
  assertReads(rejected.system, 'recorded_wire_unproved')
  assert.ok(rejected.system.includes('THIS REVIEW STARTS WITHOUT A PROVEN EFFECT'))
})
