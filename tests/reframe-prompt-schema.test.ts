/**
 * Rung 1 (`<2s`, `$0`, pure): what a Tier 2 reviewer is asked, what it may answer, and what the host makes of each answer.
 *   1. the prompt states three verdicts and two violation confidences, and presumes a missing guard is worth a human's review, for every oracle alike;
 *   2. `submit_verdict` takes a reasoning, a verdict and citations, and the decoder refuses the retired fact table;
 *   3. only `high` surfaces, and never on a citation the host did not verify;
 *   4. the two host guards that replaced reviewer-stated facts, each beside the real finding it must leave alone.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  settleAdjudicatedConviction,
  surfacedConfidenceOf,
  VERDICT_CONFIDENCES,
  type ReviewerReply,
  type VerdictConfidence,
} from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import type {
  CitedSpan,
  SpanVerification,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  decodeSubmitVerdict,
  submitVerdictRejectionText,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { ReviewPremise } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { fingerprintOf, sealCredential } from '../src/server/verify/replay/kis-fingerprint.ts'
import { offerOf, WRITE_PREMISE } from './helpers/review-offer.ts'

const COMMIT = 'c'.repeat(40)
const CITE = { path: 'src/notes.ts', startLine: 4, endLine: 6 }
const OFFER = offerOf(VERDICT_CONFIDENCES)
const ARGS = { reasoning: 'No check on the owner.', ...statedAs('high'), citations: [CITE] }

const verifiedOn = (executableText: string): SpanVerification => ({
  kind: 'verified',
  executableText,
  span: {
    ...{ ...CITE, path: 'src/notes.ts' as CitedSpan['path'], spanId: 'C1' },
    ...{ commitSha: COMMIT, fileSha256: 'f', spanSha256: 's', text: executableText },
  },
})
const UNRESOLVED: SpanVerification = {
  kind: 'rejected',
  citation: CITE,
  reason: 'not_a_committed_file',
}

/** What the gate makes of one answer: the level it surfaces under, or why it does not. */
function settled(
  confidence: VerdictConfidence,
  check: SpanVerification = verifiedOn('db.notes.update(req.params.id, req.body)'),
  premise: ReviewPremise = WRITE_PREMISE,
): string {
  const reply: ReviewerReply = {
    ...{ reasoning: ARGS.reasoning, confidence, effectDataClass: 'metadata', citations: [CITE] },
  }
  const end = settleAdjudicatedConviction({
    ...{ reply, checks: [check], premise, intakeCommitSha: COMMIT },
  })
  return end.kind === 'convicted' ? end.confidence : end.reason
}

test('1. the prompt defines each verdict and confidence once and presumes a missing guard in one sentence', () => {
  const prompt = defenseAttorneySystemPromptOf()
  for (const verdict of ['violation', 'inconclusive', 'intentionally_open'])
    assert.equal(prompt.split(`\n- ${verdict}: `).length, 2, `${verdict} is defined once`)
  for (const level of ['high', 'medium'])
    assert.equal(prompt.split(`\n  - ${level}: `).length, 2, `${level} is defined once`)
  assert.doesNotMatch(prompt, /\n\s*- (?:low|open): /, 'the flat levels are gone')
  assert.equal(prompt.split('a likely missing authorization or ownership guard').length, 2)
  assert.match(prompt, /even when the application forgot its guards across the whole resource/)
})

test('the review question separates broader from narrower operations and clears approval-gated intake', () => {
  const prompt = defenseAttorneySystemPromptOf()
  assert.ok(
    prompt.includes(
      'A restriction on a broader operation (such as full update or delete) does not by itself forbid ' +
        'a separate narrower endpoint that updates a limited subset of fields or creates a new submission, ' +
        'and creating a pending intake or request record that changes no existing state and grants no access ' +
        'until it is approved is intentional onboarding or intake, not a boundary break.\n',
    ),
  )
})

describe('2. submit_verdict', () => {
  test('requires a reasoning, a verdict in the drawn order, and citations', () => {
    const order = ['open', 'medium', 'low', 'high'] as const
    const { required, properties } = submitVerdictTool(offerOf(order)).parameters as {
      required: string[]
      properties: Record<string, { enum?: string[] }>
    }
    assert.deepEqual(required, ['reasoning', 'verdict', 'citations'])
    assert.deepEqual(Object.keys(properties).toSorted(), [
      ...['citations', 'citedDefectClass', 'effectDataClass', 'reasoning', 'verdict'],
      'violationConfidence',
    ])
    assert.deepEqual(properties['verdict']?.enum, [
      'intentionally_open',
      'inconclusive',
      'violation',
    ])
    assert.deepEqual(properties['violationConfidence']?.enum, ['medium', 'high'])
  })

  test('refuses the retired fields and anything short of an answer, and says what to fix', () => {
    const role = { ...CITE, role: 'restriction' }
    for (const [args, reason] of [
      [{ ...ARGS, executedBranchPolicy: 'restricted_or_bypassed' }, 'unexpected_key'],
      [{ ...ARGS, label: 'EXPLICIT_RESTRICTION_VIOLATED' }, 'unexpected_key'],
      [{ ...ARGS, citations: [role] }, 'citation_malformed'],
      [{ ...ARGS, verdict: 'certain' }, 'verdict_not_offered'],
      [{ ...ARGS, confidence: 'high' }, 'unexpected_key'],
      [{ ...ARGS, reasoning: ' ' }, 'reasoning_not_string'],
    ] as const) {
      const parsed = decodeSubmitVerdict(args, OFFER)
      assert.ok(parsed.kind === 'malformed', reason)
      assert.equal(parsed.reason, reason)
      assert.match(submitVerdictRejectionText(parsed, OFFER), /call submit_verdict again/)
    }
    assert.equal(decodeSubmitVerdict(ARGS, OFFER).kind, 'parsed')
  })
})

test('3. high alone surfaces; medium, low, open and unverified lines never do', () => {
  assert.deepEqual(VERDICT_CONFIDENCES.map(surfacedConfidenceOf), ['high', null, null, null])
  assert.deepEqual(
    VERDICT_CONFIDENCES.map(level => settled(level)),
    [
      ...['high', 'label_insufficient_evidence', 'label_insufficient_evidence'],
      'label_intentionally_open',
    ],
  )
  assert.deepEqual(
    VERDICT_CONFIDENCES.map(level => settled(level, UNRESOLVED)),
    [
      ...['span_unverified', 'label_insufficient_evidence', 'label_insufficient_evidence'],
      'acquittal_uncited',
    ],
  )
})

describe('4. the host guards', () => {
  test("a finding on the actor's own record names its defect, and never a cross-user one", () => {
    const own = { ...OFFER, writtenRecordOwner: 'actor' as const }
    const kindOf = (citedDefectClass?: string) =>
      decodeSubmitVerdict({ ...ARGS, ...(citedDefectClass && { citedDefectClass }) }, own).kind
    assert.equal(kindOf(), 'malformed')
    assert.equal(kindOf('bola'), 'malformed')
    assert.equal(kindOf('mass_assignment'), 'parsed')
    // Dropped levels owe nothing, and neither does a record that is not known to be the actor's.
    for (const confidence of ['medium', 'low', 'open'])
      assert.equal(
        decodeSubmitVerdict({ ...ARGS, ...statedAs(confidence) }, own).kind,
        'parsed',
        confidence,
      )
    assert.equal(decodeSubmitVerdict(ARGS, OFFER).kind, 'parsed')
  })

  test('a value that let the request in is a defect only where the cited source ships it', () => {
    const premise: ReviewPremise = {
      ...WRITE_PREMISE,
      gatedCredential: { spellings: [sealCredential('svc-default-7f3a91', fingerprintOf)] },
    }
    const on = (line: string) => settled('high', verifiedOn(line), premise)
    assert.equal(on("const TOKEN = process.env.TOKEN || 'svc-default-7f3a91'"), 'high')
    assert.equal(on('const TOKEN = process.env.TOKEN'), 'shipped_credential_unverified')
  })
})
