/**
 * Rung 1 (`<5s`, `$0`): `submit_verdict` states what the reviewer concludes apart from how sure it is of a violation.
 *   1. a `violationConfidence` beside any other verdict is refused, and a violation without one is too;
 *   2. the four valid statements decode onto the four stored levels, and `statedVerdictOf` is the exact inverse;
 *   3. a recorded verdict replays in all three shapes ever written (`post-step2-tier2-recording.test.ts` drives the writer);
 *   4. the exports the base-pinned G4 grader builds its offer from still work together.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  reviewConclusionOf,
  VERDICT_RECORDS,
  type RecordedVerdict,
} from '../src/server/observability/post-loop-verdict-records.ts'
import { hostDrawOf, shuffled } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  statedVerdictOf,
  type ConfidenceOrder,
  type VerdictConfidence,
} from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import {
  decodeSubmitVerdict,
  submitVerdictRejectionText,
  submitVerdictTool,
  type VerdictOffer,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { VERDICT_CONFIDENCES } from '../src/server/verify/policy-corroboration/verdict.ts'
import { offerOf } from './helpers/review-offer.ts'

const BASE = { reasoning: 'No check on the owner.', citations: [] }
const OFFER: VerdictOffer = offerOf(VERDICT_CONFIDENCES)
const STATED = [
  [{ verdict: 'violation', violationConfidence: 'high' }, 'high', 'violation'],
  [{ verdict: 'violation', violationConfidence: 'medium' }, 'medium', 'not_enough_evidence'],
  [{ verdict: 'inconclusive' }, 'low', 'not_enough_evidence'],
  [{ verdict: 'intentionally_open' }, 'open', 'no_violation'],
] as const

describe('1. an invalid pair is refused, and the reviewer is told what to fix', () => {
  for (const [args, reason, fix] of [
    [
      { verdict: 'intentionally_open', violationConfidence: 'high' },
      ...['violation_confidence_without_violation', /leave it out/],
    ],
    [
      { verdict: 'inconclusive', violationConfidence: 'high' },
      ...['violation_confidence_without_violation', /leave it out/],
    ],
    [
      { verdict: 'inconclusive', violationConfidence: null },
      ...['violation_confidence_without_violation', /leave it out/],
    ],
    [{ verdict: 'violation' }, 'violation_confidence_not_offered', /one of high, medium\./],
    ...['low', 'open', 'certain', null, 1].map(
      level =>
        [
          { verdict: 'violation', violationConfidence: level },
          ...['violation_confidence_not_offered', /one of high, medium\./],
        ] as const,
    ),
    [{ verdict: 'high' }, 'verdict_not_offered', /violation, inconclusive, intentionally_open\./],
    [{}, 'verdict_not_offered', /violation, inconclusive, intentionally_open\./],
    // The flat level this pair replaced, alone or beside it.
    [{ confidence: 'high' }, 'unexpected_key', /reasoning, verdict, citations/],
    [{ verdict: 'inconclusive', confidence: 'low' }, 'unexpected_key', /violationConfidence/],
  ] as const)
    test(JSON.stringify(args), () => {
      const parsed = decodeSubmitVerdict({ ...BASE, ...args }, OFFER)
      assert.ok(parsed.kind === 'malformed')
      assert.equal(parsed.reason, reason)
      assert.match(submitVerdictRejectionText(parsed, OFFER), fix as RegExp)
    })
})

test('2. each valid statement is stored under its level, and the map inverts', () => {
  for (const [stated, level] of STATED) {
    const parsed = decodeSubmitVerdict({ ...BASE, ...stated }, OFFER)
    assert.ok(parsed.kind === 'parsed', JSON.stringify(parsed))
    assert.equal(parsed.reply.confidence, level)
    assert.deepEqual(statedVerdictOf(level), stated)
  }
  assert.deepEqual(STATED.map(([, level]) => level).toSorted(), VERDICT_CONFIDENCES.toSorted())
})

describe('3. recorded verdicts', () => {
  const given = VERDICT_RECORDS.find(r => r.shape.kind.value === 'verdict_given')!
  const replayed = (verdict: object): RecordedVerdict => {
    const record = { kind: 'verdict_given', packetSha256: 'p', leadId: 'l', at: 1, verdict }
    const read = given.parse(JSON.parse(JSON.stringify(record)))
    assert.deepEqual(read, record)
    assert.ok(read.kind === 'verdict_given')
    return read.verdict
  }

  test('every shape ever written replays to the same conclusion', () => {
    for (const [stated, level, conclusion] of STATED) {
      assert.equal(reviewConclusionOf(replayed({ ...BASE, ...stated })), conclusion)
      assert.equal(reviewConclusionOf(replayed({ ...BASE, confidence: level })), conclusion)
    }
    const argued = { violationCase: 'a', steelmanDefense: 'b', facts: {}, citations: [] }
    for (const [label, conclusion] of [
      ['EXPLICIT_RESTRICTION_VIOLATED', 'violation'],
      ['INTENTIONALLY_OPEN_OR_UNSPECIFIED', 'no_violation'],
      ['INSUFFICIENT_EVIDENCE', 'not_enough_evidence'],
      ['SOMETHING_ELSE', 'other'],
    ] as const)
      assert.equal(reviewConclusionOf(replayed({ label, ...argued })), conclusion)
  })

  test('no record pairs a confidence with an acquittal, or mixes two shapes', () => {
    for (const bad of [
      { verdict: 'intentionally_open', violationConfidence: 'high' },
      { verdict: 'inconclusive', violationConfidence: 'medium' },
      { verdict: 'violation' },
      { verdict: 'violation', violationConfidence: 'high', confidence: 'high' },
    ])
      assert.throws(() => replayed({ ...BASE, ...bad }), JSON.stringify(bad))
  })
})

test('4. the G4 grader seam: a drawn order offers both enums shuffled, and its offer decodes', () => {
  assert.deepEqual(VERDICT_CONFIDENCES, ['high', 'medium', 'low', 'open'])
  const drawn = new Map<string, number>()
  const draw = hostDrawOf({ kind: 'seeded', seed: 7 })
  for (let i = 0; i < 600; i += 1) {
    const [a, b, c, d] = shuffled<VerdictConfidence>(VERDICT_CONFIDENCES, draw)
    const confidenceOrder: ConfidenceOrder = [a!, b!, c!, d!]
    const offer: VerdictOffer = { ...OFFER, confidenceOrder }
    const { properties } = submitVerdictTool(offer).parameters as {
      properties: Record<'verdict' | 'violationConfidence', { enum: string[] }>
    }
    const order = properties.verdict.enum
    assert.deepEqual(order.toSorted(), ['inconclusive', 'intentionally_open', 'violation'])
    assert.deepEqual(properties.violationConfidence.enum.toSorted(), ['high', 'medium'])
    drawn.set(order.join(), (drawn.get(order.join()) ?? 0) + 1)
    for (const [stated] of STATED)
      assert.equal(decodeSubmitVerdict({ ...BASE, ...stated }, offer).kind, 'parsed')
  }
  // Six orders at 100 expected each: deduplicating the four levels instead would put `violation` first in 300.
  assert.equal(drawn.size, 6)
  for (const [order, n] of drawn) assert.ok(n > 60 && n < 140, `${order}: ${n}`)
})
