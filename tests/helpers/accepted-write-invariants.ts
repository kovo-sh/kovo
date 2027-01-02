/**
 * What must hold whenever a request answered `2xx`, whose change nobody saw, is argued at Tier 2 (`accepted-write.ts`). The host
 * cannot refuse it for free, so a reviewer that answers wrongly may convict one. Two things bound that error: its case file says
 * that nobody knows whether the request changes anything, and its grade claims no high impact.
 */
import { statedAs } from './stated-verdict.ts'
import assert from 'node:assert/strict'
import { tier2CvssOf, type JudgedAttempt } from '../../src/server/verify/tier2-cvss-facts.ts'

export const NO_OBSERVED_CHANGE =
  /^answer with no observed change \(host-recorded\): x\d+ \(probe\) was answered 2\d\d; no recorded exchange shows that server state changed, and the host does not know whether this endpoint mutates server state\.$/m

/** The case file calls the request no write and states no change, only what the host does not know. */
export function assertWarnsOfNoObservedChange(caseFile: string, hint = ''): void {
  assert.match(caseFile, NO_OBSERVED_CHANGE, hint)
  assert.doesNotMatch(caseFile, /accepted write|confirmed write|\b(?:this|the) write\b/i, hint)
}

/** Whatever data class its reviewer attested, the grade claims no high impact of any kind. */
export function assertNoHighImpact(
  attempt: Omit<JudgedAttempt, 'effectDataClass'>,
  hint = '',
): void {
  assert.equal(attempt.effect.kind, 'accepted_write', hint)
  for (const effectDataClass of ['sensitive', 'metadata', 'unattested'] as const) {
    const grade = tier2CvssOf({ ...attempt, effectDataClass })
    assert.ok(grade !== null, `${hint}: ${attempt.vulnClass} has no grade`)
    assert.notEqual(grade.components.I, 'H', `${hint}: ${attempt.vulnClass} ${grade.vector}`)
    assert.notEqual(grade.components.C, 'H', `${hint}: ${attempt.vulnClass} ${grade.vector}`)
    assert.notEqual(grade.components.A, 'H', `${hint}: ${attempt.vulnClass} ${grade.vector}`)
    assert.doesNotMatch(grade.vector, /\/[CIA]:H/, hint)
  }
}

type Cited = { readonly path: string; readonly startLine: number; readonly endLine: number }

/**
 * Every kind of reply that must convict no accepted write, with the outcome the host settles it as. `resolved` is an executable
 * line of the staged source, so only the level declines the first three; the last two are `high` without usable source.
 */
export const nonConvictingReplies = (resolved: Cited) =>
  [
    ['open', [resolved], 'abstain.label_intentionally_open'],
    ['low', [resolved], 'abstain.label_insufficient_evidence'],
    ['medium', [resolved], 'abstain.label_insufficient_evidence'],
    ['high', [{ ...resolved, path: 'src/no-such-file.js' }], 'abstain.span_unverified'],
    ['high', [], 'abstain.no_citation'],
  ].map(([confidence, citations, outcome]) => ({
    args: {
      reasoning: 'The operation may be restricted.',
      ...statedAs(String(confidence)),
      citations,
    },
    outcome: String(outcome),
  }))
