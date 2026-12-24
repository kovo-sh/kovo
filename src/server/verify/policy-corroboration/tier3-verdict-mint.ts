/**
 * Tier 3 **Source-Evidenced** verdict ADT + the deterministic host gate that settles one blind Defense-Attorney source
 * review (advisory, never a kernel verdict, never wire proof).
 *
 * The host mints the branded `SourceEvidencedVerdict` (`src/shared/brands.ts`) iff ALL of:
 *   - the reply chose `SOURCE_EVIDENCED_DEFECT` from the per-call label permutation it was offered;
 *   - its `vulnerabilityCase`, `steelmanDefense`, `guardCheckTrace` and `missingRuntimeProofReason` are non-blank;
 *   - its five structured facts are the convicting tuple of the class (`verdict-facts-shared.ts`);
 *   - for an access-control class, >= 1 `restriction` citation resolved onto executable source: a requirement stated only
 *     in a comment, a docstring or a document never mints;
 *   - it cites >= 1 span and EVERY cited span resolved at the run's pinned intake commit (`git show`) onto executable
 *     source (`span-attestor.ts`, the neutral span primitive both review tiers share), at exactly
 *     the intake commit this review was pinned to;
 *   - the independent fresh-context span-claim check found the cited spans consistent with the argued defect.
 * A `source_only` review case (a board lead, or a probe whose wire shows no effect: `served_only`) settles here and nowhere
 * else, so a source review can never reach the Tier 2 mint (`verdict.ts`).
 * Anything else settles `abstain` with the exact reason (fail closed; no partial credit for some verified spans). Every
 * minted verdict carries `wireProven: false`, `runtimeConfirmed: false`, `countsTowardConfirmed: false` and the literal
 * CI exit policy `0`; it has no `confirmed` field, so no Tier 1 or Tier 2 sink accepts it.
 */
import type { LeadAdmitClass } from '../../../lead.ts'
import type { SourceEvidencedVerdict } from '../../../shared/brands.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CitedSpan, SpanVerification } from './span-attestor.ts'
import {
  factScopeOf,
  nonConvictingKeyOf,
  type RoledCitation,
  type ReviewedOperation,
  type SourceReviewFacts,
} from './verdict-facts-shared.ts'

/** The three labels the source reviewer chooses from (offered in a per-call host-drawn permutation). */
export type SourceEvidenceLabel =
  | 'SOURCE_EVIDENCED_DEFECT'
  | 'MITIGATED_OR_GUARDED'
  | 'INSUFFICIENT_EVIDENCE'

/** A structurally valid `submit_source_evidence_verdict` call: every argument is written before the label. */
export interface SourceEvidenceReply extends SourceReviewFacts {
  readonly vulnerabilityCase: string
  readonly steelmanDefense: string
  /** The guards (router mounts, middleware, handler checks) the reviewer traced before ruling them absent. */
  readonly guardCheckTrace: string
  /** Why no runtime / wire proof exists (unmounted route, missing provider secret, destructive operation, ...). */
  readonly missingRuntimeProofReason: string
  readonly label: SourceEvidenceLabel
  readonly citations: readonly RoledCitation[]
}

/** The host-witnessed wire context of a kernel-rejected, KIS-bound lead Tier 2 never LLM-reviewed. */
export interface SourceEvidenceWireWitness {
  readonly leadId: string
  readonly kisSnapshotId: string
  readonly admitClass: LeadAdmitClass
  readonly rejectCode: string
}

/** The facts a Tier 3 verdict carries beside its brand. */
export interface SourceEvidenceFacts {
  readonly label: 'SOURCE_EVIDENCED_DEFECT'
  readonly vulnClass: string
  readonly vulnerabilityCase: string
  readonly steelmanDefense: string
  readonly guardCheckTrace: string
  readonly missingRuntimeProofReason: string
  /** The pinned intake commit every cited span was re-read at. */
  readonly intakeCommitSha: string
  /** SHA-256 of the exact brief the reviewer saw (system prompt + case file + label order). */
  readonly packetSha256: string
  readonly citedSpans: readonly [CitedSpan, ...CitedSpan[]]
}

/** Tier 3 Source-Evidenced: advisory, CI exit locked to `0`, never wire-proven, never a Tier 1 / Tier 2 verdict. */
export type SettledSourceEvidence = SourceEvidencedVerdict<
  SourceEvidenceFacts,
  SourceEvidenceWireWitness
>

/** Where the review started (the intake half of the brand). */
export type SourceEvidenceIntakeRef =
  | { readonly intakeSource: 'board_lead'; readonly wireWitness: null }
  | {
      readonly intakeSource: 'kernel_reject_unreviewed'
      readonly wireWitness: SourceEvidenceWireWitness
    }

/** The fresh-context span-claim check over the cited spans (`consistent` is the only outcome that keeps a defect). */
export type SourceEvidenceSpanClaim =
  | { readonly kind: 'consistent' }
  | { readonly kind: 'mismatch'; readonly detail: string }
  | { readonly kind: 'check_failed'; readonly detail: string }

/** What the host gate settles: the reviewer's outcome plus the intake-commit verification of every citation. */
export type SourceEvidenceOutcome =
  | { readonly kind: 'failed'; readonly detail: string }
  | { readonly kind: 'malformed'; readonly detail: string }
  /** The conversation ended on a defect its own facts (or missing citation roles) refuse. */
  | { readonly kind: 'fact_rejected'; readonly detail: string }
  | {
      readonly kind: 'replied'
      readonly reply: SourceEvidenceReply
      /** One check per `reply.citations` entry, in the same order. */
      readonly checks: readonly SpanVerification[]
      readonly spanClaim: SourceEvidenceSpanClaim
    }

export interface SourceEvidenceSettleInput {
  readonly intake: SourceEvidenceIntakeRef
  readonly vulnClass: string
  /** What the host decoded the reviewed request as (`unstated`: a claim naming no decodable request). */
  readonly operation: ReviewedOperation
  readonly intakeCommitSha: string
  readonly packetSha256: string
  readonly outcome: SourceEvidenceOutcome
}

export type SourceEvidenceAbstainReason =
  | 'reviewer_failed'
  | 'malformed_reply'
  | 'fact_rejected'
  | 'label_mitigated_or_guarded'
  | 'label_insufficient_evidence'
  | 'blank_argument'
  | 'no_citation'
  | 'no_restriction_span'
  | 'span_unverified'
  | 'span_claim_mismatch'
  | 'span_claim_check_failed'

export type SourceEvidenceSettlement =
  | { readonly kind: 'source_evidenced'; readonly verdict: SettledSourceEvidence }
  | {
      readonly kind: 'abstain'
      readonly ciExitPolicy: 0
      readonly reason: SourceEvidenceAbstainReason
      readonly detail: string
      readonly packetSha256: string
    }

const blank = (value: string): boolean => value.trim().length === 0

/** The deterministic Tier 3 host gate (pure): `source_evidenced` only on the full conjunction in the module comment. */
export function settleSourceEvidencedVerdict(
  input: SourceEvidenceSettleInput,
): SourceEvidenceSettlement {
  const { intake, outcome, packetSha256 } = input
  const abstain = (
    reason: SourceEvidenceAbstainReason,
    detail: string,
  ): SourceEvidenceSettlement => ({
    kind: 'abstain',
    ciExitPolicy: 0,
    reason,
    detail,
    packetSha256,
  })
  switch (outcome.kind) {
    case 'failed':
      return abstain('reviewer_failed', outcome.detail)
    case 'malformed':
      return abstain('malformed_reply', outcome.detail)
    case 'fact_rejected':
      return abstain('fact_rejected', outcome.detail)
    case 'replied':
      break
    default:
      return assertNever(outcome, 'SourceEvidenceOutcome')
  }
  const { reply, checks, spanClaim } = outcome
  switch (reply.label) {
    case 'MITIGATED_OR_GUARDED':
      return abstain('label_mitigated_or_guarded', reply.label)
    case 'INSUFFICIENT_EVIDENCE':
      return abstain('label_insufficient_evidence', reply.label)
    case 'SOURCE_EVIDENCED_DEFECT':
      break
    default:
      return assertNever(reply.label, 'SourceEvidenceLabel')
  }
  for (const [field, value] of [
    ['vulnClass', input.vulnClass],
    ['intakeCommitSha', input.intakeCommitSha],
    ['vulnerabilityCase', reply.vulnerabilityCase],
    ['steelmanDefense', reply.steelmanDefense],
    ['guardCheckTrace', reply.guardCheckTrace],
    ['missingRuntimeProofReason', reply.missingRuntimeProofReason],
  ] as const)
    if (blank(value)) return abstain('blank_argument', `${field} is blank`)
  const scope = factScopeOf(input.vulnClass)
  const contradiction = nonConvictingKeyOf(reply, { scope, operation: input.operation })
  if (contradiction !== null)
    return abstain('fact_rejected', `${contradiction} ${reply[contradiction]}`)
  if (checks.length === 0 || checks.length !== reply.citations.length)
    return abstain('no_citation', `${reply.citations.length} citations, ${checks.length} checks`)
  if (
    scope === 'access_control' &&
    !checks.some((c, i) => c.kind === 'verified' && reply.citations[i]?.role === 'restriction')
  )
    return abstain('no_restriction_span', 'no restriction citation resolved onto executable source')
  const verified: CitedSpan[] = []
  for (const check of checks) {
    if (check.kind === 'rejected') {
      const { path, startLine, endLine } = check.citation
      return abstain('span_unverified', `${path}:${startLine}-${endLine}: ${check.reason}`)
    }
    if (check.span.commitSha !== input.intakeCommitSha)
      return abstain(
        'span_unverified',
        `${check.span.path}: resolved at ${check.span.commitSha}, not the pinned ${input.intakeCommitSha}`,
      )
    verified.push(check.span)
  }
  switch (spanClaim.kind) {
    case 'consistent':
      break
    case 'mismatch':
      return abstain('span_claim_mismatch', spanClaim.detail)
    case 'check_failed':
      return abstain('span_claim_check_failed', spanClaim.detail)
    default:
      return assertNever(spanClaim, 'SourceEvidenceSpanClaim')
  }
  const [first, ...rest] = verified
  if (first === undefined) return abstain('no_citation', 'no verified span')
  // The single mint of the Tier 3 brand, reached only after the full conjunction above held (the literal is typed
  // first, so a missing or misspelled fact is a `tsc` error rather than hidden by the brand assertion).
  const settled: SourceEvidenceFacts &
    SourceEvidenceIntakeRef &
    Pick<
      SettledSourceEvidence,
      'tier' | 'wireProven' | 'runtimeConfirmed' | 'countsTowardConfirmed' | 'ciExitPolicy'
    > = {
    ...intake,
    tier: 'source_evidenced',
    wireProven: false,
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: 0,
    label: 'SOURCE_EVIDENCED_DEFECT',
    vulnClass: input.vulnClass,
    vulnerabilityCase: reply.vulnerabilityCase,
    steelmanDefense: reply.steelmanDefense,
    guardCheckTrace: reply.guardCheckTrace,
    missingRuntimeProofReason: reply.missingRuntimeProofReason,
    intakeCommitSha: input.intakeCommitSha,
    packetSha256,
    citedSpans: [first, ...rest],
  }
  return { kind: 'source_evidenced', verdict: Object.freeze(settled) as SettledSourceEvidence }
}
