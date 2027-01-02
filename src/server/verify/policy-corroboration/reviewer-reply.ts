/**
 * What ONE blind review conversation answers, whichever case it was shown: the four confidence levels, the decoded
 * `submit_verdict` reply, and the ONE conviction gate the Tier 2 mint (`verdict.ts`) settles behind
 * (`settleAdjudicatedConviction`). Neutral by construction: it imports no tier file
 * (guard: `scripts/static-invariants/tier3-source-evidence-isolation.mts`, `NEUTRAL_HELPERS`).
 */
import type { EffectDataClass } from '../../../shared/cvss-v31.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { shippedCredentialGapOf } from './shipped-credential-literal.ts'
import type { CitedSpan, SpanCitation, SpanVerification } from './span-attestor.ts'
import type { ReviewPremise } from './verdict-facts-shared.ts'

/** How sure a reviewer is that the operation crossed a boundary (offered in a per-call host-drawn order). */
export const VERDICT_CONFIDENCES = ['high', 'medium', 'low', 'open'] as const
export type VerdictConfidence = (typeof VERDICT_CONFIDENCES)[number]
/** The one level that surfaces as a finding. `medium`, `low` and `open` are dropped, and counted (`attorney-runner.ts`). */
export type SurfacedConfidence = Extract<VerdictConfidence, 'high'>
/** One permutation of the four levels: exactly the order the `submit_verdict` schema offered them in. */
export type ConfidenceOrder = readonly [
  VerdictConfidence,
  VerdictConfidence,
  VerdictConfidence,
  VerdictConfidence,
]

/** The level a finding carries (`null`: the verdict is no finding). */
export function surfacedConfidenceOf(confidence: VerdictConfidence): SurfacedConfidence | null {
  switch (confidence) {
    case 'high':
      return confidence
    case 'medium':
    case 'low':
    case 'open':
      return null
    default:
      return assertNever(confidence, 'VerdictConfidence')
  }
}

/** A structurally valid verdict call. */
export interface ReviewerReply {
  /** Never blank. */
  readonly reasoning: string
  readonly confidence: VerdictConfidence
  /** What the call claims its effect reached; a score reads only what the host attests of it (`attestedDataClassOf`). */
  readonly effectDataClass: EffectDataClass
  /**
   * The taxonomy id of the defect its cited source shows (absent: it proposed none). Exported only once the host attests it
   * (`verifiedCitedDefectClassOf`).
   */
  readonly citedDefectClass?: string
  readonly citations: readonly SpanCitation[]
}

export type MalformedReplyReason =
  | 'not_an_object'
  | 'unexpected_key'
  | 'reasoning_not_string'
  | 'confidence_not_offered'
  | 'effect_data_class_not_offered'
  | 'citations_not_array'
  | 'citation_malformed'
  /** A finding on the actor's own record that names no defect but cross-user access (`own-record-defect.ts`). */
  | 'own_record_defect_unstated'

export type ParsedReviewerReply =
  | { readonly kind: 'parsed'; readonly reply: ReviewerReply }
  | { readonly kind: 'malformed'; readonly reason: MalformedReplyReason; readonly detail: string }

/**
 * One finished conversation: the reviewer's outcome plus the intake-commit verification of every citation. `failed`: the
 * model ended it without a verdict. A host error is a `HostReviewFault`, which the mint never accepts.
 */
export type AttorneyOutcome =
  | { readonly kind: 'failed'; readonly detail: string }
  | {
      readonly kind: 'malformed'
      readonly parse: Extract<ParsedReviewerReply, { kind: 'malformed' }>
    }
  | {
      readonly kind: 'replied'
      readonly reply: ReviewerReply
      /** One check per `reply.citations` entry, in the same order. */
      readonly checks: readonly SpanVerification[]
    }

/** Why the gate settles a reply as no finding. The two `label_` codes are stored in every older run under these names. */
export type ConvictionGapReason =
  /** Confidence `open`, on a citation that resolved. */
  | 'label_intentionally_open'
  /** Confidence `medium` or `low`; the detail names which. */
  | 'label_insufficient_evidence'
  /** Confidence `open`, and none of its citations resolved onto executable source. */
  | 'acquittal_uncited'
  | 'no_citation'
  | 'span_unverified'
  | 'blank_argument'
  /** The value the probe was let in by is no literal of the cited production source. */
  | 'shipped_credential_unverified'

export interface ConvictionInput {
  readonly reply: ReviewerReply
  readonly checks: readonly SpanVerification[]
  readonly premise: ReviewPremise
  /** The pinned intake commit every cited span must have been read at. */
  readonly intakeCommitSha: string
}

export type ConvictionSettlement =
  | { readonly kind: 'gap'; readonly reason: ConvictionGapReason; readonly detail: string }
  | {
      readonly kind: 'convicted'
      readonly confidence: SurfacedConfidence
      readonly spans: readonly [CitedSpan, ...CitedSpan[]]
    }

/** The ONE conviction gate (pure) the Tier 2 mint settles behind: a surfaced level, and every citation verified. */
export function settleAdjudicatedConviction({
  reply,
  checks,
  premise,
  intakeCommitSha,
}: ConvictionInput): ConvictionSettlement {
  const gapOf = (reason: ConvictionGapReason, detail: string): ConvictionSettlement => ({
    kind: 'gap',
    reason,
    detail,
  })
  const confidence = surfacedConfidenceOf(reply.confidence)
  if (confidence === null) {
    if (reply.confidence !== 'open') return gapOf('label_insufficient_evidence', reply.confidence)
    return checks.some(c => c.kind === 'verified')
      ? gapOf('label_intentionally_open', reply.confidence)
      : gapOf(
          'acquittal_uncited',
          `none of ${checks.length} citations resolved onto executable source`,
        )
  }
  if (intakeCommitSha.trim() === '') return gapOf('blank_argument', 'intakeCommitSha is blank')
  if (reply.reasoning.trim() === '') return gapOf('blank_argument', 'reasoning is blank')
  const verified: CitedSpan[] = []
  for (const check of checks) {
    if (check.kind === 'rejected') {
      const { path, startLine, endLine } = check.citation
      return gapOf('span_unverified', `${path}:${startLine}-${endLine}: ${check.reason}`)
    }
    verified.push(check.span)
  }
  const [first, ...rest] = verified
  if (first === undefined || checks.length !== reply.citations.length)
    return gapOf('no_citation', `${reply.citations.length} citations, ${checks.length} checks`)
  const elsewhere = verified.find(s => s.commitSha !== intakeCommitSha)
  if (elsewhere !== undefined)
    return gapOf(
      'span_unverified',
      `${elsewhere.path}: resolved at ${elsewhere.commitSha}, not the pinned ${intakeCommitSha}`,
    )
  const shippedGap = shippedCredentialGapOf(checks, premise.gatedCredential)
  if (shippedGap !== null) return gapOf('shipped_credential_unverified', shippedGap)
  return { kind: 'convicted', confidence, spans: [first, ...rest] }
}
