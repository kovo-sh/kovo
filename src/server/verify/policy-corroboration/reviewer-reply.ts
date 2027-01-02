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
import type { GatedCredential, ReviewPremise } from './verdict-facts-shared.ts'

/** The level a decoded verdict is stored under (`statedVerdictOf` says how the tool states each). */
export const VERDICT_CONFIDENCES = ['high', 'medium', 'low', 'open'] as const
export type VerdictConfidence = (typeof VERDICT_CONFIDENCES)[number]
/** The one level that surfaces as a finding. `medium`, `low` and `open` are dropped, and counted (`attorney-runner.ts`). */
export type SurfacedConfidence = Extract<VerdictConfidence, 'high'>
/** One host-drawn permutation of the four levels: both enums of the `submit_verdict` schema are offered in its order. */
export type ConfidenceOrder = readonly [
  VerdictConfidence,
  VerdictConfidence,
  VerdictConfidence,
  VerdictConfidence,
]

/** What a reviewer can conclude, and how sure it can be of a violation: the two enums `submit_verdict` offers. */
export type ReviewPolarity = 'violation' | 'intentionally_open' | 'inconclusive'
export type ViolationConfidence = Extract<VerdictConfidence, 'high' | 'medium'>
/** A verdict as `submit_verdict` states it: only a violation carries a confidence. */
export type ReviewerStatement =
  | { readonly verdict: 'violation'; readonly violationConfidence: ViolationConfidence }
  | { readonly verdict: Exclude<ReviewPolarity, 'violation'> }

/** How `submit_verdict` states each stored level. Its decoder is the inverse of this map (`submit-verdict.ts`). */
export function statedVerdictOf(confidence: VerdictConfidence): ReviewerStatement {
  switch (confidence) {
    case 'high':
    case 'medium':
      return { verdict: 'violation', violationConfidence: confidence }
    case 'low':
      return { verdict: 'inconclusive' }
    case 'open':
      return { verdict: 'intentionally_open' }
    default:
      return assertNever(confidence, 'VerdictConfidence')
  }
}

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

/**
 * What the one value that let an anonymous probe in is to the code that reads it. The wire of a checked secret equals that of
 * a believed name, so only the source tells them apart:
 *   - `secret`: the code compares it with a value it holds; a defect only where production source ships that value;
 *   - `claimed_identity`: the code takes it as who the caller is, without proof. The trust is the defect, and no source line
 *     holds the name.
 */
export const PRESENTED_VALUE_KINDS = ['secret', 'claimed_identity'] as const
export type PresentedValueKind = (typeof PRESENTED_VALUE_KINDS)[number]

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
  /** Offered only beside a gated credential (absent: not stated, which is held to the rule of a `secret`). */
  readonly presentedValue?: PresentedValueKind
  readonly citations: readonly SpanCitation[]
}

export type MalformedReplyReason =
  | 'not_an_object'
  | 'unexpected_key'
  | 'reasoning_not_string'
  | 'verdict_not_offered'
  /** A violation whose `violationConfidence` is missing or not one of the two offered. */
  | 'violation_confidence_not_offered'
  /** A `violationConfidence` beside a verdict that is no violation. */
  | 'violation_confidence_without_violation'
  | 'effect_data_class_not_offered'
  | 'presented_value_not_offered'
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
  /** The value the probe was let in by is not stated to be a claimed identity, and no literal of the cited production source. */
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

/**
 * Why a finding on a probe one value let in does not stand (`null`: it does). Only a believed identity needs no shipped
 * literal; the host gate and the live resubmission (`verdict-submissions.ts`) both ask here.
 */
export function presentedValueGapOf(
  { presentedValue = 'secret' }: Pick<ReviewerReply, 'presentedValue'>,
  checks: readonly SpanVerification[],
  credential: GatedCredential,
): string | null {
  switch (presentedValue) {
    case 'claimed_identity':
      return null
    case 'secret':
      return shippedCredentialGapOf(checks, credential)
    default:
      return assertNever(presentedValue, 'PresentedValueKind')
  }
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
  const shippedGap = presentedValueGapOf(reply, checks, premise.gatedCredential)
  if (shippedGap !== null) return gapOf('shipped_credential_unverified', shippedGap)
  return { kind: 'convicted', confidence, spans: [first, ...rest] }
}
