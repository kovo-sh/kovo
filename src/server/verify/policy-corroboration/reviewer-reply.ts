/**
 * What ONE blind review conversation answers, whichever case it was shown: the three labels, the decoded `submit_verdict`
 * reply, and the reply's own gap (label, steelman, citations). Neutral by construction: it imports no tier file, so the
 * Tier 2 gate (`verdict.ts`) and the Tier 3 mint (`tier3-verdict-mint.ts`) read one reply without importing each other
 * (guard: `scripts/static-invariants/tier3-source-evidence-isolation.mts`, `NEUTRAL_HELPERS`).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { CitedSpan, SpanVerification } from './span-attestor.ts'
import type { RoledCitation, SourceReviewFacts } from './verdict-facts-shared.ts'

/** The three labels the Defense-Attorney chooses from (offered in a per-call host-drawn permutation). */
export const DEFENSE_ATTORNEY_LABELS = Object.freeze([
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'EXPLICIT_RESTRICTION_VIOLATED',
  'INSUFFICIENT_EVIDENCE',
] as const)
export type DefenseAttorneyLabel = (typeof DEFENSE_ATTORNEY_LABELS)[number]
/** One permutation of all three labels: exactly the order the `submit_verdict` schema offered them in. */
export type LabelPermutation = readonly [
  DefenseAttorneyLabel,
  DefenseAttorneyLabel,
  DefenseAttorneyLabel,
]

/**
 * A structurally valid verdict call: the violation case and the steelman are argued before the label. Its
 * structured facts (`SourceReviewFacts`) are kept whole: the span-claim check tests each against the cited bytes, and a
 * `judged` verdict persists each for post-run audit.
 */
export interface DefenseAttorneyReply extends SourceReviewFacts {
  readonly violationCase: string
  readonly steelmanDefense: string
  readonly label: DefenseAttorneyLabel
  readonly citations: readonly RoledCitation[]
}

export type MalformedReplyReason =
  | 'not_an_object'
  | 'label_before_steelman'
  | 'unexpected_key'
  | 'violation_case_not_string'
  | 'steelman_not_string'
  | 'label_not_offered'
  | 'citations_not_array'
  | 'citation_malformed'

export type ParsedDefenseAttorneyReply =
  | { readonly kind: 'parsed'; readonly reply: DefenseAttorneyReply }
  | { readonly kind: 'malformed'; readonly reason: MalformedReplyReason; readonly detail: string }

/** What a host gate settles: the reviewer's outcome plus the intake-commit verification of every citation. */
export type AttorneyOutcome =
  | { readonly kind: 'failed'; readonly detail: string }
  | {
      readonly kind: 'malformed'
      readonly parse: Extract<ParsedDefenseAttorneyReply, { kind: 'malformed' }>
    }
  | {
      readonly kind: 'replied'
      readonly reply: DefenseAttorneyReply
      /** One check per `reply.citations` entry, in the same order. */
      readonly checks: readonly SpanVerification[]
    }

/** Why a reply convicts nothing on its own (either tier abstains with this code). */
export type ReplyGapReason =
  | 'label_intentionally_open'
  | 'label_insufficient_evidence'
  | 'empty_steelman'
  | 'no_citation'
  | 'span_unverified'

/** The reply's own gap (label, steelman, citations), or every citation verified. */
export function replyGapOf(
  reply: DefenseAttorneyReply,
  checks: readonly SpanVerification[],
):
  | { readonly reason: ReplyGapReason; readonly detail: string }
  | { readonly verified: readonly CitedSpan[] } {
  switch (reply.label) {
    case 'INTENTIONALLY_OPEN_OR_UNSPECIFIED':
      return { reason: 'label_intentionally_open', detail: reply.label }
    case 'INSUFFICIENT_EVIDENCE':
      return { reason: 'label_insufficient_evidence', detail: reply.label }
    case 'EXPLICIT_RESTRICTION_VIOLATED':
      break
    default:
      return assertNever(reply.label, 'DefenseAttorneyLabel')
  }
  if (reply.steelmanDefense.trim().length === 0)
    return { reason: 'empty_steelman', detail: 'steelmanDefense is blank' }
  if (checks.length === 0 || checks.length !== reply.citations.length)
    return {
      reason: 'no_citation',
      detail: `${reply.citations.length} citations, ${checks.length} checks`,
    }
  const verified: CitedSpan[] = []
  for (const check of checks) {
    if (check.kind === 'rejected') {
      const { path, startLine, endLine } = check.citation
      return {
        reason: 'span_unverified',
        detail: `${path}:${startLine}-${endLine}: ${check.reason}`,
      }
    }
    verified.push(check.span)
  }
  return { verified }
}
