/**
 * Tier 2 **Judged** assessment ADT (advisory, not a kernel verdict) + the deterministic host gate that settles one blind Defense-Attorney reply.
 *
 * A Judged assessment is advisory corroboration, never wire proof: it never mints a Tier 1 Proven / `CONFIRMED`
 * finding, and its CI exit policy is the literal type `0` on every variant (a non-zero exit is a `tsc` error). The host
 * mints `judged` iff ALL of:
 *   - the reply chose `EXPLICIT_RESTRICTION_VIOLATED` from the per-call label permutation it was offered;
 *   - its `steelmanDefense` (written before the label) is non-empty after trimming;
 *   - it cites >= 1 span and EVERY cited span resolved at the run's pinned intake commit (`git show`) onto executable
 *     source (span-attestor);
 *   - the `$0` host wire gate (`wire-gate.ts`) passed on the witness snapshot.
 * Anything else settles `abstain` with the exact reason (fail closed; no partial credit for some verified spans).
 */
import { JUDGED_EXPORTED_TIER } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CitedSpan, SpanCitation, SpanVerification } from './span-attestor.ts'
import type { ExecutedBranchPolicy, RestrictionBasis } from './submit-verdict.ts'
import type { Tier2WireGateResult } from './wire-gate.ts'

export { JUDGED_EXPORTED_TIER } from '../../../lead.ts'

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

/** A structurally valid verdict call: the violation case and the steelman are argued before the label. */
export interface DefenseAttorneyReply {
  readonly violationCase: string
  readonly steelmanDefense: string
  /** The executed-branch policy fact the reply submitted (the span-claim check tests it against the cited bytes). */
  readonly executedBranchPolicy: ExecutedBranchPolicy
  /** The restriction basis the reply submitted (persisted on a `judged` verdict for post-run audit). */
  readonly restrictionBasis: RestrictionBasis
  readonly label: DefenseAttorneyLabel
  readonly citations: readonly SpanCitation[]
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

/** Tier 2 Judged: advisory, CI exit locked to `0`, never a Tier 1 Proven finding. */
export interface JudgedAssessment {
  readonly tier: 'judged'
  /** The exported tier token every operator-facing projection shows (`src/lead.ts#ExportedTier`). */
  readonly exportedTier: typeof JUDGED_EXPORTED_TIER
  readonly ciExitPolicy: 0
  readonly operation: string
  readonly label: 'EXPLICIT_RESTRICTION_VIOLATED'
  /** The reply's argued violation and the branch facts it convicted on (every conviction is auditable post-run). */
  readonly violationCase: string
  readonly executedBranchPolicy: ExecutedBranchPolicy
  readonly restrictionBasis: RestrictionBasis
  readonly steelmanDefense: string
  readonly citedSpans: readonly CitedSpan[]
  /** SHA-256 of the exact brief the attorney saw (system prompt + case file + label order). */
  readonly packetSha256: string
}

export type AbstainReason =
  | 'attorney_failed'
  | 'malformed_reply'
  | 'label_intentionally_open'
  | 'label_insufficient_evidence'
  | 'empty_steelman'
  | 'no_citation'
  | 'span_unverified'
  | 'wire_read_lacks_counterparty_data'
  | 'control_operation_mismatch'
  | 'wire_lacks_restriction_fact'

export interface AbstainAssessment {
  readonly tier: 'abstain'
  readonly ciExitPolicy: 0
  readonly operation: string
  readonly reason: AbstainReason
  readonly detail: string
  readonly packetSha256: string
}

export type Tier2Assessment = JudgedAssessment | AbstainAssessment

/** What the host gate settles: the attorney's outcome plus the intake-commit verification of every citation. */
export type AttorneyOutcome =
  | { readonly kind: 'failed'; readonly detail: string }
  | {
      readonly kind: 'malformed'
      readonly parse: Extract<ParsedDefenseAttorneyReply, { kind: 'malformed' }>
    }
  | {
      readonly kind: 'replied'
      readonly reply: DefenseAttorneyReply
      readonly checks: readonly SpanVerification[]
    }

export interface SettleInput {
  readonly operation: string
  readonly packetSha256: string
  readonly outcome: AttorneyOutcome
  /** The `$0` host wire gate over the witness snapshot (`wire-gate.ts`): a refusal can never settle `judged`. */
  readonly wireGate: Tier2WireGateResult
}

/** The deterministic host gate (pure): `judged` only on the full conjunction in the module comment. */
export function settleTier2Assessment(input: SettleInput): Tier2Assessment {
  const { operation, packetSha256, outcome } = input
  const abstain = (reason: AbstainReason, detail: string): AbstainAssessment => ({
    tier: 'abstain',
    ciExitPolicy: 0,
    operation,
    reason,
    detail,
    packetSha256,
  })
  switch (outcome.kind) {
    case 'failed':
      return abstain('attorney_failed', outcome.detail)
    case 'malformed':
      return abstain('malformed_reply', `${outcome.parse.reason}: ${outcome.parse.detail}`)
    case 'replied':
      break
    default:
      return assertNever(outcome, 'AttorneyOutcome')
  }
  const { reply, checks } = outcome
  switch (reply.label) {
    case 'INTENTIONALLY_OPEN_OR_UNSPECIFIED':
      return abstain('label_intentionally_open', reply.label)
    case 'INSUFFICIENT_EVIDENCE':
      return abstain('label_insufficient_evidence', reply.label)
    case 'EXPLICIT_RESTRICTION_VIOLATED':
      break
    default:
      return assertNever(reply.label, 'DefenseAttorneyLabel')
  }
  if (!input.wireGate.ok) return abstain(input.wireGate.reason, input.wireGate.detail)
  if (reply.steelmanDefense.trim().length === 0)
    return abstain('empty_steelman', 'steelmanDefense is blank')
  if (checks.length === 0 || checks.length !== reply.citations.length)
    return abstain('no_citation', `${reply.citations.length} citations, ${checks.length} checks`)
  const verified: CitedSpan[] = []
  for (const check of checks) {
    if (check.kind === 'rejected') {
      const { path, startLine, endLine } = check.citation
      return abstain('span_unverified', `${path}:${startLine}-${endLine}: ${check.reason}`)
    }
    verified.push(check.span)
  }
  return {
    tier: 'judged',
    exportedTier: JUDGED_EXPORTED_TIER,
    ciExitPolicy: 0,
    operation,
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    violationCase: reply.violationCase,
    executedBranchPolicy: reply.executedBranchPolicy,
    restrictionBasis: reply.restrictionBasis,
    steelmanDefense: reply.steelmanDefense,
    citedSpans: verified,
    packetSha256,
  }
}
