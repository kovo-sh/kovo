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
 *   - the `$0` thin wire (`thin-wire-effect.ts`) sealed a LIVE effect on the witness snapshot: a success status alone
 *     (`served_only`) never mints one, whatever the reviewer concluded.
 * Anything else settles `abstain` with the exact reason (fail closed; no partial credit for some verified spans).
 */
import { LIVE_VERIFIED_EXPORTED_TIER } from '../../../lead.ts'
import type { PolicyCorroboratedVerdict } from '../../../shared/brands.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CitedSpan, SpanVerification } from './span-attestor.ts'
import type {
  LiveEffectWitness,
  ThinWireRefusalReason,
  ThinWireSettlement,
} from './thin-wire-effect.ts'
import type { RoledCitation, SourceReviewFacts } from './verdict-facts-shared.ts'

export { LIVE_VERIFIED_EXPORTED_TIER } from '../../../lead.ts'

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

/** The facts a Tier 2 Judged assessment carries beside its brand (`tier: 'judged'`, `ciExitPolicy: 0`). */
export interface JudgedAssessmentFacts extends SourceReviewFacts {
  /** The exported tier token every operator-facing projection shows (`src/lead.ts#ExportedTier`). */
  readonly exportedTier: typeof LIVE_VERIFIED_EXPORTED_TIER
  readonly operation: string
  readonly label: 'EXPLICIT_RESTRICTION_VIOLATED'
  /** The reply's argued violation and the branch facts it convicted on (every conviction is auditable post-run). */
  readonly violationCase: string
  readonly steelmanDefense: string
  readonly citedSpans: readonly CitedSpan[]
  /** The host-sealed effect the conviction is about. */
  readonly effect: LiveEffectWitness
  /** SHA-256 of the exact brief the attorney saw (system prompt + case file + label order). */
  readonly packetSha256: string
}

/**
 * Tier 2 Judged: advisory, CI exit locked to `0`, never a Tier 1 Proven finding. Branded `PolicyCorroboratedVerdict`,
 * minted only by `settleTier2Assessment` below, so the judged store never accepts a structurally forged row.
 */
export type JudgedAssessment = PolicyCorroboratedVerdict<JudgedAssessmentFacts>

export type AbstainReason =
  | 'attorney_failed'
  | 'malformed_reply'
  | 'label_intentionally_open'
  | 'label_insufficient_evidence'
  | 'empty_steelman'
  | 'no_citation'
  | 'span_unverified'
  /** The fresh-context check found the argued facts contradicted by the cited lines or the probe. */
  | 'span_claim_mismatch'
  /** That check returned no usable report. */
  | 'span_claim_check_failed'
  /** The probe left no live effect: only a source review (Tier 3) may argue it. */
  | 'effect_served_only'
  | ThinWireRefusalReason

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
  /** The `$0` thin wire over the witness snapshot: only a `live_effect` can settle `judged`. */
  readonly thinWire: ThinWireSettlement
}

type Gap = { readonly reason: AbstainReason; readonly detail: string }

/** Why a snapshot without a live effect can never settle `judged` (known before any reviewer is asked). */
export function thinWireGapOf(
  thinWire: Exclude<ThinWireSettlement, { readonly kind: 'live_effect' }>,
): Gap {
  switch (thinWire.kind) {
    case 'refused':
      return { reason: thinWire.reason, detail: thinWire.detail }
    case 'source_only':
      return {
        reason: 'effect_served_only',
        detail: `status ${thinWire.witness.status} with no disclosed data and no observed state change`,
      }
    default:
      return assertNever(thinWire, 'ThinWireSettlement')
  }
}

/** The reply's own gap (label, steelman, citations), or every citation verified. */
export function replyGapOf(
  reply: DefenseAttorneyReply,
  checks: readonly SpanVerification[],
): Gap | { readonly verified: readonly CitedSpan[] } {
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
  const settled = replyGapOf(reply, checks)
  // An acquittal keeps its own reason: the reviewer's answer outranks the wire's silence.
  if (reply.label !== 'EXPLICIT_RESTRICTION_VIOLATED' && 'reason' in settled)
    return abstain(settled.reason, settled.detail)
  const { thinWire } = input
  if (thinWire.kind !== 'live_effect') {
    const gap = thinWireGapOf(thinWire)
    return abstain(gap.reason, gap.detail)
  }
  if ('reason' in settled) return abstain(settled.reason, settled.detail)
  // The single mint of the Tier 2 brand, reached only after the full conjunction above held (the literal is typed
  // first, so a missing or misspelled fact is a `tsc` error rather than hidden by the brand assertion).
  const judged: JudgedAssessmentFacts & Pick<JudgedAssessment, 'tier' | 'ciExitPolicy'> = {
    tier: 'judged',
    exportedTier: LIVE_VERIFIED_EXPORTED_TIER,
    ciExitPolicy: 0,
    operation,
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    violationCase: reply.violationCase,
    platformGlobalAuthority: reply.platformGlobalAuthority,
    executedBranchData: reply.executedBranchData,
    executedBranchPolicy: reply.executedBranchPolicy,
    restrictionBasis: reply.restrictionBasis,
    requirementBasis: reply.requirementBasis,
    steelmanDefense: reply.steelmanDefense,
    citedSpans: settled.verified,
    effect: thinWire.effect,
    packetSha256,
  }
  return judged as JudgedAssessment
}
