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
import { replyGapOf, type AttorneyOutcome, type ReplyGapReason } from './reviewer-reply.ts'
import type { CitedSpan } from './span-attestor.ts'
import type {
  LiveEffectWitness,
  ThinWireRefusalReason,
  ThinWireSettlement,
} from './thin-wire-effect.ts'
import type { SourceReviewFacts } from './verdict-facts-shared.ts'

export { LIVE_VERIFIED_EXPORTED_TIER } from '../../../lead.ts'
export {
  DEFENSE_ATTORNEY_LABELS,
  replyGapOf,
  type AttorneyOutcome,
  type DefenseAttorneyLabel,
  type DefenseAttorneyReply,
  type LabelPermutation,
  type ParsedDefenseAttorneyReply,
} from './reviewer-reply.ts'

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
  | ReplyGapReason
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
