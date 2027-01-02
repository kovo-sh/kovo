/**
 * Tier 2 **Judged** assessment ADT (advisory, not a kernel verdict) + the deterministic host gate that settles one blind reviewer's reply.
 *
 * A Judged assessment is advisory corroboration, never wire proof: it never mints a Tier 1 Proven / `CONFIRMED`
 * finding, and its CI exit policy is the literal type `0` on every variant (a non-zero exit is a `tsc` error). The host
 * mints `judged`, carrying the reviewer's `high` confidence, iff ALL of:
 *   - the shared conviction gate held (`reviewer-reply.ts#settleAdjudicatedConviction`): a surfaced confidence, non-blank
 *     reasoning, >= 1 cited span with EVERY one resolved at the run's pinned intake commit onto executable source, and, where
 *     one presented value let the probe in, that value found as a literal of the cited production source
 *     (`shipped-credential-literal.ts`);
 *   - the `$0` thin wire (`thin-wire-effect.ts`) sealed a LIVE effect on the witness snapshot: an answer that is only
 *     `served_only` never mints one, whatever the reviewer concluded. An access-control write answered `2xx` is one
 *     (`accepted_write`), and the assessment keeps saying that nobody saw it change anything;
 *   - a write to the actor's own record carries the verified class of its defect (`own-record-defect.ts`);
 *   - a read shows disclosed data in a cited executable line or the probe's own response, and an accepted write cites an
 *     executable line, for its response shows no change (`read-impact.ts`).
 * Anything else settles `abstain` with the exact reason (fail closed; no partial credit for some verified spans).
 */
import { LIVE_VERIFIED_EXPORTED_TIER } from '../../../lead.ts'
import type { PolicyCorroboratedVerdict } from '../../../shared/brands.ts'
import type { EffectDataClass } from '../../../shared/cvss-v31.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CaseBody } from './blindness.ts'
import type { CasePreWriteOwner } from './case-doc.ts'
import { verifiedCitedDefectClassOf } from './cited-defect-class.ts'
import { attestedDataClassOf } from './effect-data-class.ts'
import { isOwnRecord, namesOwnRecordDefect, writtenRecordOwnerOf } from './own-record-defect.ts'
import { readImpactGapOf, readImpactOf } from './read-impact.ts'
import {
  settleAdjudicatedConviction,
  surfacedConfidenceOf,
  type AttorneyOutcome,
  type ConvictionGapReason,
  type SurfacedConfidence,
} from './reviewer-reply.ts'
import type { CitedSpan } from './span-attestor.ts'
import {
  unprovedWireOf,
  type LiveEffectWitness,
  type ThinWireRefusalReason,
  type ThinWireSettlement,
} from './thin-wire-effect.ts'
import type { ReviewPremise } from './verdict-facts-shared.ts'

export { LIVE_VERIFIED_EXPORTED_TIER } from '../../../lead.ts'
export {
  VERDICT_CONFIDENCES,
  type AttorneyOutcome,
  type ConfidenceOrder,
  type ParsedReviewerReply,
  type ReviewerReply,
  type SurfacedConfidence,
  type VerdictConfidence,
} from './reviewer-reply.ts'

/** The facts a Tier 2 Judged assessment carries beside its brand (`tier: 'judged'`, `ciExitPolicy: 0`). */
export interface JudgedAssessmentFacts {
  /** The exported tier token every operator-facing projection shows (`src/lead.ts#ExportedTier`). */
  readonly exportedTier: typeof LIVE_VERIFIED_EXPORTED_TIER
  readonly operation: string
  /** The one value the stored row's label column takes (`policy-corroborated-assessments.ts`). */
  readonly label: 'EXPLICIT_RESTRICTION_VIOLATED'
  readonly confidence: SurfacedConfidence
  readonly reasoning: string
  readonly citedSpans: readonly [CitedSpan, ...CitedSpan[]]
  /** The host-sealed effect the conviction is about. */
  readonly effect: LiveEffectWitness
  /** What the effect reached, as claimed beside a verified citation (`attestedDataClassOf`). */
  readonly effectDataClass: EffectDataClass
  /** The defect class proposed beside a verified citation (absent: none, and the lead's own class stands). */
  readonly verifiedCitedDefectClass?: string
  /** SHA-256 of the exact brief the attorney saw (system prompt + case file + confidence order). */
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
  | ConvictionGapReason
  /** The probe left no live effect: the intake never argues it. */
  | 'effect_served_only'
  /** The written record was the actor's own, and the reviewer never named a defect other than cross-user access. */
  | 'actor_owns_record'
  /** The written record was the actor's own, and the defect the conviction names is not one its cited lines verify. */
  | 'own_record_defect_unverified'
  /** A read whose cited lines and response show no disclosed data, or an accepted write with no executable line cited. */
  | 'read_impact_unquoted'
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
  /** What the host fixed about the review. */
  readonly premise: ReviewPremise
  /** The pinned intake commit every cited span must have been read at. */
  readonly intakeCommitSha: string
  /** The `$0` thin wire over the witness snapshot: only a `live_effect` can settle `judged`. */
  readonly thinWire: ThinWireSettlement
  /** Whose record a write probe changed, as the reviewed case file stated it. */
  readonly preWriteOwner: CasePreWriteOwner | 'none'
  /** The probe's own recorded response, as the case file holds it: where a read's disclosed data may stand. */
  readonly probeResponse: CaseBody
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
        detail: `status ${unprovedWireOf(thinWire.witness)}`,
      }
    default:
      return assertNever(thinWire, 'ThinWireSettlement')
  }
}

/** The deterministic host gate (pure): `judged` only on the full conjunction in the module comment. */
export function settleTier2Assessment(input: SettleInput): Tier2Assessment {
  const { operation, packetSha256, outcome, premise, intakeCommitSha, thinWire } = input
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
      // A readable conviction that the host's own record of the owner answers, not an unusable reply.
      if (outcome.parse.reason === 'own_record_defect_unstated')
        return abstain(
          'actor_owns_record',
          `the record named the actor itself before the write, and the stated defect class is ${outcome.parse.detail}`,
        )
      return abstain('malformed_reply', `${outcome.parse.reason}: ${outcome.parse.detail}`)
    case 'replied':
      break
    default:
      return assertNever(outcome, 'AdjudicatedOutcome')
  }
  const { reply, checks } = outcome
  const conviction = settleAdjudicatedConviction({ reply, checks, premise, intakeCommitSha })
  // A dropped level keeps its own reason: the reviewer's answer outranks the wire's silence.
  if (surfacedConfidenceOf(reply.confidence) === null && conviction.kind === 'gap')
    return abstain(conviction.reason, conviction.detail)
  if (thinWire.kind !== 'live_effect') {
    const gap = thinWireGapOf(thinWire)
    return abstain(gap.reason, gap.detail)
  }
  if (conviction.kind === 'gap') return abstain(conviction.reason, conviction.detail)
  const impactGap = readImpactGapOf(
    readImpactOf(premise, thinWire.effect),
    checks,
    input.probeResponse,
  )
  if (impactGap !== null) return abstain('read_impact_unquoted', impactGap)
  const verifiedCitedDefectClass = verifiedCitedDefectClassOf(reply, checks)
  if (
    isOwnRecord(writtenRecordOwnerOf(input.preWriteOwner, thinWire.effect)) &&
    !namesOwnRecordDefect(verifiedCitedDefectClass)
  )
    return abstain(
      'own_record_defect_unverified',
      `the record named the actor itself before the write, and the verified defect class is ${verifiedCitedDefectClass ?? 'none'}`,
    )
  // The single mint of the Tier 2 brand, reached only after the full conjunction above held (the literal is typed
  // first, so a missing or misspelled fact is a `tsc` error rather than hidden by the brand assertion).
  const judged: JudgedAssessmentFacts & Pick<JudgedAssessment, 'tier' | 'ciExitPolicy'> = {
    tier: 'judged',
    exportedTier: LIVE_VERIFIED_EXPORTED_TIER,
    ciExitPolicy: 0,
    operation,
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    confidence: conviction.confidence,
    reasoning: reply.reasoning,
    citedSpans: conviction.spans,
    effect: thinWire.effect,
    effectDataClass: attestedDataClassOf(reply, checks),
    ...(verifiedCitedDefectClass === undefined ? {} : { verifiedCitedDefectClass }),
    packetSha256,
  }
  return judged as JudgedAssessment
}
