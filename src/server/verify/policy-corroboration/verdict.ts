/**
 * Tier 2 **Judged** assessment ADT (advisory, not a kernel verdict) + the deterministic host gate that settles one blind Defense-Attorney reply.
 *
 * A Judged assessment is advisory corroboration, never wire proof: it never mints a Tier 1 Proven / `CONFIRMED`
 * finding, and its CI exit policy is the literal type `0` on every variant (a non-zero exit is a `tsc` error). The host
 * mints `judged` iff ALL of:
 *   - the shared conviction gate held (`reviewer-reply.ts#settleAdjudicatedConviction`): the convicting label
 *     and fact tuple, a non-blank case and steelman, >= 1 cited span with EVERY one
 *     resolved at the run's pinned intake commit onto executable source, a verified `restriction` span,
 *     a `consistent` span-claim check, and, on a shipped credential, the presented value found as a literal of the cited
 *     production source (`shipped-credential-literal.ts`);
 *   - the `$0` thin wire (`thin-wire-effect.ts`) sealed a LIVE effect on the witness snapshot: a success status alone
 *     (`served_only`) never mints one, whatever the reviewer concluded;
 *   - the written record was not the actor's own where the stated basis spares its owner (`actorOwnsRestrictedRecord`), and
 *     one that was carries the verified class of its defect (`own-record-defect.ts`);
 *   - a read carries a verified quote of the restricted data it disclosed (`read-impact.ts`).
 * Anything else settles `abstain` with the exact reason (fail closed; no partial credit for some verified spans).
 */
import { LIVE_VERIFIED_EXPORTED_TIER } from '../../../lead.ts'
import type { PolicyCorroboratedVerdict } from '../../../shared/brands.ts'
import type { EffectDataClass } from '../../../shared/cvss-v31.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ActorOwnerRelation } from './actor-standing.ts'
import type { CaseBody } from './blindness.ts'
import type { CasePreWriteOwner } from './case-doc.ts'
import { verifiedCitedDefectClassOf } from './cited-defect-class.ts'
import { attestedDataClassOf } from './effect-data-class.ts'
import {
  namesOwnRecordDefect,
  owesOwnRecordDefect,
  writtenRecordOwnerOf,
} from './own-record-defect.ts'
import { readImpactGapOf, readImpactOf } from './read-impact.ts'
import {
  settleAdjudicatedConviction,
  type AdjudicatedOutcome,
  type ConvictionGapReason,
} from './reviewer-reply.ts'
import type { CitedSpan } from './span-attestor.ts'
import {
  unprovedWireOf,
  type LiveEffectWitness,
  type ThinWireRefusalReason,
  type ThinWireSettlement,
} from './thin-wire-effect.ts'
import type { ReviewPremise, SourceReviewFacts } from './verdict-facts-shared.ts'

export { LIVE_VERIFIED_EXPORTED_TIER } from '../../../lead.ts'
export {
  DEFENSE_ATTORNEY_LABELS,
  type AdjudicatedOutcome,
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
  readonly citedSpans: readonly [CitedSpan, ...CitedSpan[]]
  /** The host-sealed effect the conviction is about. */
  readonly effect: LiveEffectWitness
  /** What the effect reached, as the host attests it (`attestedDataClassOf`), never as the reviewer claims it. */
  readonly effectDataClass: EffectDataClass
  /** The defect class the cited source shows, as the host attests it (absent: none, and the lead's own class stands). */
  readonly verifiedCitedDefectClass?: string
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
  | ConvictionGapReason
  /** The probe left no live effect: the intake never argues it. */
  | 'effect_served_only'
  /** The written record was the actor's own, and the conviction rests on whose record it was. */
  | 'actor_owns_record'
  /** The written record was the actor's own, and no cited line was verified to show another defect than cross-user access. */
  | 'own_record_defect_unverified'
  /** A read, and no quote was verified to show the restricted data it disclosed. */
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
  readonly outcome: AdjudicatedOutcome
  /** What the host fixed about the review: the decoded request and the refusals an acquittal answers. */
  readonly premise: ReviewPremise
  /** The pinned intake commit every cited span must have been read at. */
  readonly intakeCommitSha: string
  /** The `$0` thin wire over the witness snapshot: only a `live_effect` can settle `judged`. */
  readonly thinWire: ThinWireSettlement
  /** Whose record a write probe changed, as the reviewed case file stated it. */
  readonly preWriteOwner: CasePreWriteOwner | 'none'
  /** The probe's own recorded response, as the span-claim check was shown it: what a read may quote. */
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

/**
 * A write to a record that was the actor's own, convicted on a read restriction: a scope that hides other principals'
 * records withholds nothing from their owner. A conviction on a restriction of the same action stands (an owner may still
 * lack the role to delete a record or to raise its own), and so does one on a write that moves the record elsewhere, or on
 * a record whose read the application refused its own owner (`is_owner_refused_read`): that restriction covers the owner.
 * Another principal's authentication material is never on a record that certainly named the actor alone, wherever the write
 * moves it, unless the host saw the write open access that owning the record does not explain (`ownershipMayExplain`). A raised privilege of the actor's own is on its own record by definition, so ownership answers nothing there.
 * `may_be_owner` stays the reviewer's: a role id may equal the actor's own.
 */
function actorOwnsRestrictedRecord(
  { preWriteOwner, thinWire }: Pick<SettleInput, 'preWriteOwner' | 'thinWire'>,
  { restrictionBasis }: Pick<SourceReviewFacts, 'restrictionBasis'>,
): boolean {
  if (preWriteOwner === 'none') return false
  switch (restrictionBasis) {
    case 'same_entity_read_restricted':
      return preWriteOwner.actor === 'is_owner'
    case 'cross_principal_auth_material':
      return ownershipMayExplain(thinWire) && isCertainOwner(preWriteOwner.actor)
    case 'self_privilege_elevation':
    case 'same_entity_same_operation_restricted':
    case 'unescaped_stored_sink':
    case 'shipped_source_credential':
    case 'explicit_read_grant_or_write_only':
    case 'narrower_dedicated_surface':
    case 'other_operation_kind_only':
    case 'different_entity_only':
    case 'none':
      return false
    default:
      return assertNever(restrictionBasis, 'RestrictionBasis')
  }
}

/**
 * Whether owning the written record may account for what the wire shows. It accounts neither for access the application had
 * refused before the write, nor for a sign-in to another principal's account, nor for what an issued credential opened.
 */
function ownershipMayExplain(thinWire: ThinWireSettlement): boolean {
  if (thinWire.kind !== 'live_effect') return true
  const { effect } = thinWire
  switch (effect.kind) {
    case 'authority_gain':
      // Whoever holds a record may close it to others; nobody's ownership opens what the application refused.
      return effect.change === 'read_withdrawn'
    case 'credential_takeover':
    case 'minted_credential_reach':
      return false
    case 'disclosure':
    case 'state_delta':
    case 'stored_sink_execution':
      return true
    default:
      return assertNever(effect, 'LiveEffectWitness')
  }
}

/** The host settled that the record named the actor and no other recorded persona. */
function isCertainOwner(actor: ActorOwnerRelation): boolean {
  switch (actor) {
    case 'is_owner':
    case 'is_owner_refused_read':
    case 'is_owner_moving_record':
      return true
    case 'may_be_owner':
    case 'is_not_owner':
    case 'unstated':
      return false
    default:
      return assertNever(actor, 'ActorOwnerRelation')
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
      return abstain('malformed_reply', `${outcome.parse.reason}: ${outcome.parse.detail}`)
    case 'replied':
      break
    default:
      return assertNever(outcome, 'AdjudicatedOutcome')
  }
  const { reply, checks, spanClaim } = outcome
  const conviction = settleAdjudicatedConviction({
    reply,
    checks,
    premise,
    intakeCommitSha,
    spanClaim,
  })
  // An acquittal keeps its own reason: the reviewer's answer outranks the wire's silence.
  if (reply.label !== 'EXPLICIT_RESTRICTION_VIOLATED' && conviction.kind === 'gap')
    return abstain(conviction.reason, conviction.detail)
  if (thinWire.kind !== 'live_effect') {
    const gap = thinWireGapOf(thinWire)
    return abstain(gap.reason, gap.detail)
  }
  if (conviction.kind === 'gap') return abstain(conviction.reason, conviction.detail)
  if (actorOwnsRestrictedRecord(input, reply))
    return abstain('actor_owns_record', 'the record named the actor itself before the write')
  const impactGap = readImpactGapOf(
    readImpactOf(premise, thinWire.effect),
    spanClaim,
    checks,
    input.probeResponse,
  )
  if (impactGap !== null) return abstain('read_impact_unquoted', impactGap)
  const verifiedCitedDefectClass = verifiedCitedDefectClassOf(reply, checks, spanClaim)
  if (
    owesOwnRecordDefect(writtenRecordOwnerOf(input.preWriteOwner), reply.restrictionBasis) &&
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
    violationCase: reply.violationCase,
    platformGlobalAuthority: reply.platformGlobalAuthority,
    executedBranchData: reply.executedBranchData,
    executedBranchPolicy: reply.executedBranchPolicy,
    restrictionBasis: reply.restrictionBasis,
    requirementBasis: reply.requirementBasis,
    steelmanDefense: reply.steelmanDefense,
    citedSpans: conviction.spans,
    effect: thinWire.effect,
    effectDataClass: attestedDataClassOf(reply, checks, spanClaim),
    ...(verifiedCitedDefectClass === undefined ? {} : { verifiedCitedDefectClass }),
    packetSha256,
  }
  return judged as JudgedAssessment
}
