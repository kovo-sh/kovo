/**
 * How each case of one review pass ended (`attorney-runner.ts`): the settled outcomes, and what the run timeline says
 * about each.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { TurnOverBudgetError } from '../../core/budgets/turn-gate.ts'
import type { ReviewEnd, SettledReview } from '../../observability/post-loop-review.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { SealedAcquittalKey } from './acquittal-cache.ts'
import type { HostReviewFault } from './host-review-fault.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import type { SourceReviewExclusion } from './unified-intake.ts'
import type { AbstainAssessment } from './verdict.ts'
import { SOURCE_FACT_KEYS } from './verdict-facts-shared.ts'

/** One lead's settled abstain: the host assessment plus the attorney's decoded reply (`null`: failed / malformed). */
export interface LeadAbstention {
  readonly lead: StoredVerificationLead
  readonly assessment: AbstainAssessment
  readonly reply: DefenseAttorneyReply | null
  /** The observed denials its case file showed the reviewer (`null`: no case file was built). */
  readonly observedDenialCount: number | null
  /** How many recorded exchanges that case file left out, and told the reviewer of (`null`: no case file was built). */
  readonly omittedExchangeCount: number | null
  /** Which of them (`r<n>`) the conversation behind `reply` read (`null`: it settled no reply). */
  readonly retrievedExchangeIds: readonly string[] | null
  /** The cache key of a sealed `label_intentionally_open` acquittal; `null` for any other abstain. */
  readonly acquittalKey: SealedAcquittalKey | null
}

/** The reply half of an abstain event (`null` fields: the conversation settled no reply). */
const replyDetailOf = (reply: DefenseAttorneyReply | null): Record<string, unknown> => ({
  label: reply?.label ?? null,
  violationCase: reply?.violationCase ?? null,
  ...Object.fromEntries(SOURCE_FACT_KEYS.map(key => [key, reply?.[key] ?? null])),
  addressedDenials: reply?.addressedDenials ?? null,
  acquittalGrant: reply?.acquittalGrant ?? null,
  primaryEntity: reply?.primaryEntity ?? null,
  effectDataClass: reply?.effectDataClass ?? null,
  citedDefectClass: reply?.citedDefectClass ?? null,
  steelmanDefense: reply?.steelmanDefense ?? null,
  missingFact: reply?.missingFact ?? null,
  citations: reply?.citations ?? null,
})

/** What the run timeline records of a sealed effect's abstain. */
export const sealedAbstainDetailOf = ({
  lead,
  assessment,
  reply,
  observedDenialCount,
  omittedExchangeCount,
  retrievedExchangeIds,
  acquittalKey,
}: LeadAbstention) => ({
  review: 'sealed_effect',
  leadId: lead.id,
  operation: assessment.operation,
  reason: assessment.reason,
  detail: assessment.detail,
  packetSha256: assessment.packetSha256,
  // What the case file showed after the selection; `0` is visible (`null`: no case file was built).
  observedDenialCount,
  omittedExchangeCount,
  retrievedExchangeIds,
  acquittalKey,
  ...replyDetailOf(reply),
  ciExitPolicy: assessment.ciExitPolicy,
})

/** The host error that ended one lead's review: which lead, the step that threw, and what it threw. */
export interface LeadFault {
  readonly leadId: string
  /** `settlement`: the store or the host refused to record how the case ended. */
  readonly stage: HostReviewFault['stage'] | 'settlement'
  readonly detail: string
}

export type LeadJudgedOutcome =
  | { readonly kind: 'judged' }
  /** Convicted, and the row of `reviewedAs` already stands for its root cause (`disclosure-root-cause.ts`). */
  | { readonly kind: 'same_root_cause'; readonly reviewedAs: string }
  | { readonly kind: 'abstain'; readonly abstention: LeadAbstention }
  | {
      readonly kind: 'source_excluded'
      readonly reason: SourceReviewExclusion
      /** What the host recorded behind it (`exclusionDetailOf`). */
      readonly detail: string | null
    }
  | { readonly kind: 'suspected'; readonly reason: 'snapshot_unresolved' }
  | { readonly kind: 'unsettled'; readonly reason: 'wall_exhausted' | 'not_paid' }
  | { readonly kind: 'faulted'; readonly reason: 'lead_fault'; readonly fault: LeadFault }

/** A case that settled `abstain`. */
export type AbstainedOutcome = Extract<LeadJudgedOutcome, { kind: 'abstain' }>

export const WALL_EXHAUSTED: LeadJudgedOutcome = { kind: 'unsettled', reason: 'wall_exhausted' }
/** The run's budget had no money left to judge the case, or to finish judging it. */
export const NOT_PAID: LeadJudgedOutcome = { kind: 'unsettled', reason: 'not_paid' }
export const unpaidError = (): Error =>
  new TurnOverBudgetError('The budget had no money left to judge this case.')
export const leadFaulted = (fault: LeadFault): LeadJudgedOutcome => ({
  ...{ kind: 'faulted', reason: 'lead_fault', fault },
})
/** A lead whose settlement threw `error`. A store error's own text repeats the whole row, so its cause is named instead. */
export const settlementFaulted = (leadId: string, error: unknown): LeadJudgedOutcome => {
  const root = error instanceof Error && error.cause instanceof Error ? error.cause : error
  const detail = root instanceof Error ? root.message : String(root)
  return leadFaulted({ leadId, stage: 'settlement', detail })
}

export const outcomeKey = (o: LeadJudgedOutcome): string => {
  switch (o.kind) {
    case 'judged':
    case 'same_root_cause':
      return o.kind
    case 'abstain':
      return `abstain.${o.abstention.assessment.reason}`
    case 'source_excluded':
    case 'suspected':
    case 'unsettled':
    case 'faulted':
      return `${o.kind}.${o.reason}`
    default:
      return assertNever(o, 'LeadJudgedOutcome')
  }
}

/** What the abstain of a case a reviewer argued means: an answer, a dropped flaw, or no usable answer at all. */
function abstainedReviewOf(reason: AbstainAssessment['reason'], detail: string): SettledReview {
  switch (reason) {
    case 'label_intentionally_open':
      return { kind: 'no_violation' }
    case 'label_insufficient_evidence':
    // An acquittal without its evidence decides nothing, and it was never a conviction.
    case 'acquittal_conflict_unaddressed':
    case 'acquittal_uncited':
    case 'acquittal_grant_unstated':
    case 'acquittal_grant_off_claim':
    case 'acquittal_privilege_ceiling_unverified':
    case 'acquittal_policy_disclaimer_unverified':
      return { kind: 'not_enough_evidence' }
    case 'attorney_failed':
    case 'malformed_reply':
      return { kind: 'failed_unusable_reply', reason, detail }
    // The reviewer submitted a conviction, and the host withheld it.
    case 'empty_steelman':
    case 'no_citation':
    case 'span_unverified':
    case 'blank_argument':
    case 'fact_rejected':
    case 'no_restriction_span':
    case 'entity_unnamed':
    case 'shipped_credential_unverified':
    case 'span_claim_mismatch':
    case 'span_claim_not_established':
    case 'span_claim_decode_failed':
    case 'effect_served_only':
    case 'actor_owns_record':
    case 'own_record_defect_unverified':
    case 'read_impact_unquoted':
    case 'probe_unrecorded':
    case 'probe_not_served':
    case 'intervening_state_pollution':
    case 'anonymous_public_object':
    case 'own_object_disclosed':
    case 'wire_read_lacks_counterparty_data':
    case 'db_sensor_confirmed_noop':
      return { kind: 'verdict_dropped', reason, detail }
    default:
      return assertNever(reason, 'AbstainReason')
  }
}

/** How a case that had a brief left the pass, for the run timeline. `signal` is the pass's own. */
export function reviewEndOf(outcome: LeadJudgedOutcome, signal: AbortSignal): ReviewEnd {
  const settled = (result: SettledReview): ReviewEnd => ({ kind: 'settled', result })
  switch (outcome.kind) {
    case 'judged':
    case 'same_root_cause':
      return settled({ kind: 'flaw_seen_live' })
    case 'abstain': {
      const { reason, detail } = outcome.abstention.assessment
      return settled(abstainedReviewOf(reason, detail))
    }
    case 'source_excluded':
      return settled({ kind: 'skipped', reason: outcome.reason, detail: outcome.detail })
    case 'suspected':
      return settled({ kind: 'skipped', reason: outcome.reason, detail: null })
    case 'unsettled':
      return outcome.reason === 'not_paid'
        ? { kind: 'not_paid', error: unpaidError() }
        : { kind: 'aborted', reason: signal.reason }
    case 'faulted':
      return { kind: 'faulted' }
    default:
      return assertNever(outcome, 'LeadJudgedOutcome')
  }
}
