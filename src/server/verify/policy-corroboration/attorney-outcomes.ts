/**
 * How each case of one review pass ended (`attorney-runner.ts`): the settled outcomes, what a settled review leaves a
 * later case on the same question, and what the run timeline says about each.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { ReviewEnd, SettledReview } from '../../observability/post-loop-review.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import type { SourceEvidenceSettlement } from './tier3-verdict-mint.ts'
import type { SourceReviewExclusion, SourceReviewSubject } from './unified-intake.ts'
import type { AbstainAssessment } from './verdict.ts'

/** One lead's settled abstain: the host assessment plus the attorney's decoded reply (`null`: failed / malformed). */
export interface LeadAbstention {
  readonly lead: StoredVerificationLead
  readonly assessment: AbstainAssessment
  readonly reply: DefenseAttorneyReply | null
  /** The observed denials its case file showed the reviewer (`null`: no case file was built). */
  readonly observedDenialCount: number | null
  /** The cache key of a `label_intentionally_open` acquittal; `null` for any other abstain. */
  readonly acquittalKey: string | null
}

/** One source-only case's settled abstain (`reply: null`: the conversation failed or its last call was malformed). */
export interface SourceAbstention {
  readonly subject: SourceReviewSubject
  readonly settlement: Extract<SourceEvidenceSettlement, { kind: 'abstain' }>
  readonly reply: DefenseAttorneyReply | null
  /** As on {@link LeadAbstention}. */
  readonly acquittalKey: string | null
}

export type LeadJudgedOutcome =
  | { readonly kind: 'judged' }
  | { readonly kind: 'abstain'; readonly abstention: LeadAbstention }
  | { readonly kind: 'source_evidenced' }
  | { readonly kind: 'source_abstain'; readonly abstention: SourceAbstention }
  | { readonly kind: 'source_excluded'; readonly reason: SourceReviewExclusion }
  | { readonly kind: 'suspected'; readonly reason: 'snapshot_unresolved' }
  | { readonly kind: 'unsettled'; readonly reason: 'wall_exhausted' }
  | { readonly kind: 'faulted'; readonly reason: 'lead_fault' }

/** A case that settled `abstain`, a sealed effect's or a source-only one's. */
export type AbstainedOutcome = Extract<LeadJudgedOutcome, { kind: 'abstain' | 'source_abstain' }>

export const WALL_EXHAUSTED: LeadJudgedOutcome = { kind: 'unsettled', reason: 'wall_exhausted' }
export const LEAD_FAULT: LeadJudgedOutcome = { kind: 'faulted', reason: 'lead_fault' }

export const outcomeKey = (o: LeadJudgedOutcome): string => {
  switch (o.kind) {
    case 'judged':
    case 'source_evidenced':
      return o.kind
    case 'abstain':
      return `abstain.${o.abstention.assessment.reason}`
    case 'source_abstain':
      return `source_abstain.${o.abstention.settlement.reason}`
    case 'source_excluded':
    case 'suspected':
    case 'unsettled':
    case 'faulted':
      return `${o.kind}.${o.reason}`
    default:
      return assertNever(o, 'LeadJudgedOutcome')
  }
}

/** What the settled sealed reviews of one operation and question (contract and actors) leave a source-only case on it (`null`: its own review). */
export function sealedExclusionOf(
  settled: readonly LeadJudgedOutcome[],
): SourceReviewExclusion | null {
  if (settled.some(o => o.kind === 'judged')) return 'already_corroborated'
  // An acquittal answered the same question over a live effect: another draw would only fish for a conviction.
  return settled.some(
    o => o.kind === 'abstain' && o.abstention.assessment.reason === 'label_intentionally_open',
  )
    ? 'covered_by_live_effect'
    : null
}

/** What the settled source-only reviews of one operation and identical question leave a later one (`null`: its own). */
export const sourceExclusionOf = (
  settled: readonly LeadJudgedOutcome[],
): SourceReviewExclusion | null =>
  settled.some(
    o =>
      o.kind === 'source_evidenced' ||
      (o.kind === 'source_abstain' &&
        o.abstention.settlement.reason === 'label_intentionally_open'),
  )
    ? 'already_source_reviewed'
    : null

type ReviewAbstainReason =
  | AbstainAssessment['reason']
  | Extract<SourceEvidenceSettlement, { kind: 'abstain' }>['reason']

/** What the abstain of a case a reviewer argued means: an answer, a dropped flaw, or no usable answer at all. */
function abstainedReviewOf(reason: ReviewAbstainReason, detail: string): SettledReview {
  switch (reason) {
    case 'label_intentionally_open':
      return { kind: 'no_violation' }
    case 'label_insufficient_evidence':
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
    case 'span_claim_mismatch':
    case 'span_claim_check_failed':
    case 'effect_served_only':
    case 'probe_unrecorded':
    case 'probe_not_served':
    case 'intervening_state_pollution':
    case 'anonymous_public_object':
    case 'own_object_disclosed':
    case 'wire_read_lacks_counterparty_data':
    case 'db_sensor_confirmed_noop':
      return { kind: 'verdict_dropped', reason, detail }
    default:
      return assertNever(reason, 'ReviewAbstainReason')
  }
}

/** How a case that had a brief left the pass, for the run timeline. `signal` is the pass's own. */
export function reviewEndOf(outcome: LeadJudgedOutcome, signal: AbortSignal): ReviewEnd {
  const settled = (result: SettledReview): ReviewEnd => ({ kind: 'settled', result })
  switch (outcome.kind) {
    case 'judged':
      return settled({ kind: 'flaw_seen_live' })
    case 'source_evidenced':
      return settled({ kind: 'flaw_source_only' })
    case 'abstain': {
      const { reason, detail } = outcome.abstention.assessment
      return settled(abstainedReviewOf(reason, detail))
    }
    case 'source_abstain': {
      const { reason, detail } = outcome.abstention.settlement
      return settled(abstainedReviewOf(reason, detail))
    }
    case 'source_excluded':
    case 'suspected':
      return settled({ kind: 'skipped', reason: outcome.reason, detail: null })
    case 'unsettled':
      return { kind: 'aborted', reason: signal.reason }
    case 'faulted':
      return { kind: 'faulted' }
    default:
      return assertNever(outcome, 'LeadJudgedOutcome')
  }
}
