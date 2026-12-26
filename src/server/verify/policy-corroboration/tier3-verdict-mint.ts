/**
 * Tier 3 **Source-Evidenced** verdict ADT + the deterministic host gate that settles one blind Defense-Attorney source
 * review (advisory, never a kernel verdict, never wire proof).
 *
 * The host mints the branded `SourceEvidencedVerdict` (`src/shared/brands.ts`) iff ALL of the shared conviction gate
 * (`reviewer-reply.ts#settleAdjudicatedConviction`, the same one Tier 2 mints behind) holds:
 *   - the reply chose `EXPLICIT_RESTRICTION_VIOLATED` from the per-call label permutation it was offered, with a
 *     non-blank `violationCase` and `steelmanDefense`;
 *   - its five structured facts are the convicting tuple of the class (`verdict-facts-shared.ts`);
 *   - for an access-control class, >= 1 `restriction` citation resolved onto executable source: a requirement stated only
 *     in a comment, a docstring or a document never mints;
 *   - it cites >= 1 span and EVERY cited span resolved at the run's pinned intake commit (`git show`) onto executable
 *     source (`span-attestor.ts`, the neutral span primitive both review tiers share), at exactly
 *     the intake commit this review was pinned to;
 *   - the independent fresh-context span-claim check found the cited spans consistent with the argued defect.
 * `guardCheckTrace` (each verified span and what it was cited for) and `missingRuntimeProofReason` (what the wire lacks)
 * are host facts, never the reviewer's words.
 * A `source_only` review case (a board lead, or a probe whose wire shows no effect: `served_only`) settles here and nowhere
 * else, so a source review can never reach the Tier 2 mint (`verdict.ts`).
 * Anything else settles `abstain` with the exact reason (fail closed; no partial credit for some verified spans). Every
 * minted verdict carries `wireProven: false`, `runtimeConfirmed: false`, `countsTowardConfirmed: false` and the literal
 * CI exit policy `0`; it has no `confirmed` field, so no Tier 1 or Tier 2 sink accepts it.
 */
import type { LeadAdmitClass } from '../../../lead.ts'
import type { SourceEvidencedVerdict } from '../../../shared/brands.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  settleAdjudicatedConviction,
  type AdjudicatedOutcome,
  type ConvictionGapReason,
} from './reviewer-reply.ts'
import type { CitedSpan } from './span-attestor.ts'
import type { ReviewPremise } from './verdict-facts-shared.ts'

/** The host-witnessed wire context of a kernel-rejected, KIS-bound lead whose wire shows no live effect. */
export interface SourceEvidenceWireWitness {
  readonly leadId: string
  readonly kisSnapshotId: string
  readonly admitClass: LeadAdmitClass
  readonly rejectCode: string
}

/** The facts a Tier 3 verdict carries beside its brand. */
export interface SourceEvidenceFacts {
  readonly label: 'SOURCE_EVIDENCED_DEFECT'
  readonly vulnClass: string
  readonly vulnerabilityCase: string
  readonly steelmanDefense: string
  /** The verified spans, one `path:start-end (role)` per line. */
  readonly guardCheckTrace: string
  /** What the recorded wire lacks (`SourceOnlyCase.unproved`). */
  readonly missingRuntimeProofReason: string
  /** The pinned intake commit every cited span was re-read at. */
  readonly intakeCommitSha: string
  /** SHA-256 of the exact brief the reviewer saw (system prompt + case file + label order). */
  readonly packetSha256: string
  readonly citedSpans: readonly [CitedSpan, ...CitedSpan[]]
}

/** Tier 3 Source-Evidenced: advisory, CI exit locked to `0`, never wire-proven, never a Tier 1 / Tier 2 verdict. */
export type SettledSourceEvidence = SourceEvidencedVerdict<
  SourceEvidenceFacts,
  SourceEvidenceWireWitness
>

/** Where the review started (the intake half of the brand). */
export type SourceEvidenceIntakeRef =
  | { readonly intakeSource: 'board_lead'; readonly wireWitness: null }
  | {
      readonly intakeSource: 'kernel_reject_unreviewed'
      readonly wireWitness: SourceEvidenceWireWitness
    }
  /** A raw served read or write no prove round sealed: it has no kernel snapshot to name, only its recorded exchanges. */
  | {
      readonly intakeSource: 'explore_wire'
      readonly wireWitness: null
      readonly probeExchangeId: string
      /** Every exchange the case rests on, the probe included. */
      readonly exchangeIds: readonly string[]
    }

export interface SourceEvidenceSettleInput {
  readonly intake: SourceEvidenceIntakeRef
  readonly vulnClass: string
  /** The premise the reviewer was briefed under: the fact set and what the host decoded the request as. */
  readonly premise: ReviewPremise
  /** The host's own statement of what the recorded wire lacks. */
  readonly unproved: string
  readonly intakeCommitSha: string
  readonly packetSha256: string
  readonly outcome: AdjudicatedOutcome
}

export type SourceEvidenceAbstainReason =
  | ConvictionGapReason
  | 'attorney_failed'
  | 'malformed_reply'

export type SourceEvidenceSettlement =
  | { readonly kind: 'source_evidenced'; readonly verdict: SettledSourceEvidence }
  | {
      readonly kind: 'abstain'
      readonly ciExitPolicy: 0
      readonly reason: SourceEvidenceAbstainReason
      readonly detail: string
      readonly packetSha256: string
    }

/** What the recorded wire lacks, naming the raw exchanges of a case no kernel snapshot can be looked up for. */
function missingProofOf(intake: SourceEvidenceIntakeRef, unproved: string): string {
  switch (intake.intakeSource) {
    case 'board_lead':
    case 'kernel_reject_unreviewed':
      return unproved
    case 'explore_wire': {
      const { probeExchangeId, exchangeIds } = intake
      const refusals = exchangeIds.filter(id => id !== probeExchangeId)
      return `${unproved} Recorded exchanges: probe ${probeExchangeId}; refused ${refusals.join(', ')}.`
    }
    default:
      return assertNever(intake, 'SourceEvidenceIntakeRef')
  }
}

const blank = (value: string): boolean => value.trim().length === 0

/** The deterministic Tier 3 host gate (pure): `source_evidenced` only on the full conjunction in the module comment. */
export function settleSourceEvidencedVerdict(
  input: SourceEvidenceSettleInput,
): SourceEvidenceSettlement {
  const { intake, outcome, packetSha256 } = input
  const abstain = (
    reason: SourceEvidenceAbstainReason,
    detail: string,
  ): SourceEvidenceSettlement => ({
    kind: 'abstain',
    ciExitPolicy: 0,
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
  const { intakeCommitSha, premise } = input
  const conviction = settleAdjudicatedConviction({
    reply,
    checks,
    premise,
    intakeCommitSha,
    spanClaim,
  })
  if (conviction.kind === 'gap') return abstain(conviction.reason, conviction.detail)
  if (blank(input.vulnClass)) return abstain('blank_argument', 'vulnClass is blank')
  if (blank(input.unproved)) return abstain('blank_argument', 'unproved is blank')
  const { spans } = conviction
  // The single mint of the Tier 3 brand, reached only after the full conjunction above held (the literal is typed
  // first, so a missing or misspelled fact is a `tsc` error rather than hidden by the brand assertion).
  const settled: SourceEvidenceFacts &
    SourceEvidenceIntakeRef &
    Pick<
      SettledSourceEvidence,
      'tier' | 'wireProven' | 'runtimeConfirmed' | 'countsTowardConfirmed' | 'ciExitPolicy'
    > = {
    ...intake,
    tier: 'source_evidenced',
    wireProven: false,
    runtimeConfirmed: false,
    countsTowardConfirmed: false,
    ciExitPolicy: 0,
    label: 'SOURCE_EVIDENCED_DEFECT',
    vulnClass: input.vulnClass,
    vulnerabilityCase: reply.violationCase,
    steelmanDefense: reply.steelmanDefense,
    guardCheckTrace: spans
      .map((s, i) => `${s.path}:${s.startLine}-${s.endLine} (${reply.citations[i]!.role})`)
      .join('\n'),
    missingRuntimeProofReason: missingProofOf(intake, input.unproved),
    intakeCommitSha,
    packetSha256,
    citedSpans: spans,
  }
  return { kind: 'source_evidenced', verdict: Object.freeze(settled) as SettledSourceEvidence }
}
