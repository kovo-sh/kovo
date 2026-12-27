/**
 * Draw-independent acquittal cache: a case a blind reviewer answered `label_intentionally_open` is not argued again on
 * unchanged evidence when the run is resumed (each further draw could only fish for a conviction).
 *
 * The key is a pure function of the pinned intake commit, the operation, the reviewed question and scope and the case's own
 * evidence: the ids of its sealed witnesses and the sibling denials its case file shows, or the claim texts of its board
 * posts. It never covers the packet hash, whose label order and neutral tokens are fresh host draws. A new commit,
 * witness, claim or shown denial, or a live effect sealed for a case that had none, is a new key and earns its own
 * review; a denial the case file leaves out (another object, a repeat of a shown one) changes nothing. No other abstain (insufficient evidence, an unverified
 * span, a failed conversation) carries a key, and a lead the operator asked to re-verify is always argued again.
 */
import { createHash } from 'node:crypto'
import { alternateWitnessRefsOf } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { shownDenialKeysOf } from './case-file.ts'
import type { DeployedMount } from './deployed-mount.ts'
import {
  coversOperation,
  type ReviewedOperationRef,
  type ReviewIntake,
  type SourceOnlyCase,
} from './unified-intake.ts'
import {
  answersQuestion,
  reviewTermsOf,
  settledQuestionOf,
  type FactScope,
  type ReviewQuestion,
} from './verdict-facts-shared.ts'

/** Stands for the alternates of malformed evidence, so such a lead never shares the key of one that has none. */
const UNREADABLE_ALTERNATES = 'unreadable_alternates'

/** Every recorded witness a lead is argued from (a row that names no capsule: its exchanges). */
function witnessIdsOf(lead: StoredVerificationLead): readonly string[] {
  const own = lead.kisSnapshotId === null ? lead.exchangeIds : [lead.kisSnapshotId]
  const alternates = alternateWitnessRefsOf(lead)
  if (alternates === null) return [...own, UNREADABLE_ALTERNATES]
  return [...new Set([...own, ...alternates.map(r => r.kisSnapshotId)])]
}

const keyOf = (
  intakeHeadSha: string,
  { origin, operationKey }: ReviewedOperationRef,
  question: ReviewQuestion,
  kind: 'sealed_effect' | `${SourceOnlyCase['origin']['kind']}:${FactScope}`,
  evidence: readonly string[],
): string => {
  const { contract, actor } = reviewTermsOf(question)
  return createHash('sha256')
    .update(
      JSON.stringify([
        intakeHeadSha,
        normalizeOrigin(origin),
        operationKey,
        contract,
        actor,
        kind,
        evidence.toSorted(),
      ]),
    )
    .digest('hex')
}

type SealedReviewRef = Pick<
  Extract<ReviewIntake, { kind: 'review' }>,
  'lead' | 'question' | 'shownDenials'
>

/** The key of a sealed live effect argued for `question`. */
export const sealedAcquittalKeyOf = (
  intakeHeadSha: string,
  { lead, question, shownDenials }: SealedReviewRef,
): string =>
  keyOf(intakeHeadSha, lead, question, 'sealed_effect', [...witnessIdsOf(lead), ...shownDenials])

/** The keys of the sibling denials a source-only case shows its reviewer (a board lead records no exchange). */
export function sourceShownDenialsOf({ origin }: SourceOnlyCase): readonly string[] {
  switch (origin.kind) {
    case 'board_lead':
      return []
    case 'kernel_reject':
      return shownDenialKeysOf({ ...origin, lead: origin.caseLead })
    default:
      return assertNever(origin, 'SourceOnlyOrigin')
  }
}

/** The key of a source-only case. */
export function sourceAcquittalKeyOf(intakeHeadSha: string, sourceCase: SourceOnlyCase): string {
  const { subject, vulnClass, premise, origin } = sourceCase
  const question = settledQuestionOf(vulnClass)
  const kind = `${origin.kind}:${premise.scope}` as const
  switch (origin.kind) {
    case 'board_lead':
      return keyOf(intakeHeadSha, subject, question, kind, origin.claims)
    case 'kernel_reject':
      return keyOf(intakeHeadSha, subject, question, kind, [
        ...witnessIdsOf(origin.lead),
        ...sourceShownDenialsOf(sourceCase),
      ])
    default:
      return assertNever(origin, 'SourceOnlyOrigin')
  }
}

const reverifyRequested = (lead: StoredVerificationLead): boolean =>
  lead.operatorDisposition === 'reverify_requested'

/** What an earlier close acquitted, and the run's proved mounts (`SourceReviewFactsOfRun`). */
interface AcquittalFacts {
  readonly acquitted: ReadonlySet<string>
  readonly mounts: readonly DeployedMount[]
}

/**
 * The intake with every case an earlier close acquitted excluded. A cached sealed acquittal answers the source-only cases
 * on its operation and question too, exactly as it did in the pass that reached it.
 */
export function withoutAcquitted(
  intake: readonly ReviewIntake[],
  intakeHeadSha: string,
  { acquitted, mounts }: AcquittalFacts,
): readonly ReviewIntake[] {
  const answered: { readonly lead: StoredVerificationLead; readonly question: ReviewQuestion }[] =
    []
  const remaining = intake.map((entry): ReviewIntake => {
    if (
      entry.kind !== 'review' ||
      reverifyRequested(entry.lead) ||
      !acquitted.has(sealedAcquittalKeyOf(intakeHeadSha, entry))
    )
      return entry
    answered.push(entry)
    return {
      ...{ kind: 'excluded', sourceLeadRef: entry.lead.id, reason: 'already_acquitted' },
      absorbed: [],
    }
  })
  return remaining.map((entry): ReviewIntake => {
    if (entry.kind !== 'source_review') return entry
    const { subject, vulnClass, origin } = entry.case
    if (origin.kind !== 'board_lead' && reverifyRequested(origin.lead)) return entry
    const { absorbed } = entry
    const { sourceLeadRef } = subject
    if (acquitted.has(sourceAcquittalKeyOf(intakeHeadSha, entry.case)))
      return { kind: 'excluded', sourceLeadRef, reason: 'already_acquitted', absorbed }
    const question = settledQuestionOf(vulnClass)
    return answered.some(
      a => answersQuestion(a.question, question) && coversOperation(a.lead, subject, mounts),
    )
      ? { kind: 'excluded', sourceLeadRef, reason: 'covered_by_live_effect', absorbed }
      : entry
  })
}
