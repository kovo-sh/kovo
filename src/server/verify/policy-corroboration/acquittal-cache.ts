/**
 * Draw-independent acquittal cache: a sealed effect a blind reviewer answered `label_intentionally_open` is not argued
 * again on unchanged evidence when the run is resumed (each further draw could only fish for a conviction).
 *
 * The key is a pure function of the pinned intake commit, the operation, the reviewed question and the case's own
 * evidence: the ids of its sealed witnesses and the sibling facts its case file shows (`shownDenialKeysOf`: denials, and
 * actor identity reads with a digest of what each answered). It never covers the packet hash,
 * whose label order and neutral tokens are fresh host draws. A new commit, witness, shown denial or identity answer is a new key and earns
 * its own review, as does an effect whose acquittal now owes another kind of check (`AcquittalObligation`).
 * A stored script on a declared page route is keyed on its write, the input that carried it and that route instead of its
 * witnesses: every upload has a URL and a capsule of its own, and asks the same question of the same source (`storedSinkRouteOf`).
 * A denial the case file leaves out (another object, a repeat of a shown one) changes nothing. No other
 * abstain (insufficient evidence, an unverified span, a failed conversation) carries a key, and a lead the operator asked
 * to re-verify is always argued again.
 *
 * A key is looked up from a review's evidence (`sealedAcquittalKeyOf`) and sealed only from a `SettledTier2Outcome`
 * (`sealAcquittal`): an acquittal its siblings may still reopen has no key.
 */
import { createHash } from 'node:crypto'
import { alternateWitnessRefsOf } from '../../../lead.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { SettledTier2Outcome } from './sibling-policy-reopen.ts'
import type { ReviewIntake, SealedReviewRef } from './unified-intake.ts'
import { reviewTermsOf } from './verdict-facts-shared.ts'

/** Stands for the alternates of malformed evidence, so such a lead never shares the key of one that has none. */
const UNREADABLE_ALTERNATES = 'unreadable_alternates'

/** Every recorded witness a lead is argued from (a row that names no capsule: its exchanges). */
function witnessIdsOf(lead: StoredVerificationLead): readonly string[] {
  const own = lead.kisSnapshotId === null ? lead.exchangeIds : [lead.kisSnapshotId]
  const alternates = alternateWitnessRefsOf(lead)
  if (alternates === null) return [...own, UNREADABLE_ALTERNATES]
  return [...new Set([...own, ...alternates.map(r => r.kisSnapshotId)])]
}

/** The key of a sealed live effect argued for `question`. */
export function sealedAcquittalKeyOf(
  intakeHeadSha: string,
  { lead, question, shownDenials, acquittalObligation, storedSink }: SealedReviewRef,
): string {
  const { contract, actor } = reviewTermsOf(question)
  const [operation, witnesses] =
    storedSink === 'none'
      ? [lead.operationKey, witnessIdsOf(lead)]
      : [[storedSink.writeOperation, storedSink.inputFields, storedSink.viewTemplate], []]
  return createHash('sha256')
    .update(
      JSON.stringify([
        intakeHeadSha,
        normalizeOrigin(lead.origin),
        operation,
        contract,
        actor,
        acquittalObligation,
        [...witnesses, ...shownDenials].toSorted(),
      ]),
    )
    .digest('hex')
}

declare const sealedKeyBrand: unique symbol
/** The key a settled acquittal is stored under. */
export type SealedAcquittalKey = string & { readonly [sealedKeyBrand]: true }

/** The one seal; `null`: no acquittal, or one whose second review answered nothing. */
export function sealAcquittal(
  intakeHeadSha: string,
  ref: SealedReviewRef,
  { review: { verdict }, siblingSpans }: SettledTier2Outcome,
): SealedAcquittalKey | null {
  return verdict.tier === 'abstain' &&
    verdict.reason === 'label_intentionally_open' &&
    siblingSpans === 'covered'
    ? (sealedAcquittalKeyOf(intakeHeadSha, ref) as SealedAcquittalKey)
    : null
}

const reverifyRequested = (lead: StoredVerificationLead): boolean =>
  lead.operatorDisposition === 'reverify_requested'

/** Whether an earlier close acquitted a review on the evidence it would be argued on now. */
export const acquittedReviewIn =
  (intakeHeadSha: string, acquitted: ReadonlySet<string>) =>
  (review: SealedReviewRef): boolean =>
    !reverifyRequested(review.lead) && acquitted.has(sealedAcquittalKeyOf(intakeHeadSha, review))

/** The intake with every sealed effect an earlier close acquitted excluded. */
export function withoutAcquitted(
  intake: readonly ReviewIntake[],
  intakeHeadSha: string,
  { acquitted }: { readonly acquitted: ReadonlySet<string> },
): readonly ReviewIntake[] {
  const isAcquitted = acquittedReviewIn(intakeHeadSha, acquitted)
  return intake.map(entry =>
    entry.kind !== 'review' || !isAcquitted(entry)
      ? entry
      : {
          kind: 'excluded',
          sourceLeadRef: entry.lead.id,
          reason: 'already_acquitted',
          absorbed: [],
        },
  )
}
