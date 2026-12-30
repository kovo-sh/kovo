/**
 * Draw-independent conviction cache: a lead an earlier close of the run convicted is not argued again while its evidence is
 * the same. Its stored row stands (`policy-corroborated-assessments.ts` keeps the first one), so another review could only
 * cost money.
 *
 * The key is never the packet hash: a brief's label order and neutral tokens are fresh host draws, so no two packets of one
 * case are equal. It covers what the acquittal key covers (`acquittal-cache.ts`: intake commit, operation, question,
 * witnesses, sibling facts) and whatever else may excuse the actor: the sealed effect, each identity read with the universe
 * it ran in, the suspected grants, and whose record was written. It names the lead too, for a lead stored anew has no row.
 * The claims on the effect are left out: another class or oracle on a convicted effect is no second violation. Anything else
 * new is a new key and earns its own review, as does a lead the operator asked to re-verify.
 */
import { createHash } from 'node:crypto'
import { sealedAcquittalKeyOf } from './acquittal-cache.ts'
import type { ReviewIntake } from './unified-intake.ts'

type ReviewedEntry = Extract<ReviewIntake, { readonly kind: 'review' }>

declare const convictionKeyBrand: unique symbol
/** The key a recorded conviction is stored under. */
export type ConvictionKey = string & { readonly [convictionKeyBrand]: true }

/** The key of a conviction on `entry`, as its reviewer was shown it. */
export function convictionKeyOf(intakeHeadSha: string, entry: ReviewedEntry): ConvictionKey {
  const { lead, shownIdentityKeys, suspectedGrantIds } = entry
  const { effect, bearing, doc } = entry.case
  const { preWriteOwner } = doc
  const evidence = [
    sealedAcquittalKeyOf(intakeHeadSha, entry),
    lead.id,
    effect,
    bearing,
    shownIdentityKeys.toSorted(),
    suspectedGrantIds.toSorted(),
    // Its exchange is a drawn token, so only what it states counts.
    preWriteOwner === 'none' ? 'none' : [preWriteOwner.references, preWriteOwner.actor],
  ]
  return createHash('sha256').update(JSON.stringify(evidence)).digest('hex') as ConvictionKey
}

/** The intake with every case an earlier close convicted on the same evidence excluded. */
export const withoutConvicted = (
  intake: readonly ReviewIntake[],
  intakeHeadSha: string,
  { convicted }: { readonly convicted: ReadonlySet<string> },
): readonly ReviewIntake[] =>
  intake.map(entry =>
    entry.kind !== 'review' ||
    entry.lead.operatorDisposition === 'reverify_requested' ||
    !convicted.has(convictionKeyOf(intakeHeadSha, entry))
      ? entry
      : {
          kind: 'excluded',
          sourceLeadRef: entry.lead.id,
          reason: 'already_judged',
          absorbed: [],
        },
  )
