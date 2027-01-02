/**
 * Draw-independent conviction cache: a lead an earlier close of the run convicted is not argued again while the evidence of
 * its convicted witness is the same. Its stored row stands (`policy-corroborated-assessments.ts` keeps the first one), so
 * another review could only cost money.
 *
 * The key is never the packet hash: a brief's confidence order and neutral tokens are fresh host draws, so no two packets of one
 * case are equal. It names the lead (one stored anew has no row) and the convicted witness, by its probe exchange, then
 * covers whatever may excuse the actor: the intake commit, the question, the sealed effect, the shown denials, each identity
 * read with the universe it ran in, the suspected grants, and whose record was written. Anything else new is a new key and
 * earns its own review, as does a lead the operator asked to re-verify. Two things are left out:
 *   - the claims on the effect: another class or oracle on a convicted effect is no second violation;
 *   - the lead's other witnesses. An acquittal reopens for each new one (`acquittal-cache.ts`), for it may show what the
 *     acquitted one did not; a conviction already found its violation. A witness that would now be argued first is set
 *     aside to read the convicted one on today's evidence (`standsOnConvictedWitness`).
 */
import { createHash } from 'node:crypto'
import type { ReviewPacket } from '../../observability/post-loop-review.ts'
import type { BriefedCase } from './attorney-runner.ts'
import type { ReviewIntake } from './unified-intake.ts'
import { reviewTermsOf } from './verdict-facts-shared.ts'

type ReviewEntry = Extract<ReviewIntake, { readonly kind: 'review' }>

/** What is left to know of an intake decision once its case was answered: no recorded body. */
type ReviewedEntry = Pick<
  ReviewEntry,
  | 'lead'
  | 'question'
  | 'claim'
  | 'shownDenials'
  | 'shownIdentityKeys'
  | 'suspectedGrantIds'
  | 'claims'
  | 'storedSink'
  | 'disclosedMintSeal'
> & {
  readonly case: Pick<ReviewEntry['case'], 'effect' | 'bearing'> & {
    readonly doc: Pick<ReviewEntry['case']['doc'], 'preWriteOwner'>
  }
}

/** What an answered case is settled and recorded on. The bodies its reviewer could read are in the run store. */
export type ReviewedCase = ReviewPacket &
  Pick<
    BriefedCase,
    'lead' | 'question' | 'shownDenials' | 'shownIdentityKeys' | 'shown' | 'effect'
  > & {
    readonly entry: ReviewedEntry
    /** The run timeline shows what the reviewer was first told. */
    readonly brief: Pick<BriefedCase['brief'], 'system' | 'caseFile'>
  }

/** `c` without the bodies its conversation alone needed. */
export function reviewedCaseOf(c: BriefedCase): ReviewedCase {
  const { packetSha256, leadId, lead, question, shownDenials, shownIdentityKeys, shown } = c
  const { claim, suspectedGrantIds, claims, storedSink, disclosedMintSeal } = c.entry
  const { effect, bearing, doc } = c.entry.case
  const asked = { lead, question, shownDenials, shownIdentityKeys }
  return {
    ...{ packetSha256, leadId, ...asked, shown, effect: c.effect },
    entry: {
      ...{ ...asked, claim, suspectedGrantIds, claims, storedSink, disclosedMintSeal },
      case: { effect, bearing, doc: { preWriteOwner: doc.preWriteOwner } },
    },
    brief: { system: c.brief.system, caseFile: c.brief.caseFile },
  }
}

declare const convictionKeyBrand: unique symbol
/** The key a recorded conviction is stored under. */
export type ConvictionKey = string & { readonly [convictionKeyBrand]: true }

type LeadId = ReviewedEntry['lead']['id']

/** What every conviction key of a lead starts with. */
const leadPrefixOf = (leadId: LeadId): string => `${JSON.stringify(leadId)}:`
/** What every conviction key of one witness of a lead starts with, whatever evidence it was convicted on. */
const witnessPrefixOf = ({ lead, case: { effect } }: ReviewedEntry): string =>
  `${leadPrefixOf(lead.id)}${JSON.stringify(effect.probeExchangeId)}:`

/** The key of a conviction on `entry`, as its reviewer was shown it. */
export function convictionKeyOf(intakeHeadSha: string, entry: ReviewedEntry): ConvictionKey {
  const { question, shownDenials, shownIdentityKeys, suspectedGrantIds } = entry
  const { effect, bearing, doc } = entry.case
  const { preWriteOwner } = doc
  const { contract, actor } = reviewTermsOf(question)
  const evidence = [
    intakeHeadSha,
    contract,
    actor,
    effect,
    bearing,
    shownDenials.toSorted(),
    shownIdentityKeys.toSorted(),
    suspectedGrantIds.toSorted(),
    // Its exchange is a drawn token, so only what it states counts.
    preWriteOwner === 'none' ? 'none' : [preWriteOwner.references, preWriteOwner.actor],
  ]
  const digest = createHash('sha256').update(JSON.stringify(evidence)).digest('hex')
  return `${witnessPrefixOf(entry)}${digest}` as ConvictionKey
}

/** The decision on `lead` with the witnesses that sealed `probeExchangeIds` set aside; `null`: it has no other. */
export type DecideWithout = (
  lead: ReviewEntry['lead'],
  probeExchangeIds: ReadonlySet<string>,
) => ReviewIntake | null

/**
 * Whether the witness an earlier close convicted would still be argued on the evidence it was convicted on, once each
 * witness argued before it is set aside. Only a clean one is: a polluted witness, or one that shows a suspected grant, may
 * reach the convicted one too, so it is never hidden. An effect another lead claims as well keeps its own review.
 */
function standsOnConvictedWitness(
  entry: ReviewEntry,
  intakeHeadSha: string,
  convicted: ReadonlySet<string>,
  decideWithout: DecideWithout,
): boolean {
  if (convicted.has(convictionKeyOf(intakeHeadSha, entry))) return true
  const isConvictedUnder = (prefix: string): boolean =>
    [...convicted].some(key => key.startsWith(prefix))
  if (entry.claims.length > 1 || !isConvictedUnder(leadPrefixOf(entry.lead.id))) return false
  const setAside = new Set<string>()
  let argued: ReviewIntake | null = entry
  while (argued?.kind === 'review') {
    if (convicted.has(convictionKeyOf(intakeHeadSha, argued))) return true
    // The convicted witness itself, on evidence its reviewer never saw.
    if (isConvictedUnder(witnessPrefixOf(argued)) || argued.suspectedGrantIds.length > 0)
      return false
    const { probeExchangeId } = argued.case.effect
    if (setAside.has(probeExchangeId)) return false
    setAside.add(probeExchangeId)
    argued = decideWithout(entry.lead, setAside)
  }
  return false
}

/** The intake with every case an earlier close convicted on the same evidence excluded. */
export const withoutConvicted = (
  intake: readonly ReviewIntake[],
  intakeHeadSha: string,
  { convicted }: { readonly convicted: ReadonlySet<string> },
  decideWithout: DecideWithout,
): readonly ReviewIntake[] =>
  intake.map(entry =>
    entry.kind !== 'review' ||
    entry.lead.operatorDisposition === 'reverify_requested' ||
    !standsOnConvictedWitness(entry, intakeHeadSha, convicted, decideWithout)
      ? entry
      : {
          kind: 'excluded',
          sourceLeadRef: entry.lead.id,
          reason: 'already_judged',
        },
  )
