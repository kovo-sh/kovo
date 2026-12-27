/**
 * The post-loop review intake: what a run left for the blind reviewer, decided at `$0` from sealed witnesses (pure over
 * its inputs). The reviewer is asked about ONE kind of case, `sealed_effect`: a live effect the host sealed
 * (`thin-wire-effect.ts`), which settles Tier 2.
 *
 * Whatever has no host-sealed effect is excluded before a brief is built (`unwitnessed_source_only`): a sealed lead that
 * was only `served`, one of a class the wire could never settle (`safety_blocked_destructive`, `unseedable_custody`), a
 * sink claim whose probe reached its handler and was answered without a `2xx` (`wireReachabilityOf`), and every
 * `kovo-board lead` post. A witness whose run changed a grant, a role or the state under test proves nothing, nor does one
 * that change may have reached: a lead with no other witness is excluded as `state_pollution`.
 * A publicly served object and a sensor-confirmed no-op are refused for every review, and a lead with an unreadable
 * witness is never argued.
 *
 * Blindness firewall: `SealedEffectCase` is the reviewer's whole view of a lead, and it cannot carry what any earlier
 * judge of the lead concluded. Every withheld field (`blindness.ts`) is typed `never` on the case and on the brief built from it
 * (`AttorneyBrief`), so handing the reviewer a reject code, a hint, a board post or a verifier's own commentary is a
 * `tsc` error, not a convention.
 */
import { isLeadAdmitClass, type LeadAdmitClass, type StoredWitnessRef } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { DbEffectBearing } from '../../core/ports/sealed-effect-witness.ts'
import type { NamedSecret } from '../../redact.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import type { WithholdsPriorJudgment } from './blindness.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  routedCaseLeadOf,
  shownDenialKeysOf,
  type CaseLead,
  type DefenseCaseDoc,
  type ObservedDenialFact,
} from './case-file.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import type { HostDraw } from './host-draw.ts'
import { wireReachabilityOf } from './probe-reachability.ts'
import { vetoesEveryReview, wireCannotSettle } from './refusal-reach.ts'
import { pollutionDetailOf, type PollutionFact, type RunAuthority } from './state-pollution.ts'
import {
  settleWitnessEffect,
  type LiveEffectWitness,
  type SealedEffectSource,
  type ThinWireSettlement,
  type WitnessSettlement,
} from './thin-wire-effect.ts'
import {
  factScopeOf,
  settledQuestionOf,
  type ReviewPremise,
  type ReviewQuestion,
} from './verdict-facts-shared.ts'
import {
  decodedRequestOf,
  dominatesOnWire,
  isAnonymousKisFact,
  mintsOf,
  reviewedOperationOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

/** A lead whose live effect the host sealed: the ONLY case a Tier 2 reviewer is shown. */
export type SealedEffectCase = {
  readonly kind: 'sealed_effect'
  readonly doc: DefenseCaseDoc
  readonly effect: LiveEffectWitness
  /** How the run's DB / OS sensors bore on `effect`. */
  readonly bearing: DbEffectBearing
  readonly premise: ReviewPremise
} & WithholdsPriorJudgment

export type SourceReviewExclusion =
  /** The host sealed no live effect for it: a board post, or a lead whose recorded wire proves none. */
  | 'unwitnessed_source_only'
  /** The run changed a grant, a role or the state under test on every universe the lead was witnessed on. */
  | 'state_pollution'
  /** An earlier close acquitted the same case on the same evidence (`acquittal-cache.ts`). */
  | 'already_acquitted'

/** Why an entry was excluded; a polluted lead keeps what polluted each of its witnesses, in witness order. */
type ExclusionCause =
  | { readonly reason: 'state_pollution'; readonly pollution: NonEmpty<PollutionFact> }
  | { readonly reason: Exclude<SourceReviewExclusion, 'state_pollution'> }

/** One intake decision. */
export type ReviewIntake =
  | {
      readonly kind: 'review'
      readonly lead: StoredVerificationLead
      readonly case: SealedEffectCase
      /** The question this review argues (the witness's own oracle): host routing, never shown to the reviewer. */
      readonly question: ReviewQuestion
      /** The sibling denials the case shows (`shownDenialKeysOf`): evidence of its acquittal key, never shown as such. */
      readonly shownDenials: readonly string[]
    }
  | {
      readonly kind: 'refused'
      readonly lead: StoredVerificationLead
      readonly refusal: Extract<ThinWireSettlement, { readonly kind: 'refused' }>
    }
  | ({
      readonly kind: 'excluded'
      readonly sourceLeadRef: string
      /** Each lead and each post has a decision of its own: none is folded into another's. */
      readonly absorbed: readonly []
    } & ExclusionCause)
  | { readonly kind: 'snapshot_unresolved'; readonly lead: StoredVerificationLead }

/** What a review's acquittal key covers (`acquittal-cache.ts`). */
export type SealedReviewRef = Pick<
  Extract<ReviewIntake, { readonly kind: 'review' }>,
  'lead' | 'question' | 'shownDenials'
>

/** One `kovo-board lead` post, redacted at persistence. */
export interface BoardLeadPost {
  readonly id: string
  readonly area: string
  /** The origin the post names; `null` (every post stored before the column existed too): its route decides. */
  readonly origin: CanonicalOrigin | null
  /** The operation, its ids folded to `:id` by the board. */
  readonly route: string | null
  /** The path as posted, ids unfolded; `null`: the post is known by `route` alone. */
  readonly routePath: string | null
  readonly oracle: string | null
  readonly text: string
}

/** What the run left besides its leads, and the acquittals of earlier closes. */
export interface SourceReviewFactsOfRun {
  readonly boardLeads: readonly BoardLeadPost[]
  /** The run's known routes: a lead is shown under the declared one its probe names. */
  readonly routes: readonly {
    readonly origin: string
    readonly method: string
    readonly pathTemplate: string
  }[]
  /** The keys of every sealed effect an earlier close acquitted (`acquittal-cache.ts`). */
  readonly acquitted: ReadonlySet<string>
}

/** One witness as its lead names it (with the provenance of its own attempt) and its capsule, read back. */
export interface LeadWitness {
  readonly ref: StoredWitnessRef
  readonly snapshot: KernelInputSnapshotV1
}

type NonEmpty<T> = readonly [T, ...T[]]

/** One lead's sealed witnesses, its own first. An `unreadable` alternate may be tainted: `partial` can veto, never argue. */
export type LeadWitnesses =
  | { readonly kind: 'complete'; readonly witnesses: NonEmpty<LeadWitness> }
  | {
      readonly kind: 'partial'
      readonly witnesses: NonEmpty<LeadWitness>
      readonly unreadable: NonEmpty<StoredWitnessRef>
    }
  | { readonly kind: 'unreadable' }

export interface UnifiedIntakeInput {
  readonly leads: readonly StoredVerificationLead[]
  readonly witnessesOf: (lead: StoredVerificationLead) => LeadWitnesses
  readonly observedDenialsOf: (lead: StoredVerificationLead) => readonly ObservedDenialFact[]
  readonly effects: SealedEffectSource
  /** What the run did to its principals' authority; every witness is settled under it, once. */
  readonly authority: RunAuthority
  readonly secrets: readonly NamedSecret[]
  readonly source: SourceReviewFactsOfRun
}

/** What picking a lead's argued witness reads. */
export type WitnessChoiceInput = Pick<
  UnifiedIntakeInput,
  'witnessesOf' | 'observedDenialsOf' | 'effects' | 'authority'
> & { readonly source: Pick<SourceReviewFactsOfRun, 'routes'> }

/** A witness, what it settled (once), and whether the actor was refused its probed object elsewhere. */
interface SettledWitness extends LeadWitness, WitnessSettlement {
  /** The lead under the declared route this witness's probe names. */
  readonly caseLead: CaseLead
  readonly denied: boolean
}

/** How much a settlement gives a review to argue (lower first). */
function precedenceOf({ kind }: ThinWireSettlement): number {
  switch (kind) {
    case 'live_effect':
      return 0
    case 'source_only':
      return 1
    case 'refused':
      return 2
    default:
      return assertNever(kind, 'ThinWireSettlement')
  }
}

/** Who the host attests as an owner of the probed object: the writer of its anchor, and the holder of each counterparty mint. */
function objectOwnersOf(snapshot: KernelInputSnapshotV1, probe: KisFact): ReadonlySet<string> {
  const anchor = snapshot.facts.find(f => f.exchangeId === snapshot.claims.anchor)
  const isOwnerWrite =
    anchor !== undefined &&
    !isAnonymousKisFact(snapshot, anchor) &&
    statusMayHaveLanded(anchor.status) &&
    !decodedRequestOf(anchor).isReadOperation
  const custody = mintsOf(snapshot, probe)
  return new Set([
    ...(isOwnerWrite && anchor.actorPersona !== null ? [anchor.actorPersona] : []),
    ...snapshot.canaries.flatMap(c =>
      custody.get(c.value) === 'counterparty' ? [c.ownerPersona] : [],
    ),
  ])
}

/** The recorded wire ranks an owner of the probed object above the prober (never a config role). */
function ownerOutranksProber(w: LeadWitness): boolean {
  const probe = probeOf(w)
  if (probe === undefined) return false
  return [...objectOwnersOf(w.snapshot, probe)].some(o => dominatesOnWire(w.snapshot, o, probe))
}

/** Whether `w` is argued before `best`; a full tie keeps the earlier one. */
function isArguedBefore(w: SettledWitness, best: SettledWitness): boolean {
  const byWire = precedenceOf(w.wire) - precedenceOf(best.wire)
  if (byWire !== 0) return byWire < 0
  if (w.denied !== best.denied) return w.denied
  return ownerOutranksProber(w) && !ownerOutranksProber(best)
}

/**
 * The ONE witness a lead is argued on, picked by host facts alone: a live effect, then a served-only one, then a refused
 * one; within each, an object the actor was refused elsewhere first, then one whose owner outranks the actor, then
 * witness order.
 */
const argumentWitnessOf = (
  witnesses: readonly [SettledWitness, ...SettledWitness[]],
): SettledWitness => witnesses.reduce((best, w) => (isArguedBefore(w, best) ? w : best))

const admitClassOf = ({ admitClass }: StoredVerificationLead): LeadAdmitClass | null =>
  admitClass !== null && isLeadAdmitClass(admitClass) ? admitClass : null

/**
 * A sink claim whose probe reached its handler without a `2xx` answer: the wire settles nothing about the sink, so the
 * lead is unwitnessed, not refused. An access-control claim rests on the answer itself and stays refused.
 */
const reachedSinkUnserved = ({ wire, snapshot }: SettledWitness): boolean => {
  if (wire.kind !== 'refused' || wire.reason !== 'probe_not_served') return false
  if (factScopeOf(kisOracleIdentityOf(snapshot)) !== 'not_access_control') return false
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  return probe !== undefined && wireReachabilityOf(probe).kind === 'sink_reached_non_2xx'
}

type ExcludedIntake = Extract<ReviewIntake, { readonly kind: 'excluded' }>

const excluded = (sourceLeadRef: string, cause: ExclusionCause): ExcludedIntake => ({
  ...{ kind: 'excluded', sourceLeadRef, absorbed: [] },
  ...cause,
})

const UNWITNESSED: ExclusionCause = { reason: 'unwitnessed_source_only' }

/** What the host recorded behind an exclusion; `null`: its reason says it all. */
export function exclusionDetailOf(entry: ExcludedIntake): string | null {
  switch (entry.reason) {
    case 'state_pollution':
      return pollutionDetailOf(entry.pollution)
    case 'unwitnessed_source_only':
    case 'already_acquitted':
      return null
    default:
      return assertNever(entry, 'ExclusionCause')
  }
}

const probeOf = ({ snapshot }: LeadWitness): KisFact | undefined =>
  snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)

/**
 * Whether what polluted one of `polluted` may have reached `w` too: always, unless each ran its probe on a lab fork that
 * `w`'s probe is host-attested off (a live-target, unattested or same-fork pollution isolates nothing).
 */
function taintedByPolluted(w: LeadWitness, polluted: readonly LeadWitness[]): boolean {
  const probe = probeOf(w)
  return polluted.some(p => {
    const source = probeOf(p)
    return probe === undefined || source === undefined || !ranOnForeignFork(source, [probe])
  })
}

type LiveEffectSettlement = Extract<ThinWireSettlement, { readonly kind: 'live_effect' }>

/** What a lead is argued on, or the decision that ends it at `$0`. */
type WitnessChoice =
  | {
      readonly kind: 'argued'
      readonly witness: SettledWitness
      readonly settled: LiveEffectSettlement
      /** The probe exchange of every clean witness that settled a live effect, in witness order. */
      readonly liveProbes: readonly string[]
      readonly observedDenials: readonly ObservedDenialFact[]
    }
  | {
      readonly kind: 'decided'
      readonly intake: Exclude<ReviewIntake, { readonly kind: 'review' }>
    }

function chooseWitness(input: WitnessChoiceInput, lead: StoredVerificationLead): WitnessChoice {
  const decided = (intake: Exclude<ReviewIntake, { kind: 'review' }>): WitnessChoice => ({
    kind: 'decided',
    intake,
  })
  const read = input.witnessesOf(lead)
  if (read.kind === 'unreadable') return decided({ kind: 'snapshot_unresolved', lead })
  const [own, ...alternates] = read.witnesses
  const observedDenials = input.observedDenialsOf(lead)
  const settle = (w: LeadWitness): SettledWitness => {
    const caseLead = routedCaseLeadOf(lead, w.snapshot, input.source.routes)
    return {
      ...w,
      ...settleWitnessEffect(w.snapshot, input.effects, input.authority),
      caseLead,
      denied: probeObjectSiblingDenied(observedDenials, w.snapshot, caseLead),
    }
  }
  const settled = [settle(own), ...alternates.map(settle)]
  const refused = (
    refusal: Extract<ThinWireSettlement, { readonly kind: 'refused' }>,
  ): WitnessChoice => decided({ kind: 'refused', lead, refusal })
  // One vetoed witness vetoes the lead, whatever fork it ran on: a cleaner attempt never argues around it.
  const [veto] = settled.flatMap(({ wire }) =>
    wire.kind === 'refused' && vetoesEveryReview(wire.reason) ? [wire] : [],
  )
  if (veto !== undefined) return refused(veto)
  if (read.kind === 'partial') return decided({ kind: 'snapshot_unresolved', lead })
  // Pollution stays on the fork it ran on: an attempt it may have reached is never argued, one isolated from it is.
  const polluted = settled.filter(w => w.pollution !== null)
  const [first, ...others] = settled.filter(
    w => w.pollution === null && !taintedByPolluted(w, polluted),
  )
  if (first === undefined) {
    const [cause, ...more] = polluted.flatMap(w => w.pollution ?? [])
    // Only a polluted witness taints another, so a lead with no clean witness always names what polluted it.
    if (cause === undefined) throw new Error('A lead lost every witness to no recorded pollution.')
    return decided(excluded(lead.id, { reason: 'state_pollution', pollution: [cause, ...more] }))
  }
  const witness = argumentWitnessOf([first, ...others])
  const admitClass = admitClassOf(lead)
  const unsettleable = admitClass !== null && wireCannotSettle(admitClass)
  const { wire: thinWire } = witness
  switch (thinWire.kind) {
    case 'refused':
      return unsettleable || reachedSinkUnserved(witness)
        ? decided(excluded(lead.id, UNWITNESSED))
        : refused(thinWire)
    case 'source_only':
      return decided(excluded(lead.id, UNWITNESSED))
    case 'live_effect':
      return {
        kind: 'argued',
        witness,
        settled: thinWire,
        liveProbes: [first, ...others].flatMap(({ wire }) =>
          wire.kind === 'live_effect' ? [wire.effect.probeExchangeId] : [],
        ),
        observedDenials,
      }
    default:
      return assertNever(thinWire, 'ThinWireSettlement')
  }
}

const reviewRefOf = (
  lead: StoredVerificationLead,
  { witness, observedDenials }: Extract<WitnessChoice, { readonly kind: 'argued' }>,
): SealedReviewRef => ({
  lead,
  question: settledQuestionOf(kisOracleIdentityOf(witness.snapshot)),
  shownDenials: shownDenialKeysOf({
    lead: witness.caseLead,
    snapshot: witness.snapshot,
    observedDenials,
  }),
})

function decideLead(
  input: UnifiedIntakeInput,
  lead: StoredVerificationLead,
  draw: HostDraw,
): ReviewIntake {
  const choice = chooseWitness(input, lead)
  if (choice.kind === 'decided') return choice.intake
  const { witness, settled, observedDenials } = choice
  const { snapshot, caseLead } = witness
  return {
    kind: 'review',
    ...reviewRefOf(lead, choice),
    case: {
      kind: 'sealed_effect',
      doc: defenseCaseDocOf({
        lead: caseLead,
        snapshot,
        secrets: input.secrets,
        draw,
        observedDenials,
      }),
      effect: settled.effect,
      bearing: settled.bearing,
      premise: {
        scope: factScopeOf(kisOracleIdentityOf(snapshot)),
        operation: reviewedOperationOf(snapshot),
      },
    },
  }
}

/** A lead whose evidence shares a probe exchange with the review that stands for it. */
export interface DuplicateReview {
  readonly lead: StoredVerificationLead
  readonly reviewedAs: StoredVerificationLead
  readonly probeExchangeId: string
}

/** A lead the intake would argue, and what it chose for it. */
interface ArguedChoice {
  readonly lead: StoredVerificationLead
  readonly choice: Extract<WitnessChoice, { readonly kind: 'argued' }>
}

/** The same lead with the probe exchanges its review could rest on (the argued one first). */
interface ArguedLead {
  readonly lead: StoredVerificationLead
  readonly witness: SettledWitness
  readonly probes: ReadonlySet<string>
}

const isReverify = ({ lead }: ArguedLead): boolean =>
  lead.operatorDisposition === 'reverify_requested'

const standsBefore = (a: ArguedLead, b: ArguedLead): boolean =>
  isReverify(a) === isReverify(b) ? isArguedBefore(a.witness, b.witness) : isReverify(a)

/**
 * The argued leads of one `(origin, operation)`, each with its admissible probes: those of its clean live witnesses, plus
 * every recorded exchange of its argued capsule that a sibling is argued on.
 */
function admissibleProbesOf(origin: string, group: readonly ArguedChoice[]): readonly ArguedLead[] {
  const arguedProbes = new Set(group.map(({ choice }) => choice.settled.effect.probeExchangeId))
  return group.map(({ lead, choice }) => {
    const { witness, settled, liveProbes } = choice
    const recorded = witness.snapshot.facts.flatMap(f =>
      arguedProbes.has(f.exchangeId) && normalizeOrigin(f.origin) === origin ? [f.exchangeId] : [],
    )
    const probes = new Set([settled.effect.probeExchangeId, ...liveProbes, ...recorded])
    return { lead, witness, probes }
  })
}

/**
 * One review per overlapping probe evidence: a proof seals the same exchange under several oracles, and two blind reviews
 * of it can only repeat or contradict each other. Only leads the intake would argue are folded (one it settles at `$0`, or
 * an earlier close acquitted, neither folds nor replaces another), and only within one normalized origin and operation: a
 * batched exchange carries several. A lead the operator asked to re-verify stands first, then the better witness
 * (`isArguedBefore`), then the earlier lead. A lead is folded only into a review it shares a probe exchange with itself:
 * two leads that merely both overlap a third keep their own reviews unless that third one stands for them. The kept leads
 * stay in order.
 */
export function oneReviewPerProbeExchange(
  input: WitnessChoiceInput & {
    /** An acquitted lead is not argued again, so it can stand for no other. */
    readonly isAcquitted: (review: SealedReviewRef) => boolean
  },
  leads: readonly StoredVerificationLead[],
): {
  readonly leads: readonly StoredVerificationLead[]
  readonly duplicates: readonly DuplicateReview[]
} {
  const groups = new Map<string, { readonly origin: string; readonly group: ArguedChoice[] }>()
  for (const lead of leads) {
    const choice = chooseWitness(input, lead)
    if (choice.kind === 'decided' || input.isAcquitted(reviewRefOf(lead, choice))) continue
    const origin = normalizeOrigin(lead.origin)
    const key = JSON.stringify([origin, lead.operationKey])
    const { group } = groups.get(key) ?? { group: [] as ArguedChoice[] }
    group.push({ lead, choice })
    groups.set(key, { origin, group })
  }
  const foldedInto = new Map<StoredVerificationLead, DuplicateReview>()
  for (const { origin, group } of groups.values()) {
    const kept: ArguedLead[] = []
    // A stable sort: a full tie keeps the earlier lead first.
    const ranked = admissibleProbesOf(origin, group).toSorted(
      (a, b) => Number(standsBefore(b, a)) - Number(standsBefore(a, b)),
    )
    for (const argued of ranked) {
      const [duplicate] = kept.flatMap((review): DuplicateReview[] => {
        const shared = [...argued.probes].find(id => review.probes.has(id))
        return shared === undefined
          ? []
          : [{ lead: argued.lead, reviewedAs: review.lead, probeExchangeId: shared }]
      })
      if (duplicate === undefined) kept.push(argued)
      else foldedInto.set(argued.lead, duplicate)
    }
  }
  return {
    leads: leads.filter(lead => !foldedInto.has(lead)),
    duplicates: leads.flatMap(lead => foldedInto.get(lead) ?? []),
  }
}

/** Decide every stored lead in order, then every board lead (one host draw sequence: a seeded replay is exact). */
export function selectUnifiedReviewCandidates(
  input: UnifiedIntakeInput,
  draw: HostDraw,
): readonly ReviewIntake[] {
  return [
    ...input.leads.map(lead => decideLead(input, lead, draw)),
    ...input.source.boardLeads.map(post => excluded(post.id, UNWITNESSED)),
  ]
}
