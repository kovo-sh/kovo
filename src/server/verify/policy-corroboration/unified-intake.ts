/**
 * The post-loop review intake: what a run left for the blind reviewer, decided at `$0` from sealed witnesses (pure over
 * its inputs). The reviewer is asked about ONE kind of case, `sealed_effect`: a live effect the host sealed
 * (`thin-wire-effect.ts`), which settles Tier 2.
 *
 * Whatever has no host-sealed effect is excluded before a brief is built (`unwitnessed_source_only`): a sealed lead that
 * was only `served`, one of a class the wire could never settle (`safety_blocked_destructive`, `unseedable_custody`), and
 * a sink claim whose probe reached its handler and was answered without a `2xx` (`wireReachabilityOf`). A
 * `kovo-board lead` post is no candidate: it stays on the worker board and gets no decision.
 * A witness whose run changed a grant, a role or the state under test proves nothing, nor does one
 * that change may have reached: a lead with no other witness is excluded as `state_pollution`. A grant that nothing but the
 * round's window ties to the probe is only suspected: the lead is argued, and the case shows every such raw exchange that
 * may have reached the argued witness, whichever attempt recorded it. A polluted lead also keeps what its wire settles with the
 * pollution set aside, so the exclusion still tells when no effect was witnessed.
 * A same-tenant write that only the highest-ranked recorded persona made shows no role gap (`highest_ranked_actor_only`).
 * A publicly served object and a sensor-confirmed no-op are refused for every review, and a lead with an unreadable
 * witness is never argued.
 *
 * Blindness firewall: `SealedEffectCase` is the reviewer's whole view of a lead, and it cannot carry what any earlier
 * judge of the lead concluded. Every withheld field (`blindness.ts`) is typed `never` on the case and on the brief built from it
 * (`AttorneyBrief`), so handing the reviewer a reject code, a hint, a board post or a verifier's own commentary is a
 * `tsc` error, not a convention.
 */
import { gatedCredentialOf } from './gated-credential.ts'
import { isDeepStrictEqual } from 'node:util'
import { isLeadAdmitClass, type LeadAdmitClass, type StoredWitnessRef } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbEffectBearing } from '../../core/ports/sealed-effect-witness.ts'
import type { NamedSecret } from '../../redact.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { isHighestRankedOnly } from './actor-standing.ts'
import type { WithholdsPriorJudgment } from './blindness.ts'
import { issuancesBehind } from './authority-gain.ts'
import { conflictingDenialsOf } from './case-denial-lines.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  routedCaseLeadOf,
  shownDenialKeysOf,
  shownIdentityKeysOf,
  shownSiblingsOf,
  type CaseLead,
  type DefenseCaseDoc,
  type ObservedDenialFact,
  type ShownSiblings,
} from './case-file.ts'
import { standaloneRecordsOf } from './prober-recipient.ts'
import { acquittalObligationOf } from './escalated-effect.ts'
import { personaProbeOf } from './sibling-facts.ts'
import { caseRouteOf, type CaseRoute } from './sibling-policy-reopen.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import type { HostDraw } from './host-draw.ts'
import { wireReachabilityOf } from './probe-reachability.ts'
import {
  canonicalSealedEffectKeyOf,
  claimsOfLeads,
  sealedEffectAxisOf,
  storedSinkRouteOf,
  type EffectClaim,
  type StoredSinkRoute,
} from './sealed-effect-claims.ts'
import { vetoesEveryReview, wireCannotSettle } from './refusal-reach.ts'
import {
  outlivesItsRound,
  pollutionDetailOf,
  type PollutionFact,
  type RunAuthority,
  type SuspectedGrantFact,
} from './state-pollution.ts'
import {
  settleWitnessEffect,
  unprovedWireOf,
  type LiveEffectWitness,
  type SealedEffectSource,
  type ThinWireRefusalReason,
  type ThinWireSettlement,
  type WitnessSettlement,
} from './thin-wire-effect.ts'
import {
  factScopeOf,
  settledQuestionOf,
  type AcquittalObligation,
  type ReviewPremise,
  type ReviewQuestion,
} from './verdict-facts-shared.ts'
import {
  decodedRequestOf,
  dominatesOnWire,
  isAnonymousKisFact,
  leafCarries,
  mintsOf,
  probeReachOf,
  responseLeavesOf,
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
  /** The host sealed no live effect for it: its recorded wire proves none. */
  | 'unwitnessed_source_only'
  /** The run changed a grant, a role or the state under test on every universe the lead was witnessed on. */
  | 'state_pollution'
  /** The write shows only that the highest-ranked recorded persona may run it: no lower-ranked one was served it. */
  | 'highest_ranked_actor_only'
  /** An earlier close acquitted the same case on the same evidence (`acquittal-cache.ts`). */
  | 'already_acquitted'
  /** An earlier close convicted the same case on the same evidence, and its row stands (`conviction-cache.ts`). */
  | 'already_judged'

/** What the wire settled for a lead no live effect was witnessed for. */
type UnwitnessedWire = Exclude<ThinWireSettlement, { readonly kind: 'live_effect' }>

/** Why an entry was excluded; a polluted lead keeps what polluted each of its witnesses, in witness order. */
type ExclusionCause =
  | {
      readonly reason: 'state_pollution'
      readonly pollution: NonEmpty<PollutionFact>
      /** The most any witness of the lead settles with every pollution set aside: whether an effect was witnessed at all. */
      readonly wire: ThinWireSettlement
    }
  | { readonly reason: 'unwitnessed_source_only'; readonly wire: UnwitnessedWire }
  | {
      readonly reason: Exclude<SourceReviewExclusion, 'state_pollution' | 'unwitnessed_source_only'>
    }

/** Every reason a lead of the plan goes to no reviewer. The run viewer has a plain sentence for each. */
export type LeadSkipReason = SourceReviewExclusion | ThinWireRefusalReason | 'snapshot_unresolved'

/** One intake decision. */
export type ReviewIntake =
  | {
      readonly kind: 'review'
      readonly lead: StoredVerificationLead
      readonly route: CaseRoute
      readonly case: SealedEffectCase
      readonly acquittalObligation: AcquittalObligation
      readonly storedSink: StoredSinkRoute | 'none'
      /** The question this review argues (the witness's own oracle): host routing, never shown to the reviewer. */
      readonly question: ReviewQuestion
      /** The sibling denials the case shows (`shownDenialKeysOf`): evidence of its acquittal key, never shown as such. */
      readonly shownDenials: readonly string[]
      /** The keys of the identity reads the case shows (`shownIdentityKeysOf`). */
      readonly shownIdentityKeys: readonly string[]
      /** The recorded exchanges of the suspected grants the case shows: evidence of its conviction key. */
      readonly suspectedGrantIds: readonly string[]
      /** Every claim the run's leads make on this one effect, `lead`'s own included. */
      readonly claims: readonly EffectClaim[]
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
  'lead' | 'question' | 'shownDenials' | 'acquittalObligation' | 'storedSink'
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

/** What the run left besides its leads, and what earlier closes decided. */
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
  /** The keys of every conviction an earlier close recorded (`conviction-cache.ts`). */
  readonly convicted: ReadonlySet<string>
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
  /** The choices the dedup of this close already settled over the same facts: those leads are not settled again. */
  readonly settledChoices: SettledChoices
}

/** What picking a lead's argued witness reads. */
export type WitnessChoiceInput = Pick<
  UnifiedIntakeInput,
  'witnessesOf' | 'observedDenialsOf' | 'effects' | 'authority'
> & { readonly source: Pick<SourceReviewFactsOfRun, 'routes'> }

/** A witness, what it settled (once), and whether the actor was refused its probed object elsewhere. */
type SettledWitness = LeadWitness &
  WitnessSettlement & {
    /** The lead under the declared route this witness's probe names. */
    readonly caseLead: CaseLead
    readonly denied: boolean
    /** The grants only this round's window ties to its probe. */
    readonly suspected: readonly SuspectedGrantFact[]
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

/**
 * `f` reads the very URL a REST write `probe` was sent to, and the record it serves states `marker` itself: that record is
 * the probed object, however the path spells it (a slug is no id the host can tell from a route word). A record inside an
 * array is one of a listing, which a write to the same URL may only add to; another query may select another object, and one
 * path of a multiplexed endpoint names many: none of these counts.
 */
function statedByProbedUrl(f: KisFact, probe: KisFact, marker: string): boolean {
  const [read, write] = [decodedRequestOf(f), decodedRequestOf(probe)]
  const wanted = marker.toLowerCase()
  return (
    !write.isReadOperation &&
    write.transport === 'rest' &&
    read.transport === 'rest' &&
    read.isReadOperation &&
    f.origin === probe.origin &&
    f.path === probe.path &&
    isDeepStrictEqual(kisQueryPairsOf(f), kisQueryPairsOf(probe)) &&
    [...standaloneRecordsOf(f).values()].some(record =>
      Object.values(record).some(v => typeof v === 'string' && v.toLowerCase().includes(wanted)),
    )
  )
}

/**
 * A recorded answer about the probed object shows `marker`: the probe's own, the record served at the URL it writes, or
 * one naming an id the probe names.
 */
function isShownOnProbedObject(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  marker: string,
): boolean {
  const reach = probeReachOf(snapshot, probe)
  return snapshot.facts.some(f => {
    const shown = responseLeavesOf(f)
    return (
      (shown.kind === 'json' || shown.kind === 'markup') &&
      leafCarries(shown.leaves, marker) &&
      (f.exchangeId === probe.exchangeId || statedByProbedUrl(f, probe, marker) || reach.object(f))
    )
  })
}

/**
 * Who the host attests as an owner of the probed object: the writer of its anchor, and the holder of each counterparty mint.
 * Every planted seed of the run is on the ledger, so a `grant_seed` names an owner only where the object shows it.
 */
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
      custody.get(c.value) === 'counterparty' &&
      (c.purpose !== 'grant_seed' || isShownOnProbedObject(snapshot, probe, c.value))
        ? [c.ownerPersona]
        : [],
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
  const isSuspect = w.suspected.length > 0
  if (isSuspect !== best.suspected.length > 0) return !isSuspect
  if (w.denied !== best.denied) return w.denied
  return ownerOutranksProber(w) && !ownerOutranksProber(best)
}

/**
 * The ONE witness a lead is argued on, picked by host facts alone: a live effect, then a served-only one, then a refused
 * one; within each, one with no suspected grant first, then an object the actor was refused elsewhere, then one whose owner outranks the actor, then
 * witness order (of two tries of one same request a lead keeps the earliest served one alone, `selectWireLeads`).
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

/** What a lead's wire leaves unproved. */
function unwitnessedDetailOf(wire: UnwitnessedWire): string {
  switch (wire.kind) {
    case 'source_only':
      return `unwitnessed_source_only: ${unprovedWireOf(wire.witness)}`
    case 'refused':
      return `${wire.reason}: ${wire.detail}`
    default:
      return assertNever(wire, 'UnwitnessedWire')
  }
}

/** What the host recorded behind an exclusion; `null`: its reason says it all. */
export function exclusionDetailOf(entry: ExcludedIntake): string | null {
  switch (entry.reason) {
    case 'state_pollution': {
      const { wire } = entry
      const polluted = pollutionDetailOf(entry.pollution)
      return wire.kind === 'live_effect' ? polluted : `${polluted} | ${unwitnessedDetailOf(wire)}`
    }
    case 'unwitnessed_source_only':
      return unwitnessedDetailOf(entry.wire)
    case 'highest_ranked_actor_only':
    case 'already_acquitted':
    case 'already_judged':
      return null
    default:
      return assertNever(entry, 'ExclusionCause')
  }
}

const probeOf = ({ snapshot }: LeadWitness): KisFact | undefined =>
  snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)

/** `p` sealed the exchange `id`, on a lab fork `probe` is host-attested off. */
const ranOnOtherFork = ({ snapshot }: LeadWitness, id: string, probe: KisFact): boolean => {
  const cause = snapshot.facts.find(f => f.exchangeId === id)
  return cause !== undefined && ranOnForeignFork(cause, [probe])
}

/**
 * Whether what polluted one of `polluted` may have reached `w` too: always, unless each ran its probe on a lab fork that
 * `w`'s probe is host-attested off (a live-target, unattested or same-fork pollution isolates nothing), or both its probe
 * and every exchange behind its pollution are on the run's record after `w`'s probe: a later change reaches no answer
 * already given, and neither does the write `w`'s probe itself made. A grant recorded before `w` still taints it, though
 * only the later attempt sealed it, and so does a pollution whose verdict names no exchange.
 * A cause on a lab fork `w`'s probe is attested off never reached it.
 */
function taintedByPolluted(
  w: SettledWitness,
  polluted: readonly SettledWitness[],
  { recordedBefore }: RunAuthority,
): boolean {
  const probe = probeOf(w)
  return polluted.some(p => {
    const source = probeOf(p)
    if (probe === undefined || source === undefined) return true
    if (ranOnForeignFork(source, [probe])) return false
    const isLater = (exchangeId: string): boolean => recordedBefore(probe, { exchangeId })
    const suspected = p.suspected.flatMap(s => s.exchangeIds)
    if (![source.exchangeId, ...suspected].every(isLater)) return true
    if (p.pollutes !== 'lead') return false
    const { causes } = p.pollution
    switch (causes.kind) {
      case 'unplaced':
        return true
      case 'exchanges':
        return !causes.ids.every(
          id => id === probe.exchangeId || isLater(id) || ranOnOtherFork(p, id, probe),
        )
      default:
        return assertNever(causes, 'PollutionCauses')
    }
  })
}

/** The raw exchanges of every suspected grant that may have reached `w`, its own and those of its lead's other attempts. */
function suspectedGrantsOn(
  w: SettledWitness,
  settled: readonly SettledWitness[],
  run: RunAuthority,
): KisFact[] {
  const reaching = settled.filter(p => p === w || taintedByPolluted(w, [p], run))
  const grants = reaching.flatMap(({ suspected, snapshot }) => {
    const ids = new Set(suspected.flatMap(s => s.exchangeIds))
    return snapshot.facts.filter(f => ids.has(f.exchangeId))
  })
  return [...new Map(grants.map(f => [f.exchangeId, f])).values()]
}

/** `snapshot` holding each of `grants`: one another attempt recorded rides as a run-wide exchange. */
function besideGrants(
  snapshot: KernelInputSnapshotV1,
  grants: readonly KisFact[],
): KernelInputSnapshotV1 {
  const held = new Set(snapshot.facts.map(f => f.exchangeId))
  const added = grants.filter(f => !held.has(f.exchangeId))
  if (added.length === 0) return snapshot
  const { claims, facts } = snapshot
  const priorRunGrants = [...(claims.priorRunGrants ?? []), ...added.map(f => f.exchangeId)]
  return { ...snapshot, facts: [...facts, ...added], claims: { ...claims, priorRunGrants } }
}

/**
 * A same-tenant role claim on a live write that only the highest-ranked recorded persona made (`isHighestRankedOnly`). A
 * cross-tenant claim is about another tenant's records, which no rank grants, so it is always argued; so is a write on a
 * record the application itself stated, before the write, as another persona's.
 */
function provesNoRoleGap(
  { snapshot, wire, denied, caseLead }: SettledWitness,
  denials: readonly ObservedDenialFact[],
): boolean {
  const probe = personaProbeOf(snapshot)
  if (wire.kind !== 'live_effect' || denied || probe === null) return false
  const question = settledQuestionOf(kisOracleIdentityOf(snapshot))
  return (
    question.kind === 'access_control' &&
    question.actor === 'same_tenant' &&
    isHighestRankedOnly(snapshot, probe, denials, objectOwnersOf(snapshot, probe)) &&
    shownSiblingsOf({ lead: caseLead, snapshot, observedDenials: denials }).preWrite?.actor !==
      'is_not_owner'
  )
}

type LiveEffectSettlement = Extract<ThinWireSettlement, { readonly kind: 'live_effect' }>

/** What a lead is argued on, or the decision that ends it at `$0`. */
type WitnessChoice =
  | {
      readonly kind: 'argued'
      readonly witness: SettledWitness
      readonly settled: LiveEffectSettlement
      readonly observedDenials: readonly ObservedDenialFact[]
      /** What its case file shows beside the probe, selected once: the case file and the acquittal key both read it. */
      readonly shown: ShownSiblings
      /** The raw exchanges of the suspected grants its case file must show (`suspectedGrantsOn`). */
      readonly suspectedGrants: readonly KisFact[]
      readonly storedSink: StoredSinkRoute | 'none'
    }
  | {
      readonly kind: 'decided'
      readonly intake: Exclude<ReviewIntake, { readonly kind: 'review' }>
    }
type ArguedChoice = Extract<WitnessChoice, { readonly kind: 'argued' }>

/** The choice made for one lead, and how many of its witnesses were read back for it. */
export interface SettledChoice {
  readonly choice: WitnessChoice
  /** The claims of the lead and of each one folded into it. */
  readonly claims: readonly EffectClaim[]
  readonly witnessesRead: number
}

/** By the lead object itself. A choice holds the capsules of its witness: drop the map once the briefs are built. */
export type SettledChoices = ReadonlyMap<StoredVerificationLead, SettledChoice>

function settleChoice(input: WitnessChoiceInput, lead: StoredVerificationLead): SettledChoice {
  const read = input.witnessesOf(lead)
  return {
    choice: chooseWitness(input, lead, read),
    claims: claimsOfLeads([lead]),
    witnessesRead: read.kind === 'unreadable' ? 0 : read.witnesses.length,
  }
}

function chooseWitness(
  input: WitnessChoiceInput,
  lead: StoredVerificationLead,
  read: LeadWitnesses,
): WitnessChoice {
  const decided = (intake: Exclude<ReviewIntake, { kind: 'review' }>): WitnessChoice => ({
    kind: 'decided',
    intake,
  })
  if (read.kind === 'unreadable') return decided({ kind: 'snapshot_unresolved', lead })
  const [own, ...alternates] = read.witnesses
  const observedDenials = input.observedDenialsOf(lead)
  const settle = (w: LeadWitness): SettledWitness => {
    const caseLead = routedCaseLeadOf(lead, w.snapshot, input.source.routes)
    const suspected: SuspectedGrantFact[] = []
    const onSuspected = (grant: SuspectedGrantFact): void => void suspected.push(grant)
    return {
      ...w,
      ...settleWitnessEffect(w.snapshot, input.effects, {
        ...input.authority,
        windowGrants: { kind: 'shown_to_reviewer', onSuspected },
      }),
      suspected,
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
  // Only pollution that may reach another witness is checked against its fork and recorded order.
  const polluted = settled.filter(w => w.pollution !== null)
  const tainting = settled.filter(w => w.pollutes === 'lead' && outlivesItsRound(w.pollution))
  const [first, ...others] = settled.filter(
    w => w.pollution === null && !taintedByPolluted(w, tainting, input.authority),
  )
  if (first === undefined) {
    const [cause, ...more] = polluted.flatMap(w => w.pollution ?? [])
    // Only a polluted witness taints another, so a lead with no clean witness always names what polluted it.
    if (cause === undefined) throw new Error('A lead lost every witness to no recorded pollution.')
    const wireAlone = { ...input.authority, pollution: 'set_aside' } as const
    const wires = settled.map(w =>
      w.pollution === null
        ? w.wire
        : settleWitnessEffect(w.snapshot, input.effects, wireAlone).wire,
    )
    const wire = wires.reduce((best, w) => (precedenceOf(w) < precedenceOf(best) ? w : best))
    return decided(
      excluded(lead.id, { reason: 'state_pollution', pollution: [cause, ...more], wire }),
    )
  }
  const clean = [first, ...others]
  // Another witness of the lead may still show a lower-ranked persona served, so only the attempts that show none drop out.
  const [open, ...rest] = clean.filter(w => !provesNoRoleGap(w, observedDenials))
  const isRankSettled =
    clean.some(w => w.wire.kind === 'live_effect') &&
    ![open, ...rest].some(w => w?.wire.kind === 'live_effect')
  if (open === undefined || isRankSettled)
    return decided(excluded(lead.id, { reason: 'highest_ranked_actor_only' }))
  const witness = argumentWitnessOf([open, ...rest])
  const admitClass = admitClassOf(lead)
  const unsettleable = admitClass !== null && wireCannotSettle(admitClass)
  const { wire: thinWire } = witness
  switch (thinWire.kind) {
    case 'refused':
      return unsettleable || reachedSinkUnserved(witness)
        ? decided(excluded(lead.id, { reason: 'unwitnessed_source_only', wire: thinWire }))
        : refused(thinWire)
    case 'source_only':
      return decided(excluded(lead.id, { reason: 'unwitnessed_source_only', wire: thinWire }))
    case 'live_effect': {
      const { caseLead, snapshot } = witness
      const shown = shownSiblingsOf({ lead: caseLead, snapshot, observedDenials })
      const suspectedGrants = suspectedGrantsOn(witness, settled, input.authority)
      return {
        ...{ kind: 'argued', witness, settled: thinWire },
        ...{ observedDenials, shown, suspectedGrants },
        storedSink: storedSinkRouteOf(snapshot, thinWire.effect, input.authority.declaredRoute),
      }
    }
    default:
      return assertNever(thinWire, 'ThinWireSettlement')
  }
}

const reviewRefOf = (
  lead: StoredVerificationLead,
  { witness, observedDenials, shown, settled, storedSink }: ArguedChoice,
): SealedReviewRef => ({
  ...{ lead, storedSink },
  question: settledQuestionOf(kisOracleIdentityOf(witness.snapshot)),
  acquittalObligation: acquittalObligationOf(settled.effect),
  shownDenials: shownDenialKeysOf(
    { lead: witness.caseLead, snapshot: witness.snapshot, observedDenials },
    shown,
  ),
})

function decideLead(
  input: UnifiedIntakeInput,
  lead: StoredVerificationLead,
  draw: HostDraw,
): ReviewIntake {
  const { choice, claims } = input.settledChoices.get(lead) ?? settleChoice(input, lead)
  if (choice.kind === 'decided') return choice.intake
  const { witness, settled, observedDenials, shown, suspectedGrants } = choice
  const { snapshot, caseLead } = witness
  const suspectedGrantIds = suspectedGrants.map(f => f.exchangeId)
  const { effect } = settled
  const review = reviewRefOf(lead, choice)
  const authorityGain = effect.kind === 'authority_gain' ? effect : 'none'
  const presentedValueSources =
    effect.kind === 'disclosure' ||
    effect.kind === 'state_delta' ||
    effect.kind === 'minted_credential_reach' ||
    effect.kind === 'authority_gain'
      ? issuancesBehind(snapshot, effect.probeExchangeId, input.authority.declaredRoute).map(
          f => f.exchangeId,
        )
      : []
  const doc = defenseCaseDocOf(
    {
      ...{ lead: caseLead, secrets: input.secrets, draw, observedDenials },
      snapshot: besideGrants(snapshot, suspectedGrants),
    },
    shown,
    suspectedGrantIds,
    effect.kind === 'disclosure' && effect.carrier.kind === 'sealed_delivery'
      ? effect.carrier.delivery
      : 'none',
    effect.kind === 'credential_takeover' || effect.kind === 'minted_credential_reach'
      ? effect
      : 'none',
    { authorityGain, presentedValueSources },
  )
  return {
    kind: 'review',
    ...review,
    shownIdentityKeys: shownIdentityKeysOf(shown),
    ...{ route: caseRouteOf(caseLead), suspectedGrantIds, claims },
    case: {
      kind: 'sealed_effect',
      doc,
      effect,
      bearing: settled.bearing,
      premise: {
        operation: reviewedOperationOf(snapshot, settled),
        effectPlane: sealedEffectAxisOf(effect),
        acquittalObligation: review.acquittalObligation,
        gatedCredential: gatedCredentialOf(snapshot, input.secrets)?.credential ?? 'none',
        conflictingDenials: conflictingDenialsOf(
          factScopeOf(kisOracleIdentityOf(snapshot)),
          doc.observedDenials,
        ),
      },
    },
  }
}

/** A lead that would argue the probe exchange another lead's review already argues. */
export interface DuplicateReview {
  readonly lead: StoredVerificationLead
  readonly reviewedAs: StoredVerificationLead
  readonly probeExchangeId: string
}

/** A lead the intake would argue, on the one witness its review would show. */
interface ArguedLead {
  readonly lead: StoredVerificationLead
  readonly witness: SettledWitness
  /** An earlier close convicted this lead: no sibling claim buys its effect a second conviction. */
  readonly isConvicted: boolean
}

const isReverify = ({ lead }: ArguedLead): boolean =>
  lead.operatorDisposition === 'reverify_requested'

function standsBefore(a: ArguedLead, b: ArguedLead): boolean {
  if (isReverify(a) !== isReverify(b)) return isReverify(a)
  return a.isConvicted === b.isConvicted ? isArguedBefore(a.witness, b.witness) : a.isConvicted
}

/**
 * One review per sealed effect, carrying every claim made on it (`sealed-effect-claims.ts`): a proof seals the same
 * exchange under several oracles, and two blind reviews of it can only repeat or contradict each other. A review asks
 * about its ONE argued probe, so an exchange it merely has on record (an alternate witness, a control, another
 * persona's request) never folds the lead that argues that exchange. Only leads the intake would argue are folded (one
 * it settles at `$0`, or an earlier close acquitted, neither folds nor replaces another), and only within one
 * normalized origin and operation (a batched exchange carries several) and one effect kind; stored scripts fold by the
 * write, input and declared page route they share (`storedSinkRouteOf`). A lead to re-verify stands first, then one convicted, then
 * the better witness (`isArguedBefore`), then the earlier lead. Kept leads stay in order, each with its settled choice.
 */
export function oneReviewPerProbeExchange(
  input: WitnessChoiceInput & {
    /** An acquitted lead is not argued again, so it can stand for no other. */
    readonly isAcquitted: (review: SealedReviewRef) => boolean
    /** A conviction of the lead is stored. */
    readonly isConvicted: (lead: StoredVerificationLead) => boolean
  },
  leads: readonly StoredVerificationLead[],
): {
  readonly leads: readonly StoredVerificationLead[]
  readonly duplicates: readonly DuplicateReview[]
  /** The choice of every kept lead, for the intake of the same close (`UnifiedIntakeInput.settledChoices`). */
  readonly settledChoices: Map<StoredVerificationLead, SettledChoice>
} {
  const settledChoices = new Map<StoredVerificationLead, SettledChoice>()
  const reviews = new Map<string, ArguedLead>()
  const keyOf = new Map<StoredVerificationLead, readonly [key: string, probe: string]>()
  for (const lead of leads) {
    const settled = settleChoice(input, lead)
    settledChoices.set(lead, settled)
    const { choice } = settled
    if (choice.kind === 'decided' || input.isAcquitted(reviewRefOf(lead, choice))) continue
    const { probeExchangeId } = choice.settled.effect
    const key = canonicalSealedEffectKeyOf(lead, choice.settled.effect, choice.storedSink)
    keyOf.set(lead, [key, probeExchangeId])
    const argued = { lead, witness: choice.witness, isConvicted: input.isConvicted(lead) }
    const best = reviews.get(key)
    if (best === undefined || standsBefore(argued, best)) reviews.set(key, argued)
  }
  const duplicates = leads.flatMap((lead): DuplicateReview[] => {
    const [key, probeExchangeId] = keyOf.get(lead) ?? []
    const review = key === undefined ? undefined : reviews.get(key)
    return review === undefined || review.lead === lead || probeExchangeId === undefined
      ? []
      : [{ lead, reviewedAs: review.lead, probeExchangeId }]
  })
  const folded = new Set(duplicates.map(d => d.lead))
  for (const lead of folded) settledChoices.delete(lead)
  for (const [reviewedAs, group] of Map.groupBy(duplicates, d => d.reviewedAs)) {
    const claims = claimsOfLeads([reviewedAs, ...group.map(d => d.lead)])
    settledChoices.set(reviewedAs, { ...settledChoices.get(reviewedAs)!, claims })
  }
  return { leads: leads.filter(lead => !folded.has(lead)), duplicates, settledChoices }
}

/** Decide every stored lead in order (one host draw sequence: a seeded replay is exact); a board post is no candidate. */
export function selectUnifiedReviewCandidates(
  input: UnifiedIntakeInput,
  draw: HostDraw,
): readonly ReviewIntake[] {
  return input.leads.map(lead => decideLead(input, lead, draw))
}
