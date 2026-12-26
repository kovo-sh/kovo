/**
 * The post-loop review intake: ONE deduplicated queue of everything a run left for the blind reviewer, decided at `$0`
 * from sealed witnesses and `kovo-board lead` posts (pure over its inputs).
 *
 *   - `sealed_effect`: the host sealed a live effect (`thin-wire-effect.ts`); only this case can settle Tier 2;
 *   - `source_only`: nothing on the wire shows an effect, so the source alone is argued and the review settles through the
 *     Tier 3 mint (`tier3-verdict-mint.ts`). It is a sealed lead that was only `served`, a sealed lead of a class the
 *     wire could never settle (`safety_blocked_destructive`, `unseedable_custody`), a sealed lead whose run changed a
 *     grant, role or the state under test (its effect proves nothing, so the raw event is disclosed instead), or a board
 *     lead. Posts naming the same operation, contract and actors (`reviewedQuestionOf`) are one case carrying every
 *     claim text, so a same-tenant role claim and a cross-tenant one on one operation are two cases. Posts naming no known
 *     class are a group of their own, argued once as an access-control claim and once as a defect (`reviewClassesOf`).
 *     Two more leads start here whatever the thin wire refused: a sink claim whose probe reached its handler and was
 *     answered without a `2xx` (`wireReachabilityOf`), and a raw served exchange whose actor was refused that object on a
 *     sibling route (`same_object_sibling`), which names its exchanges instead of a sealed capsule.
 *
 * Whether a sealed review or a proof settles a claim is one relation, `answersQuestion`: the same contract about the same
 * actors, an unscoped class meeting either. A selector wire veto is directional (`refutesQuestion`): one about narrow
 * actors never drops a claim that names none. A source review argued only its own claims, so its stored row settles the
 * identical question alone (`asksSameQuestion`). Never source-reviewed (counted): a question Tier 1 proved on the
 * operation, or one an earlier close already corroborated or source-reviewed there; a class the source review
 * does not cover; a lead with an
 * unreadable witness; a board lead that names no exact
 * `METHOD /path` operation; a board post whose question a sealed lead's own source review argues on its exact operation
 * (each post is decided on its own class, and the ones left open are one case; a post on an operation with a live effect
 * stays open here, and the pass drops it only once that review settled its question, `sealedExclusionOf`); a board post whose question the wire already refuted on
 * the exact object it names (`namesRefutedObject`; a post about a whole `/docs/:id` route stays open when one document is
 * refuted, and so does one about `/doc` when only `/doc?id=1` is; `refuted_on_wire`: a kernel refutation or an anonymous
 * serve the lead selector dropped a probe for, or a lead refused here as a public object or a sensor-confirmed no-op; a
 * setup gap or an unserved probe refutes nothing). A
 * publicly served object and a sensor-confirmed no-op are refused for every review; so is a polluted `explore_unproved`
 * read: what the run itself granted explains the serve.
 *
 * Blindness firewall: `SealedEffectCase` is the reviewer's whole view of a lead, and it cannot carry what any earlier
 * judge of the lead concluded. Every withheld field (`blindness.ts`) is typed `never` on the case and on the brief built from it
 * (`AttorneyBrief`), so handing the reviewer a reject code, a hint, a board post or a verifier's own commentary is a
 * `tsc` error, not a convention. Sealed cases take their host draws before any source-only
 * case, so no co-resident lead or post moves a byte of their brief.
 */
import {
  denialIdsOf,
  isLeadAdmitClass,
  type LeadAdmitClass,
  type StoredWitnessRef,
} from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbEffectBearing } from '../../core/ports/sealed-effect-witness.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isExactOperation } from '../../core/url/exact-operation.ts'
import {
  canonicalLeadOperationKey,
  confirmedOperationKeyCovers,
  leadOperationKeyCovers,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { WireVetoedOperation } from '../leads/lead-admission.ts'
import { kisOracleIdentityOf, type KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import type { WithholdsPriorJudgment } from './blindness.ts'
import { boardOriginOf, originCandidatesOf, type RunOrigins } from './board-origin.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  routedCaseLeadOf,
  shownDenialKeysOf,
  type CaseLead,
  type DefenseCaseDoc,
  type ObservedDenialFact,
} from './case-file.ts'
import { exactTargetOf, targetNamedBy, type ExactTarget } from './exact-target.ts'
import type { HostDraw } from './host-draw.ts'
import { wireReachabilityOf } from './probe-reachability.ts'
import type { RunAuthority } from './state-pollution.ts'
import {
  settleWitnessEffect,
  unprovedWireOf,
  type LiveEffectWitness,
  type SealedEffectSource,
  type ThinWireRefusalReason,
  type ThinWireSettlement,
  type WitnessSettlement,
} from './thin-wire-effect.ts'
import type { SourceEvidenceWireWitness } from './tier3-verdict-mint.ts'
import {
  factScopeOf,
  answersQuestion,
  asksSameQuestion,
  refutesQuestion,
  reviewClassesOf,
  reviewLabelOf,
  reviewTermsOf,
  reviewedQuestionOf,
  settledQuestionOf,
  type ReviewQuestion,
  settlesReviewOf,
  type ReviewPremise,
} from './verdict-facts-shared.ts'
import { reviewedOperationOf } from './wire-facts.ts'

/** A lead whose live effect the host sealed: the ONLY case a Tier 2 reviewer is shown. */
export type SealedEffectCase = {
  readonly kind: 'sealed_effect'
  readonly doc: DefenseCaseDoc
  readonly effect: LiveEffectWitness
  /** How the run's DB / OS sensors bore on `effect`. */
  readonly bearing: DbEffectBearing
  readonly premise: ReviewPremise
} & WithholdsPriorJudgment

/** One operation as an intake row names it. */
export interface ReviewedOperationRef {
  readonly origin: string
  readonly operationKey: string
}

/** An operation settled outside this pass, for the question its class asks (`settlesReviewOf`) alone. */
export interface SettledOperationRef extends ReviewedOperationRef {
  readonly vulnClass: string
}

/** The reviewed operation and the intake row it started from (the persisted Tier 3 row's identity). */
export interface SourceReviewSubject extends ReviewedOperationRef {
  readonly sourceLeadRef: string
  readonly method: string
  readonly pathTemplate: string
}

/**
 * Whether the run itself changed a grant, a role or the state under test around the recorded probe. `events` are raw
 * redacted wire facts (`PollutionFact.events`), safe to show the reviewer: no reject code, no persona handle.
 */
export type RunInterference =
  | { readonly kind: 'none' }
  | { readonly kind: 'state_changed'; readonly events: readonly string[] }

/** A lead's recorded wire, as every source-only case that has one shows it. */
interface RecordedWire {
  readonly lead: StoredVerificationLead
  /** The lead under the declared route its probe names, and the sibling denials recorded on its origin. */
  readonly caseLead: CaseLead
  readonly observedDenials: readonly ObservedDenialFact[]
  readonly snapshot: KernelInputSnapshotV1
  readonly interference: RunInterference
}

/** Where a source-only review starts. */
export type SourceOnlyOrigin =
  | {
      readonly kind: 'board_lead'
      /** The repository area the first post came from. */
      readonly area: string
      /** The class the posts name (`unspecified`: none), whichever class the case is reviewed under. */
      readonly statedClass: string
      readonly claims: readonly string[]
    }
  | (RecordedWire & {
      readonly kind: 'kernel_reject'
      readonly witness: SourceEvidenceWireWitness
    })
  | (RecordedWire & {
      readonly kind: 'explore_wire'
      readonly probeExchangeId: string
      /** The probe, then the refusals of its object on sibling routes. */
      readonly exchangeIds: readonly string[]
    })

/** A case the wire cannot tell from a silent no-op, or never showed at all: never Tier 2, whatever else is known. */
export interface SourceOnlyCase {
  readonly kind: 'source_only'
  readonly subject: SourceReviewSubject
  readonly vulnClass: string
  readonly premise: ReviewPremise
  /** The host's own statement of what the recorded wire lacks. */
  readonly unproved: string
  readonly origin: SourceOnlyOrigin
}

export type SourceReviewExclusion =
  | 'already_proved'
  | 'already_corroborated'
  | 'already_source_reviewed'
  | 'covered_by_kernel_reject'
  | 'covered_by_live_effect'
  /** The recorded wire refuted the post's question on the object it names. */
  | 'refuted_on_wire'
  /** An earlier close acquitted the same case on the same evidence (`acquittal-cache.ts`). */
  | 'already_acquitted'
  | 'class_not_in_scope'
  | 'no_approved_origin'
  | 'unrouted_board_lead'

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
  | { readonly kind: 'source_review'; readonly case: SourceOnlyCase }
  | {
      readonly kind: 'refused'
      readonly lead: StoredVerificationLead
      readonly refusal: Extract<ThinWireSettlement, { readonly kind: 'refused' }>
    }
  | {
      readonly kind: 'excluded'
      readonly sourceLeadRef: string
      readonly reason: SourceReviewExclusion
    }
  | { readonly kind: 'snapshot_unresolved'; readonly lead: StoredVerificationLead }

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

/** The run facts a source-only case is decided on, and the acquittals of earlier closes. */
export interface SourceReviewFactsOfRun extends RunOrigins {
  readonly boardLeads: readonly BoardLeadPost[]
  /** Operations Tier 1 confirmed, this session or an earlier one. */
  readonly proved: readonly SettledOperationRef[]
  /** Operations an earlier close of the run corroborated (Tier 2) or source-reviewed (Tier 3). */
  readonly corroborated: readonly SettledOperationRef[]
  readonly reviewed: readonly (ReviewedOperationRef & { readonly vulnClass: string })[]
  /** Objects the lead selector dropped on a strict wire veto (`WireLeadSelection.wireVetoes`). */
  readonly wireVetoes: readonly WireVetoedOperation[]
  /** The keys of every case an earlier close acquitted (`acquittal-cache.ts`), sealed effects included. */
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

/**
 * The ONE witness a lead is argued on, picked by host facts alone: a live effect, then a served-only one, then a refused
 * one; within each, an object the actor was refused elsewhere first, then witness order.
 */
const argumentWitnessOf = (
  witnesses: readonly [SettledWitness, ...SettledWitness[]],
): SettledWitness =>
  witnesses.reduce((best, w) => {
    const byWire = precedenceOf(w.wire) - precedenceOf(best.wire)
    return byWire < 0 || (byWire === 0 && w.denied && !best.denied) ? w : best
  })

/** Kernel reject classes the live wire could never settle: they are reviewed from source whatever the wire shows. */
function wireCannotSettle(admitClass: LeadAdmitClass): boolean {
  switch (admitClass) {
    case 'safety_blocked_destructive':
    case 'unseedable_custody':
      return true
    case 'premise_gap':
    case 'taxonomy_unclassified':
    case 'structural_block':
    case 'control_gap':
      return false
    default:
      return assertNever(admitClass, 'LeadAdmitClass')
  }
}

const admitClassOf = ({ admitClass }: StoredVerificationLead): LeadAdmitClass | null =>
  admitClass !== null && isLeadAdmitClass(admitClass) ? admitClass : null

/** Whether a refusal vetoes the lead for every review (else it only says that the wire shows no effect). */
function vetoesEveryReview(reason: ThinWireRefusalReason): boolean {
  switch (reason) {
    case 'probe_unrecorded':
    case 'anonymous_public_object':
    case 'db_sensor_confirmed_noop':
      return true
    // The effect proves nothing, but the source can still be read (Tier 3 only).
    case 'intervening_state_pollution':
    case 'probe_not_served':
    case 'own_object_disclosed':
    case 'wire_read_lacks_counterparty_data':
      return false
    default:
      return assertNever(reason, 'ThinWireRefusalReason')
  }
}

/**
 * Whether a refusal is a wire fact against the claim itself, so it also answers a board post asking the same question. Any
 * other refusal is a gap of this one attempt and leaves the post open.
 */
function refutesOnWire(reason: ThinWireRefusalReason): boolean {
  switch (reason) {
    case 'anonymous_public_object':
    case 'db_sensor_confirmed_noop':
      return true
    case 'probe_unrecorded':
    case 'intervening_state_pollution':
    case 'probe_not_served':
    case 'own_object_disclosed':
    case 'wire_read_lacks_counterparty_data':
      return false
    default:
      return assertNever(reason, 'ThinWireRefusalReason')
  }
}

/**
 * A sink claim whose probe reached its handler without a `2xx` answer: the wire settles nothing about the sink, so the
 * lead is argued from source (Tier 3). An access-control claim rests on the answer itself and stays refused.
 */
const reachedSinkUnserved = ({ wire, snapshot }: SettledWitness): boolean => {
  if (wire.kind !== 'refused' || wire.reason !== 'probe_not_served') return false
  if (factScopeOf(kisOracleIdentityOf(snapshot)) !== 'not_access_control') return false
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  return probe !== undefined && wireReachabilityOf(probe).kind === 'sink_reached_non_2xx'
}

/**
 * An explore witness whose actor was refused the served object on a sibling route. It holds no control of its own
 * operation, so the thin wire never settles it as a live effect; one the run's own grant explains proves nothing.
 */
const isSiblingWitness = ({ ref, wire, pollution }: SettledWitness): boolean =>
  ref.kind === 'explore' &&
  ref.denial.kind === 'same_object_sibling' &&
  wire.kind === 'refused' &&
  wire.reason === 'wire_read_lacks_counterparty_data' &&
  pollution === null

/** A lead with no live effect, before the run's other operations are known. */
interface UnprovedLead {
  readonly kind: 'unproved'
  readonly lead: StoredVerificationLead
  readonly witness: SettledWitness
  readonly observedDenials: readonly ObservedDenialFact[]
  readonly unproved: string
  readonly interference: RunInterference
}

/** A refused lead, and the objects its witnesses refuted the claim on (`[]`: the refusal is a gap of the attempts). */
type RefusedLead = Extract<ReviewIntake, { kind: 'refused' }> & {
  readonly refutedTargets: readonly ExactTarget[]
}

type LeadDecision =
  | Exclude<ReviewIntake, { kind: 'source_review' | 'excluded' | 'refused' }>
  | RefusedLead
  | UnprovedLead

function decideLead(
  input: UnifiedIntakeInput,
  lead: StoredVerificationLead,
  draw: HostDraw,
): LeadDecision {
  const read = input.witnessesOf(lead)
  if (read.kind === 'unreadable') return { kind: 'snapshot_unresolved', lead }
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
  const settled = [settle(own), ...alternates.map(settle)] as const
  const witness = argumentWitnessOf(settled)
  // One vetoed witness vetoes the lead: a cleaner attempt on the same operation never argues around it.
  const [veto] = settled.flatMap(({ wire }) =>
    wire.kind === 'refused' && vetoesEveryReview(wire.reason) ? [wire] : [],
  )
  const refused = (refusal: RefusedLead['refusal']): RefusedLead => ({
    kind: 'refused',
    lead,
    refusal,
    refutedTargets: settled.flatMap(({ wire, snapshot: s }) => {
      const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
      return wire.kind === 'refused' && refutesOnWire(wire.reason) && probe !== undefined
        ? [exactTargetOf(s, probe)]
        : []
    }),
  })
  if (read.kind === 'partial')
    return veto === undefined ? { kind: 'snapshot_unresolved', lead } : refused(veto)
  const admitClass = admitClassOf(lead)
  const unsettleable = admitClass !== null && wireCannotSettle(admitClass)
  const unproved = (
    why: string,
    interference: RunInterference = { kind: 'none' },
    argued: SettledWitness = witness,
  ): LeadDecision =>
    veto === undefined
      ? {
          kind: 'unproved',
          lead,
          witness: argued,
          observedDenials,
          unproved: why,
          interference,
        }
      : refused(veto)
  // One polluted witness keeps the lead out of Tier 2: a cleaner attempt on the same operation never argues around it.
  const [pollution] = settled.flatMap(w => w.pollution ?? [])
  if (pollution !== undefined && lead.kisSnapshotId !== null) {
    const obtained = settled.some(
      ({ wire }) => wire.kind !== 'refused' || wire.reason === 'intervening_state_pollution',
    )
    if (obtained || unsettleable || reachedSinkUnserved(witness)) {
      const events = pollution.events.map(e => redact(e, input.secrets))
      return unproved(
        `The run changed a grant, role or the state under test (${pollution.code}), so the recorded ` +
          `exchanges prove no policy violation: ${events.join('; ') || 'the verdict names no exchange'}.`,
        { kind: 'state_changed', events },
      )
    }
  }
  const { snapshot, wire: thinWire, caseLead } = witness
  switch (thinWire.kind) {
    case 'refused': {
      if (unsettleable || reachedSinkUnserved(witness)) return unproved(thinWire.detail)
      const sibling = settled.find(isSiblingWitness)
      return sibling === undefined
        ? refused(veto ?? thinWire)
        : unproved(
            "The probe was served an object its actor was refused on that object's own route; nothing recorded shows " +
              'that the probed operation restricts it too.',
            { kind: 'none' },
            sibling,
          )
    }
    case 'source_only':
      return unproved(`The probe was answered ${unprovedWireOf(thinWire.witness)}.`)
    case 'live_effect': {
      const oracle = kisOracleIdentityOf(snapshot)
      return {
        kind: 'review',
        lead,
        case: {
          kind: 'sealed_effect',
          doc: defenseCaseDocOf({
            lead: caseLead,
            snapshot,
            secrets: input.secrets,
            draw,
            observedDenials,
          }),
          effect: thinWire.effect,
          bearing: thinWire.bearing,
          premise: {
            scope: factScopeOf(oracle),
            operation: reviewedOperationOf(snapshot),
          },
        },
        question: settledQuestionOf(oracle),
        shownDenials: shownDenialKeysOf({ lead: caseLead, snapshot, observedDenials }),
      }
    }
    default:
      return assertNever(thinWire, 'ThinWireSettlement')
  }
}

/** Same origin, and either operation key covers the other. */
export const coversOperation = (a: ReviewedOperationRef, b: ReviewedOperationRef): boolean =>
  normalizeOrigin(a.origin) === normalizeOrigin(b.origin) &&
  (leadOperationKeyCovers(a.operationKey, b.operationKey) ||
    leadOperationKeyCovers(b.operationKey, a.operationKey))

/** An operation and the question a sealed review argues on it. */
interface AnsweredQuestionRef extends ReviewedOperationRef {
  readonly question: ReviewQuestion
}

/** The one object of an operation the wire refuted a question on. */
interface RefutedObjectRef extends AnsweredQuestionRef {
  readonly target: ExactTarget
  /** Which claims the refutation reaches: a selector veto its own actors, a refused lead's host fact every claim it meets. */
  readonly reaches: typeof refutesQuestion | typeof answersQuestion
}

/** Whether the post names the very object the wire refuted (`targetNamedBy`); any other post stays open. */
function namesRefutedObject(
  post: BoardLeadPost,
  { target, origin, operationKey }: RefutedObjectRef,
  routes: SourceReviewFactsOfRun['routes'],
): boolean {
  const posted = post.routePath ?? splitLeadOperationKey(post.route ?? '').path
  const { method } = splitLeadOperationKey(operationKey)
  const declared = routes.filter(
    r => r.method.toUpperCase() === method && normalizeOrigin(r.origin) === normalizeOrigin(origin),
  )
  return targetNamedBy(
    target,
    splitOperationSuffix(posted).path,
    declared.map(r => r.pathTemplate),
  )
}

type SourceDecision = Extract<ReviewIntake, { kind: 'source_review' | 'excluded' }>

const excluded = (sourceLeadRef: string, reason: SourceReviewExclusion): SourceDecision => ({
  kind: 'excluded',
  sourceLeadRef,
  reason,
})

/** `a` names exactly the operation `b` does (a source-only review settles no operation its key merely covers). */
export const isExactlyOperation = (a: ReviewedOperationRef, b: ReviewedOperationRef): boolean =>
  normalizeOrigin(a.origin) === normalizeOrigin(b.origin) && a.operationKey === b.operationKey

/** The exclusion a question settled on the operation outside this pass earns, or `null`. */
function settledExclusionOf(
  { proved, corroborated, reviewed }: SourceReviewFactsOfRun,
  subject: SourceReviewSubject,
  vulnClass: string,
): SourceReviewExclusion | null {
  const isProved = proved.some(
    o =>
      normalizeOrigin(o.origin) === normalizeOrigin(subject.origin) &&
      confirmedOperationKeyCovers(o.operationKey, subject.operationKey) &&
      settlesReviewOf(o.vulnClass, vulnClass),
  )
  if (isProved) return 'already_proved'
  if (
    corroborated.some(o => settlesReviewOf(o.vulnClass, vulnClass) && coversOperation(o, subject))
  )
    return 'already_corroborated'
  return reviewed.some(
    r => isExactlyOperation(r, subject) && asksSameQuestion(r.vulnClass, vulnClass),
  )
    ? 'already_source_reviewed'
    : null
}

/** The class a raw served exchange is reviewed and stored under: who may run the operation, about no named actors. */
const EXPLORE_REVIEW_CLASS = 'broken_access_control'

/** The class and origin of an unproved lead's case, or `null` when its witness records nothing a Tier 3 row can name. */
function originOfLead(u: UnprovedLead): Pick<SourceOnlyCase, 'vulnClass' | 'origin'> | null {
  const { lead, observedDenials, interference } = u
  const { ref, snapshot, caseLead } = u.witness
  const wire: RecordedWire = { lead, caseLead, observedDenials, snapshot, interference }
  switch (ref.kind) {
    case 'sealed': {
      // The argued capsule's own provenance: an alternate never borrows the reject code of the lead's first attempt.
      const { kisSnapshotId, admitClass, rejectCode } = ref
      if (admitClass === null || rejectCode === null) return null
      const witness = { leadId: lead.id, kisSnapshotId, admitClass, rejectCode }
      return { vulnClass: lead.vulnClass, origin: { kind: 'kernel_reject', ...wire, witness } }
    }
    case 'explore': {
      const { probeExchangeId, denial } = ref
      if (denial.kind !== 'same_object_sibling') return null
      const exchangeIds = [probeExchangeId, ...denialIdsOf(denial)]
      return {
        vulnClass: EXPLORE_REVIEW_CLASS,
        origin: { kind: 'explore_wire', ...wire, probeExchangeId, exchangeIds },
      }
    }
    default:
      return assertNever(ref, 'StoredWitnessRef')
  }
}

function sourceCaseOfLead(source: SourceReviewFactsOfRun, u: UnprovedLead): SourceDecision {
  const { id } = u.lead
  const started = originOfLead(u)
  if (started === null) return excluded(id, 'class_not_in_scope')
  const { vulnClass } = started
  const { origin, method, pathTemplate, operationKey } = u.lead
  const subject = { sourceLeadRef: id, origin, method, pathTemplate, operationKey }
  const settled = settledExclusionOf(source, subject, vulnClass)
  if (settled !== null) return excluded(id, settled)
  return {
    kind: 'source_review',
    case: {
      kind: 'source_only',
      subject,
      ...started,
      premise: {
        scope: factScopeOf(vulnClass),
        operation: reviewedOperationOf(u.witness.snapshot),
      },
      unproved: u.unproved,
    },
  }
}

/** The reviewed operation of a board lead on every origin it may speak about (`board-origin.ts`), or why it has none. */
function boardSubjectsOf(
  source: SourceReviewFactsOfRun,
  post: BoardLeadPost,
):
  | NonEmpty<SourceReviewSubject>
  | Extract<SourceReviewExclusion, 'unrouted_board_lead' | 'no_approved_origin'> {
  const { method, path } = splitLeadOperationKey(post.route ?? '')
  if (!isExactOperation(method, path)) return 'unrouted_board_lead'
  const operationKey = canonicalLeadOperationKey(method, path)
  const [first, ...rest] = originCandidatesOf(
    boardOriginOf(post.origin, { method, path }, source),
  ).map(origin => ({ sourceLeadRef: post.id, origin, method, pathTemplate: path, operationKey }))
  return first === undefined ? 'no_approved_origin' : [first, ...rest]
}

/** Posts of one operation, contract and actors, and the operation on each origin they may speak about. */
interface PostGroup {
  readonly subjects: ReturnType<typeof boardSubjectsOf>
  readonly posts: [BoardLeadPost, ...BoardLeadPost[]]
}

/**
 * The cases of the posts no other review covers, per class the group is reviewed under (`reviewClassesOf`). A post is
 * excluded only when covered on every origin it may speak about, else argued on the first one it is open on.
 */
function sourceCasesOfPosts(
  source: SourceReviewFactsOfRun,
  { subjects, posts }: PostGroup,
  refutedOnWire: readonly RefutedObjectRef[],
  sealedSources: readonly AnsweredQuestionRef[],
): readonly SourceDecision[] {
  const [first] = posts
  if (typeof subjects === 'string') return [excluded(first.id, subjects)]
  const coverOf = (
    subject: SourceReviewSubject,
    post: BoardLeadPost,
    vulnClass: string,
  ): SourceReviewExclusion | null => {
    const settled = settledExclusionOf(source, subject, vulnClass)
    if (settled !== null) return settled
    // Only a sealed review of the same contract and actors argues the post's claim: anything else is its own case.
    const question = settledQuestionOf(vulnClass)
    if (
      sealedSources.some(
        o => isExactlyOperation(o, subject) && answersQuestion(o.question, question),
      )
    )
      return 'covered_by_kernel_reject'
    const refutes = (o: RefutedObjectRef): boolean =>
      coversOperation(o, subject) &&
      o.reaches(o.question, question) &&
      namesRefutedObject(post, o, source.routes)
    return refutedOnWire.some(refutes) ? 'refuted_on_wire' : null
  }
  const casesOf = (classOf: (post: BoardLeadPost) => string): readonly SourceDecision[] => {
    const openOn = posts.map(p => subjects.find(s => coverOf(s, p, classOf(p)) === null))
    const cases = subjects.flatMap((subject): SourceDecision[] => {
      const open = posts.filter((_, i) => openOn[i] === subject)
      const [lead] = open
      if (lead === undefined) return []
      // The posts share one question: the first class any of them names labels the case.
      const named = open.find(p => p.oracle !== null) ?? lead
      const vulnClass = classOf(named)
      const operation = { kind: 'method_only', method: subject.method } as const
      const origin = {
        kind: 'board_lead',
        area: lead.area,
        statedClass: reviewLabelOf(named.oracle),
        claims: open.map(p => p.text),
      } as const
      const reviewed: SourceOnlyCase = {
        kind: 'source_only',
        subject: { ...subject, sourceLeadRef: lead.id },
        vulnClass,
        premise: { scope: factScopeOf(vulnClass), operation },
        unproved: 'No HTTP exchange was recorded for this claim.',
        origin,
      }
      return [{ kind: 'source_review', case: reviewed }]
    })
    // No post is open, so every cover, the first one included, is a reason.
    return cases.length > 0
      ? cases
      : [excluded(first.id, coverOf(subjects[0], first, classOf(first))!)]
  }
  // One group is one contract, so its posts have the same number of classes.
  return reviewClassesOf(first.oracle).flatMap((_, i) =>
    casesOf(post => reviewClassesOf(post.oracle)[i]!),
  )
}

/**
 * Posts grouped by exact `(operation, origins, contract, actor)` in board order; an unrouted post is its own group. An
 * exact key, never `answersQuestion`: that relation is not transitive (an unscoped claim meets both a cross-tenant and a
 * same-tenant one), so grouping by it would let the post order decide which claims share a case.
 */
function groupPosts(source: SourceReviewFactsOfRun): readonly PostGroup[] {
  const groups = new Map<string, PostGroup>()
  for (const post of source.boardLeads) {
    const { method, path } = splitLeadOperationKey(post.route ?? '')
    const operation = method === '' ? post.id : canonicalLeadOperationKey(method, path)
    const { contract, actor } = reviewTermsOf(reviewedQuestionOf(post.oracle))
    const subjects = boardSubjectsOf(source, post)
    const origins = typeof subjects === 'string' ? subjects : subjects.map(s => s.origin)
    const key = JSON.stringify([operation, origins, contract, actor])
    const group = groups.get(key)
    if (group === undefined) groups.set(key, { subjects, posts: [post] })
    else group.posts.push(post)
  }
  return [...groups.values()]
}

/** Decide every stored lead in order, then every board lead (one host draw sequence: a seeded replay is exact). */
export function selectUnifiedReviewCandidates(
  input: UnifiedIntakeInput,
  draw: HostDraw,
): readonly ReviewIntake[] {
  const { source } = input
  const decided = input.leads.map(lead => decideLead(input, lead, draw))
  const liveEffects = decided.flatMap((d): AnsweredQuestionRef[] =>
    d.kind === 'review'
      ? [{ origin: d.lead.origin, operationKey: d.lead.operationKey, question: d.question }]
      : [],
  )
  const refutedOnWire = [
    ...source.wireVetoes.map(v => ({ ...v, reaches: refutesQuestion })),
    // A public object or a sensor-confirmed no-op is refused for every review, whichever actors a post leaves unnamed.
    ...decided.flatMap(d =>
      d.kind === 'refused'
        ? d.refutedTargets.map(target => ({ ...d.lead, target, reaches: answersQuestion }))
        : [],
    ),
  ].map(({ origin, operationKey, vulnClass, target, reaches }): RefutedObjectRef => ({
    origin,
    operationKey,
    question: settledQuestionOf(vulnClass),
    target,
    reaches,
  }))
  const leads = decided.map((d): ReviewIntake =>
    d.kind === 'unproved' ? sourceCaseOfLead(source, d) : d,
  )
  // A sealed lead's own source case answers for a post only when it is argued itself: one a live effect may settle first
  // (`runTier2JudgedPass`) would take an unscoped lead's other-actor posts down with it.
  const sealedSources = leads.flatMap((d): AnsweredQuestionRef[] => {
    if (d.kind !== 'source_review') return []
    const { origin, operationKey } = d.case.subject
    const ref = { origin, operationKey, question: settledQuestionOf(d.case.vulnClass) }
    return liveEffects.some(
      o => answersQuestion(o.question, ref.question) && coversOperation(o, ref),
    )
      ? []
      : [ref]
  })
  const board = groupPosts(source).flatMap(group =>
    sourceCasesOfPosts(source, group, refutedOnWire, sealedSources),
  )
  return [...leads, ...board]
}
