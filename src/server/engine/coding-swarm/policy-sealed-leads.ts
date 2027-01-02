/**
 * Which of a prover's own leads one of its proofs sealed for the policy review. The host attests the claims it sealed
 * (`sealedClaims`), so a proof that names no single oracle (`universal`) settles the leads on exactly those claims, and a lead
 * on another flaw of the same route (a missing sign-in, a stored script) stays with its holder.
 *
 * A sealed access-control effect also answers another worker's open lead on the same operation and claim
 * ({@link replayPolicySealToLead}): a second proof would only seal it twice. Not where the app refused a signed-in persona
 * there, since a request past that refusal is a different finding, nor once the review dropped the sealing proof, nor on a
 * lead the sealing worker posted itself, who wrote it knowing of its seal. Such a seal, and one on a lead somebody holds,
 * is still told as a fact (`policy-seal-facts.ts`) while the app did not refuse the persona that drew it.
 */
import { sealedClaimsOf } from '../../core/coverage/prove-outcome-classifier.ts'
import { decodeURIComponentSafe } from '../../core/url/decode-uri-component.ts'
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import {
  oracleRefSettles,
  parseOracleRef,
  proofFamiliesOf,
  routesOfLabel,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { isAccessFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import { readRejectCode } from '../../verify/leads/reject-lattice.ts'
import { refusedPersonasOf } from './access-settlement.ts'
import type { FrontierLease } from './active-frontier.ts'
import type { BoardLeadRow, ObservedProof } from './board-lead-lifecycle.ts'
import { canRunOnCleanCopy, type ReportedDrop, type SealedProof } from './dropped-cases.ts'
import { withoutPageFilters } from './lead-page-filter.ts'
import { sentPathOf } from './lead-wire-answer.ts'
import type { LeadPlace, LeadRouteReader, SentOperation } from './lead-route-reader.ts'
import { sealSubjectOf, type PolicySealFact } from './policy-seal-facts.ts'
import { probingActorOf, type ProveDisposition } from './prove-rejection-disposition.ts'

/** Every name one claim goes by: its own, and the route and sealed name of each route it speaks for. */
const claimNamesOf = (oracle: string): readonly string[] => [
  oracle.trim().toLowerCase(),
  ...routesOfLabel(oracle).flatMap(r => [r.canonical, r.spec.sealedAs]),
]

/** Whether `outcome`, a proof sealed for the policy review, sealed the claim a lead names as `oracle`. */
function sealsClaimOf(outcome: ObservedProof): (oracle: string) => boolean {
  const claims = sealedClaimsOf(outcome)
  if (claims !== null) {
    const sealed = new Set(claims.flatMap(claimNamesOf))
    return oracle => claimNamesOf(oracle).some(name => sealed.has(name))
  }
  // A proof recorded before the host named the claims it sealed speaks for its own oracle alone.
  const proved = outcome.oracle === undefined ? null : parseOracleRef(outcome.oracle)
  return oracle => proved !== null && oracleRefSettles(parseOracleRef(oracle), proved)
}

/**
 * The leads of `onRoute` (those on the proof's own operation) that `workerId`'s sealed proof is of. `named`: held by it, or
 * posted by it and still open, on a claim the proof sealed. `unnamed`: held by it and naming no oracle; two of those are two
 * hypotheses the host cannot tell apart. A lead on one named input is about that input, which a sealed effect does not say.
 */
export function leadsSealedBy(
  onRoute: readonly BoardLeadRow[],
  workerId: string,
  outcome: ObservedProof,
): { readonly named: readonly BoardLeadRow[]; readonly unnamed: readonly BoardLeadRow[] } {
  const seals = sealsClaimOf(outcome)
  const isHeld = ({ state }: BoardLeadRow) =>
    state.kind === 'claimed' && state.workerId === workerId
  const isOwn = (row: BoardLeadRow) =>
    isHeld(row) || (row.state.kind === 'open' && row.lead.workerId === workerId)
  const wide = onRoute.filter(({ lead }) => lead.input.kind !== 'named')
  return {
    named: wide.filter(row => row.lead.oracle !== null && isOwn(row) && seals(row.lead.oracle)),
    unnamed: wide.filter(row => row.lead.oracle === null && isHeld(row)),
  }
}

export type BoardLeadView = Pick<BoardLeadRow, 'lead' | 'state'>

/** One proof sealed for the policy review, as a later lead is held against it. */
export interface SealedOpRecord extends PolicySealFact, Pick<SealedProof, 'exchangeIds'> {
  readonly oracle: string | null
  /** The concrete path its probe was sent on (`null`: the host attests none), which tells its object from another one. */
  readonly sentPath: string | null
  /** Whether it sealed the claim a lead names as `oracle`. */
  readonly seals: (oracle: string) => boolean
}

/** Whether every question a lead's oracle asks is access control: an untagged lead, or one of no known oracle, is none. */
const isAccessLead = (oracle: string | null): oracle is string => {
  const families = oracle === null ? [] : proofFamiliesOf(oracle)
  return families.length > 0 && families.every(isAccessFamily)
}

/**
 * The seal in `sealed` (by operation, those the lead is on) that settles a lead nobody holds: one of the very access-control
 * claim it names. A lead on a named input, another class of flaw or no oracle is never settled by one (`null`).
 */
export function replayPolicySealToLead(
  { lead, state }: BoardLeadView,
  sealed: ReadonlyMap<string, readonly SealedOpRecord[]>,
): SealedOpRecord | null {
  const { oracle, input } = lead
  if (state.kind !== 'open' || input.kind === 'named' || !isAccessLead(oracle)) return null
  return (
    [...sealed.values()].flat().find(s => s.workerId !== lead.workerId && s.seals(oracle)) ?? null
  )
}

/** The access-control claims a proof sealed; one recorded before the host named them speaks for its own oracle. */
const accessClaimsOf = (outcome: ObservedProof): readonly string[] =>
  (sealedClaimsOf(outcome) ?? (outcome.oracle === undefined ? [] : [outcome.oracle])).filter(
    claim => proofFamiliesOf(claim).some(isAccessFamily),
  )

/** Whether an `unsettled` lead, or a row another worker holds, is on a sealed operation: else nobody is left to tell. */
export const isWorkedOn = (
  seal: PolicySealFact,
  routes: LeadRouteReader,
  unsettled: readonly BoardLeadRow[],
  leases: readonly FrontierLease[],
): boolean =>
  unsettled.some(({ lead }) => routes.isOnRoute(lead, seal)) ||
  leases.some(
    ({ claim, workerId }) =>
      claim.kind === 'operation' && workerId !== seal.workerId && routes.isOnRoute(claim, seal),
  )

/** One exact operation, as the open work names it. */
type SealedPlace = Pick<SentOperation, 'origin'> & { readonly route: CanonicalOperationKey }

/** An operation as it was sent, and as a router reads its percent-encoded path. */
const spellingsOf = (key: CanonicalOperationKey): readonly CanonicalOperationKey[] => {
  const decoded = parseCanonicalOperationKey(decodeURIComponentSafe(key))
  return decoded === null ? [key] : [key, decoded]
}

/** A signed-in persona the app refused on an operation, and where (`null`: not on record, so maybe on any object of it). */
interface AccessRefusal {
  readonly persona: string
  readonly paths: readonly string[] | null
}

/**
 * Whether two concrete paths name two objects of one route: as many segments, and one of them differs however it is
 * percent-encoded. Paths of other lengths may be one object under two mounts, which this does not tell apart.
 */
function isOtherObject(a: string, b: string): boolean {
  const [x, y] = [a, b].map(path => decodeURIComponentSafe(path).split('/')) as [string[], string[]]
  return x.length === y.length && x.some((segment, i) => segment !== y[i])
}

/** Whether `refusal` speaks against `seal`: of its persona (anyone, for a seal that attests nobody), maybe on its object. */
const contradictsSeal = (
  { persona, paths }: AccessRefusal,
  seal: Pick<SealedOpRecord, 'persona' | 'sentPath'>,
): boolean => {
  const { sentPath } = seal
  if (seal.persona !== null && seal.persona !== persona) return false
  return paths === null || sentPath === null || paths.some(path => !isOtherObject(path, sentPath))
}

/** One proof round {@link openEndOf} reads an open end of, on an operation the host attests. */
interface OpenRound {
  readonly roundId: string
  readonly sent: SentOperation
  readonly oracle: string
  readonly reasonCode: string
}

/** What the run held on a proof round's operation before that round: raw facts, which hold nothing back. */
export interface PriorRoundFacts {
  readonly operation: CanonicalOperationKey
  /** The access-control seals standing there, the prover's own included. */
  readonly seals: readonly PolicySealFact[]
  /** The earlier rounds of any worker that ended there on the same oracle and reason (`null`: none). */
  readonly sameEnd: {
    readonly oracle: string
    readonly reasonCode: string
    readonly count: number
    readonly lastRoundId: string
    /** Whether the reason is a host custody or setup block (`structural_block`) instead of a verdict on the target. */
    readonly isHostBlock: boolean
  } | null
}

/**
 * The reason a round was left open on, whatever its script wrote (`null`: it was confirmed, settled or cut short, its script
 * failed, or the reason is a script defect, a refutation or one nobody registered).
 */
function openEndOf(
  { kind, reasonCode }: ProveDisposition,
  { errorClass }: Pick<ObservedProof, 'errorClass'>,
): { readonly reasonCode: string; readonly isHostBlock: boolean } | null {
  const isOpen = kind === 'policy_sealed' || kind === 'host_unarmed' || kind === 'kernel_open'
  if (!isOpen || errorClass !== undefined || reasonCode === null) return null
  const reading = readRejectCode(reasonCode)
  if (reading.kind === 'unregistered') return null
  const { cls } = reading
  if (cls === 'integrity' || cls === 'glue' || cls === 'refuted') return null
  return { reasonCode, isHostBlock: cls === 'structural_block' }
}

/**
 * The run's sealed proofs, whether or not one settled a lead, and the cases of them the review dropped. Run-scoped: its board
 * clears it.
 */
export class PolicySealLedger {
  /** Every sealed proof, in settling order. */
  readonly proofs: SealedProof[] = []
  /** The probes of every dropped case. */
  private readonly dropped = new Set<string>()
  private readonly byOperation = new Map<
    string,
    { readonly sent: SentOperation; readonly seals: SealedOpRecord[] }
  >()
  private readonly routes: LeadRouteReader
  private readonly announce: (seal: PolicySealFact) => boolean
  /** Every round {@link openEndOf} reads an end of, in settling order. */
  private readonly openRounds: OpenRound[] = []
  /** The rounds whose seal the board told of. */
  private readonly told = new Set<string>()
  private onSealed: () => void = () => {}

  /**
   * `announce` is offered each access-control seal that says something no standing one it posted does, and returns whether it
   * posted this one (nobody may be at work there).
   */
  constructor(routes: LeadRouteReader, announce: (seal: PolicySealFact) => boolean) {
    this.routes = routes
    this.announce = announce
  }

  /** `onSealed` runs after each recorded proof, whatever it sealed. */
  listen(onSealed: () => void): void {
    this.onSealed = onSealed
  }

  record(workerId: string, roundId: string, sent: SentOperation, outcome: ObservedProof): void {
    const { oracle = null, sealedEscalation, timeline } = outcome
    const { mutation = null, bindingLeafPaths = [] } = sealedEscalation ?? {}
    const exchangeIds = (timeline ?? []).map(x => x.exchangeId)
    const { origin, operationKey } = sent
    this.proofs.push({
      ...{ roundId, workerId, operation: operationKey, mutation, bindingLeafPaths, exchangeIds },
    })
    const actor = probingActorOf(outcome)
    const fact: PolicySealFact = {
      ...{ workerId, roundId, origin, operationKey, operation: this.routes.operationOf(sent) },
      persona: actor === null ? null : canonicalPersonaId(actor),
      claims: accessClaimsOf(outcome),
    }
    const wireRoute = outcome.decisive?.probe?.wireRoute ?? null
    const seal: SealedOpRecord = {
      ...{ ...fact, exchangeIds, oracle, seals: sealsClaimOf(outcome) },
      sentPath: wireRoute === null ? null : sentPathOf(wireRoute),
    }
    const at = `${origin ?? ''} ${operationKey}`
    const on = this.byOperation.get(at) ?? { sent, seals: [] }
    on.seals.push(seal)
    this.byOperation.set(at, on)
    const standing = this.onOperation({ origin, route: fact.operation })
    const isSaid = standing.some(
      s => this.told.has(s.roundId) && sealSubjectOf(s) === sealSubjectOf(seal),
    )
    if (standing.includes(seal) && !isSaid && this.announce(fact)) this.told.add(roundId)
    this.onSealed()
  }

  /**
   * What the run already held on the operation of a round that just settled (`null`: nothing, or the round was confirmed or
   * attests no operation); the round counts for the next one. Read before {@link record}, so its own seal is no prior one.
   */
  priorTo(roundId: string, d: ProveDisposition, outcome: ObservedProof): PriorRoundFacts | null {
    const { origin, oracle, kind } = d
    if (origin === null || d.operation === null || kind === 'confirmed' || kind === 'no_round')
      return null
    const sent = { origin, operationKey: d.operation }
    const operation = this.routes.operationOf(sent)
    const isOn = this.isOperation({ origin, route: operation })
    const seals = this.accessSealsOn(isOn)
    const end = openEndOf(d, outcome)
    if (end === null) return seals.length === 0 ? null : { operation, seals, sameEnd: null }
    const { reasonCode } = end
    const same = this.openRounds.filter(
      r => r.oracle === oracle && r.reasonCode === reasonCode && isOn(r.sent),
    )
    this.openRounds.push({ roundId, sent, oracle, reasonCode })
    const last = same.at(-1)
    if (last === undefined) return seals.length === 0 ? null : { operation, seals, sameEnd: null }
    const sameEnd = { ...end, oracle, count: same.length, lastRoundId: last.roundId }
    return { operation, seals, sameEnd }
  }

  /** The review dropped a case, so its seal answers no lead. Each case is told once. */
  drop(dropped: ReportedDrop): 'known' | 'reopenable' | 'without_clean_copy' {
    if (this.dropped.has(dropped.probeExchangeId)) return 'known'
    this.dropped.add(dropped.probeExchangeId)
    return canRunOnCleanCopy(dropped) ? 'reopenable' : 'without_clean_copy'
  }

  /**
   * The seals that may settle a lead on `at`: none where any signed-in persona was refused on its operation, on whatever
   * object. A lead names no persona and no object, so it may be about getting past that very refusal, which no seal of
   * another persona or object answers.
   */
  settling(at: LeadPlace): ReadonlyMap<string, readonly SealedOpRecord[]> {
    const isOn = (sent: SentOperation) => this.routes.isOnRoute(at, sent)
    const standing = this.standingOn(isOn)
    return standing.size > 0 && this.refusedOn(isOn).length > 0 ? new Map() : standing
  }

  /** The access-control seals standing on the operations a lead names. */
  onLead(at: LeadPlace): readonly SealedOpRecord[] {
    return this.accessSealsOn(sent => this.routes.isOnRoute(at, sent))
  }

  /** The access-control seals standing on one exact operation: a declared query variant is another one. */
  onOperation(op: SealedPlace): readonly SealedOpRecord[] {
    return this.accessSealsOn(this.isOperation(op))
  }

  /** The access-control seals `workerId` drew that still stand, whether or not a lead is on their operations. */
  drawnBy(workerId: string): readonly SealedOpRecord[] {
    const own = [...this.byOperation.values()].flatMap(({ sent, seals }) =>
      seals.some(s => s.workerId === workerId)
        ? this.onOperation({ origin: sent.origin, route: this.routes.operationOf(sent) })
        : [],
    )
    return [...new Set(own)].filter(s => s.workerId === workerId)
  }

  /**
   * The access-control seals other workers drew on the operations `workerId` left a proof round open on, whether or not it
   * holds a lead or a row there. Its own are in the verdicts it read.
   */
  besideProofsOf(workerId: string): readonly SealedOpRecord[] {
    const places = new Map<string, SealedPlace>()
    for (const { roundId, sent } of this.openRounds) {
      if (!roundId.startsWith(`${workerId}:`)) continue
      const route = this.routes.operationOf(sent)
      places.set(`${sent.origin ?? ''} ${route}`, { origin: sent.origin, route })
    }
    const standing = [...places.values()].flatMap(place => this.onOperation(place))
    return [...new Set(standing)].filter(s => s.workerId !== workerId)
  }

  /** Whether a request was sent to one exact operation. */
  private isOperation(op: SealedPlace): (sent: SentOperation) => boolean {
    const dispatchOf = (key: CanonicalOperationKey): string =>
      operationPartsOf(withoutPageFilters(key, this.routes.declared)).dispatch
    const dispatch = dispatchOf(op.route)
    return sent => this.routes.isOnRoute(op, sent) && dispatchOf(sent.operationKey) === dispatch
  }

  private accessSealsOn(isOn: (sent: SentOperation) => boolean): readonly SealedOpRecord[] {
    return [...this.standingOn(isOn).values()].flat().filter(s => s.claims.length > 0)
  }

  /**
   * The seals still standing on the operations `isOn` admits: the review did not drop them, and the app refused their own
   * persona on none of those (any signed-in one, for a seal that attests nobody). A refusal on another object of the route
   * leaves a seal standing; one the host holds no concrete path of does not ({@link contradictsSeal}). A probe of no attested origin is matched
   * to no answer, so nothing says that nobody was refused there.
   */
  private standingOn(
    isOn: (sent: SentOperation) => boolean,
  ): ReadonlyMap<string, readonly SealedOpRecord[]> {
    const admitted = [...this.byOperation].filter(
      ([, { sent }]) => sent.origin !== null && isOn(sent),
    )
    if (admitted.length === 0) return new Map()
    const refused = this.refusedOn(isOn)
    const stands = (seal: SealedOpRecord): boolean =>
      !seal.exchangeIds.some(id => this.dropped.has(id)) &&
      !refused.some(refusal => contradictsSeal(refusal, seal))
    return new Map(
      admitted.flatMap(([at, { seals }]) => {
        const standing = seals.filter(stands)
        return standing.length > 0 ? [[at, standing] as const] : []
      }),
    )
  }

  /** Every refusal of a signed-in persona on the operations `isOn` admits. */
  private refusedOn(isOn: (sent: SentOperation) => boolean): readonly AccessRefusal[] {
    const { ledger } = this.routes
    return ledger.snapshot().operations.flatMap(({ identity, answers }) => {
      const refused = answers.flatMap(answer =>
        refusedPersonasOf({ answers: [answer] }).map(persona => ({ persona, answer })),
      )
      const { origin, operation } = identity
      if (refused.length === 0) return []
      if (!spellingsOf(operation.key).some(operationKey => isOn({ origin, operationKey })))
        return []
      return refused.map(({ persona, answer }) => ({
        persona,
        paths: ledger.refusedPathsOf(answer.exchangeId),
      }))
    })
  }

  clear(): void {
    this.proofs.length = 0
    this.openRounds.length = 0
    this.told.clear()
    this.dropped.clear()
    this.byOperation.clear()
    this.onSealed = () => {}
  }
}
