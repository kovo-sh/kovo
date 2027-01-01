/**
 * The run's one compare-and-swap lease table, on its one `SwarmBoard`: every `kovo-board lead`, and every operation or
 * source directory of the open work (`board-frontier.ts`) a worker took. A frontier row has only the first two steps:
 *
 *   open -> claimed                 `kovo-board claim`: exactly one worker holds a lead
 *   claimed -> open                 its holder stopped without settling it (the board's `stopped` lifecycle event), or gave
 *                                   it back (`kovo-board release`)
 *   claimed -> acquitted            `kovo-board acquit` by its holder, on a host-checked wire basis
 *   claimed -> reproduced_unadmitted    the round an acquittal cited served the disclosure the lead claims
 *   open | claimed -> routed        `kovo-board attach`: an unrouted lead's request is known; its routed post carries on
 *   any -> settled_confirmed        a boarded kernel confirmation of the lead's exact route, oracle and input (`LeadInput`);
 *                                   one of another or an unstated input is kept beside the lead, which stays as it was
 *   claimed -> settled_confirmed    a lead naming no oracle: its holder's own confirmation on its route, as it is boarded
 *                                   (`settleClaimedOracleAgnosticLead`); nobody else's ever settles one
 *   open | claimed -> settled_policy_sealed    its prover's own proof sealed the lead's effect for the policy review
 *
 * `transitionLead` (`lead-state-machine.ts`) is the one table of these steps; this module decides which leads an event is
 * about. A lead naming several routes is matched on any of them (`leadOnEachRoute`).
 *
 * Every transition is one synchronous step on the host, so two workers never both win a claim (`takeLease` decides each
 * one). An operation is also held while another worker holds a lead on it; a lead is a narrower hypothesis than its
 * operation, so it stays claimable by whoever proves it. An acquittal retires
 * only the lead its holder claimed: a sibling naming the same `(route, oracle)` rests on its own hypothesis and stays open. What the model says, or read
 * in source, never retires a lead: a wire basis needs
 * host-recorded exchanges the holder's own round sent to the route after the claim (an explore round, or a proof round whose
 * control the target enforced), answered in a way that refutes
 * the lead's class of flaw (`wireRefutationOf`), and never a round whose proof the kernel judged and left open
 * (`observeProof`): that verdict refuted nothing. A lead naming no oracle also stays open while the wire served what it may
 * claim (`observeAnomaly`).
 *
 * An acquittal is `board_local`: it settles the lead for the live board's scheduling only. The lead's durable post stays
 * a coordination note: only sealed prove rounds enter Tier 1 confirmation or Tier 2 policy review.
 *
 * An unrouted lead (`kovo-board lead --at` with no `--route`) names code only: a wire basis
 * needs its route attached first. The board is append-only, so `attach` posts the routed lead as its own event (delivered
 * and settled like any other; the durable row takes the route in place) and closes the unrouted one in the same step. The
 * claim (its holder, wire cursor) moves along, whoever attached: no append listener ever sees both leads open.
 *
 * The host starts no worker on a lead: the session that posted it proves it in its own warm context, and any session may
 * `claim` an open one (the Root retires a duplicate or takes a leftover that way).
 */
import {
  proofSettlementStateOf,
  type ProveOutcomeEvidence,
} from '../../core/coverage/prove-outcome-classifier.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import {
  parseVariantOperationKey,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { oracleRefSettles, parseOracleRef } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { claimNameOf, leadNamesOperation, type BoardClaimTarget } from './board-claim-names.ts'
import { leadOnEachRoute, leadRoutesOf } from './board-lead-key.ts'
import { confirmedRouteOf, withoutPageFilters } from './lead-page-filter.ts'
import { inertText } from './inert-line-text.ts'
import { LeadRouteReader, type LeadRouteLedger } from './lead-route-reader.ts'
import {
  leadStateLabel,
  transitionLead,
  type BoardLeadState,
  type LeadLifecycleEvent,
} from './lead-state-machine.ts'
import {
  enforcedControlWireOf,
  wireRefutationOf,
  type AttestedProofWire,
  type EnforcedControlWire,
  type LeadWireRow,
} from './lead-wire-answer.ts'
import { leadsSealedBy } from './policy-sealed-leads.ts'
import { attestedOperationOf, attestedOriginOf } from './prove-rejection-disposition.ts'
import type { PolicySealedFootholdRow } from './root-open-work-lines.ts'
import { RevisionedMap } from './revisioned-map.ts'
import { assertNever } from './seam-contracts.ts'
import { operationMatchesLeadRoute, type LeadAnchor, type SwarmBoardEvent } from './swarm-board.ts'
import { leadMissingFromBoard } from './swarm-contracts.ts'
import type { WireAnomaly, WireAnomalyKind } from './seam-surface-anomaly.ts'
import {
  confirmationNamesLead,
  confirmationSettlesLead,
  leadOracleRefOf,
  sameInput,
  type AttemptConfirmation,
  type SettleableLead,
} from './worker-prefix-fork.ts'

/** The host's recorded exchanges from one cursor on; `cursor` is where the next read starts. */
export interface LeadWireRead {
  readonly rows: readonly LeadWireRow[]
  readonly cursor: number
}

/** What a lead was ruled out on. */
interface LeadAcquittalBasis {
  readonly kind: 'wire'
  readonly roundId: string
  readonly exchanges: readonly LeadWireRow[]
  readonly summary: string
}

/** One acquittal as its durable `coding_swarm.board.lead_acquitted` event records it. */
export interface LeadAcquittal {
  readonly seq: number
  readonly workerId: string
  /** `null`: an unrouted lead, ruled out at its code alone. */
  readonly route: CanonicalOperationKey | null
  readonly oracle: string | null
  readonly basis: LeadAcquittalBasis
  /** Live board scheduling only: it settles no proof, and no post-run review reads a board post. */
  readonly scope: 'board_local'
}

/** The run facts the lead verbs read, and the durable acquittal record. */
export interface BoardLeadHost {
  /** The run's checkout (`null`: a black-box run). */
  readonly repoRoot: () => string | null
  readonly readWire: (cursor: number) => LeadWireRead
  readonly recordAcquittal: (acquittal: LeadAcquittal) => void
}

/** What a worker offers to rule a lead out, before the host checked any of it. */
export interface AcquittalOffer {
  readonly roundId: string
  readonly text: string
}

type BoardLeadEvent = Extract<SwarmBoardEvent, { readonly kind: 'note'; readonly audience: 'lead' }>
type ConfirmedEvent = Extract<SwarmBoardEvent, { readonly kind: 'confirmed' }>

export interface BoardLeadRow {
  readonly lead: BoardLeadEvent
  readonly state: BoardLeadState
  /** Times a worker took its claim, the current one included. */
  readonly priorAttempts: number
  /** Confirmations of its route and oracle on another, or on no stated, input: raw facts that settle nothing here. */
  readonly beside: readonly ConfirmedEvent[]
}

/** The board seqs a reader is already past. */
interface OpenLeadCursor {
  /** Board head at the reader's previous snapshot. */
  readonly delivered: number
  /** Newest board event the reader has in context: a lead posted up to here was read as its own board line. */
  readonly read: number
}

/** The leads open right now: how many, and the ones opened (posted or given back) past the cursor, board order. */
interface OpenLeadSnapshot {
  readonly openLeadCount: number
  readonly opened: readonly BoardLeadRow[]
}

export type LeadClaimResult =
  | { readonly kind: 'claimed'; readonly row: BoardLeadRow; readonly wire: readonly LeadWireRow[] }
  | { readonly kind: 'refused'; readonly reason: string }

export type FrontierClaimResult =
  /** `wire`: what the run already recorded on a claimed operation (`[]` for a directory). */
  | { readonly kind: 'claimed'; readonly wire: readonly LeadWireRow[] }
  | { readonly kind: 'refused'; readonly reason: string }

/** One operation or directory a worker holds. */
export interface FrontierLease {
  readonly claim: BoardClaimTarget
  readonly workerId: string
}

type LeadAcquitResult =
  | { readonly kind: 'acquitted'; readonly acquittal: LeadAcquittal }
  | { readonly kind: 'reproduced'; readonly state: BoardLeadState }
  | { readonly kind: 'refused'; readonly reason: string }

type LeadAttachResult =
  | { readonly kind: 'attached'; readonly routed: BoardLeadRow }
  | { readonly kind: 'refused'; readonly reason: string }

type LeadReleaseResult =
  | { readonly kind: 'released' }
  | { readonly kind: 'refused'; readonly reason: string }

/** One settled proof, as the leads read it. */
export type ObservedProof = ProveOutcomeEvidence &
  AttestedProofWire &
  Pick<ProofScriptOutcome, 'sealedEscalation'>

/** An enforced-control proof round, and the leads its prover held when it settled: it rules out no lead claimed later. */
interface EnforcedProof extends EnforcedControlWire {
  readonly held: ReadonlySet<number>
}

type LiveLeadState = Extract<BoardLeadState, { readonly kind: 'open' | 'claimed' }>

const open = (openRevision: number) => ({ kind: 'open', openRevision }) as const

const isLive = (s: BoardLeadState): s is LiveLeadState => s.kind === 'open' || s.kind === 'claimed'

const isUnsettled = (s: BoardLeadState) => isLive(s) || s.kind === 'reproduced_unadmitted'

const holdsClaim = (s: BoardLeadState, workerId: string): boolean =>
  s.kind === 'claimed' && s.workerId === workerId

/** Whether a lead is on an operation of the open work: by the path it was posted with, or by any further route it names. */
const namesOperation = (
  lead: BoardLeadEvent,
  on: Parameters<typeof leadNamesOperation>[1],
): boolean =>
  leadOnEachRoute(lead).some(at =>
    leadNamesOperation(at.route === lead.route ? at : { ...at, routePath: null }, on),
  )

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/** The one claim rule of the table: a free lease is taken, its holder's re-claim is a no-op, anyone else is refused. */
function takeLease(holder: string | null, workerId: string): 'taken' | 'own' | 'contended' {
  if (holder === null) return 'taken'
  return holder === workerId ? 'own' : 'contended'
}

const holderOf = (s: LiveLeadState): string | null => (s.kind === 'claimed' ? s.workerId : null)

/** The origin and routes a lead names. */
type LeadRoute = Pick<LeadAnchor, 'origin' | 'route' | 'routes'>

/**
 * Whether a lead and an anomaly can name one operation: they share one exact template, and either route names the other (a
 * bare URL covers each operation multiplexed on it). A lead naming no origin may be on any.
 */
function routesMeet(
  lead: LeadRoute,
  at: { origin: CanonicalOrigin; route: CanonicalOperationKey },
) {
  const { origin, route } = lead
  if (route === null || (origin !== null && origin !== at.origin)) return false
  const covers = (r: string, operationKey: string): boolean =>
    operationMatchesLeadRoute({ origin: null, route: r }, { origin: null, operationKey })
  return covers(route, at.route) || covers(at.route, route)
}

<<<<<<< HEAD
/** An acquittal in one phrase, with its holder's reason as inert text. */
export function formatAcquittedLeadLabel(workerId: string, kind: string, reason: string | null) {
  return `acquitted by ${workerId} (${kind})${reason === null ? '' : `: ${inertText(reason, ' ')}`}`
}

/** A lead's state in one phrase (`kovo-board leads` rows and refusals). */
export function leadStateLabel(s: BoardLeadState): string {
  switch (s.kind) {
    case 'open':
      return 'open'
    case 'claimed':
      return `claimed by ${s.workerId}`
    case 'acquitted':
      return formatAcquittedLeadLabel(s.workerId, s.basis, s.reason)
    case 'routed':
      return `routed as #${s.routedSeq}`
    case 'settled_confirmed':
      return `confirmed ${s.oracle} (receipt ${s.receiptId})`
    case 'settled_policy_sealed':
      return `sealed for policy review by proof ${s.roundId}${s.oracle === null ? '' : ` (${s.oracle})`}`
    default:
      return assertNever(s, 'BoardLeadState')
  }
}

=======
>>>>>>> main
/**
 * Whether an anomaly shows the wire serving what a lead may claim. A status split is the denial an acquittal cites, and a
 * browser `unexplored_template` is a coverage fact: neither contests a refutation.
 */
function servedAnomalously(kind: WireAnomalyKind): boolean {
  switch (kind) {
    case 'multi_persona_write':
    case 'foreign_canary':
    case 'redirect_canary':
    case 'vertical_canary':
      return true
    case 'authentication_split':
    case 'principal_split':
    case 'unexplored_template':
      return false
    default:
      return assertNever(kind, 'WireAnomalyKind')
  }
}

/**
 * Whether `workerId`'s confirmation settles `row`, a lead naming no oracle: that worker holds its claim and proved it on
 * the lead's route (its origin and input too, where the lead names them). Without an oracle nothing says which flaw the
 * lead means but who claimed it, so a confirmation never settles another worker's, or an unclaimed one.
 */
export function settleClaimedOracleAgnosticLead(
  row: BoardLeadRow,
  workerId: string,
  confirmation: ConfirmedEvent,
): boolean {
  const { state, lead } = row
  if (lead.oracle !== null || lead.route === null) return false
  if (state.kind !== 'claimed' || state.workerId !== workerId) return false
  const { operationKey, origin, mutation } = confirmation
  if (confirmation.workerId !== workerId || operationKey === null) return false
  if (
    !operationMatchesLeadRoute({ origin: lead.origin, route: lead.route }, { origin, operationKey })
  )
    return false
  switch (lead.input.kind) {
    case 'named':
      return mutation.kind === 'input' && sameInput(lead.input.input, mutation.input)
    case 'unstated':
    case 'whole_operation':
      return true
    default:
      return assertNever(lead.input, 'LeadInput')
  }
}

/** Run-scoped (one per `SwarmBoard`, which feeds it every appended event and clears it on dispose). */
export class BoardLeadLifecycle {
  private readonly leads = new RevisionedMap<number, BoardLeadRow>()
  /** The held operations and GraphQL root fields by `claimNameOf`; a row nobody holds has no entry. */
  private readonly frontier = new Map<string, FrontierLease>()
  readonly confirmations: ConfirmedEvent[] = []
  /** `<worker>:<round>` of every round whose proof the kernel judged and left open. */
  private readonly rejectedRounds = new Set<string>()
  /** `<worker>:p<N>` of every proof round whose control the target enforced. */
  private readonly enforcedRounds = new Map<string, EnforcedProof>()
  /** The anomalies in which the wire served what a lead may claim: one entry per kind and operation, never a board post. */
  private readonly anomalies: WireAnomaly[] = []
  /** Every proof sealed for the policy review, in settling order, whether or not it settled a lead. */
  readonly sealedFootholds: PolicySealedFootholdRow[] = []
  private readonly count: (name: string) => void
  /** Reads the run's surface ledger once the coordinator binds it; a board without one knows of no variant and no mount. */
  private readonly routes = new LeadRouteReader()
  /** The unrouted lead `attachRoute` is posting the routed form of: that post is born in its place. */
  private attaching: { readonly row: BoardLeadRow; readonly state: LiveLeadState } | null = null

  constructor(count: (name: string) => void) {
    this.count = count
  }

  /** Bind the ledger of declared variants and observed mounts, read again at each match: one may be recorded later. */
  bindDeclaredVariants(ledger: LeadRouteLedger): void {
    this.routes.bind(ledger)
  }

  /** `at` naming the operation its route is about: undeclared page filters left out (`withoutPageFilters`). */
  private operationNamedBy(at: LeadRoute): LeadRoute {
    const { declared } = this.routes
    return at.route === null ? at : { ...at, route: withoutPageFilters(at.route, declared) }
  }

  /** The operation a confirmed proof is boarded under (`confirmedRouteOf`). */
  confirmedRoute(operation: CanonicalOperationKey): CanonicalOperationKey {
    return confirmedRouteOf(operation, this.routes.declared)
  }

  /** Whether a confirmation settles `lead`; one of another handler of its page script never does (`leadRouteFor`). */
  isSettledBy(lead: SettleableLead, c: AttemptConfirmation): boolean {
    return this.asSentBy(lead, c).some(on => confirmationSettlesLead(on, c))
  }

  /** `lead` on each route it names, as a confirmation's request is matched to it. */
  private asSentBy<L extends SettleableLead>(lead: L, c: AttemptConfirmation): readonly L[] {
    const { origin, operationKey } = c
    return operationKey === null ? [lead] : this.routes.asSentBy(lead, { origin, operationKey })
  }

  /** The recorded exchanges on an operation a lead or a frontier claim names. */
  rowsOnRoute<R extends Pick<LeadWireRow, 'origin' | 'op'>>(
    rows: readonly R[],
    at: LeadRoute,
  ): R[] {
    return rows.filter(r => {
      const operationKey = parseVariantOperationKey(r.op)
      return operationKey !== null && this.routes.isOnRoute(at, { origin: r.origin, operationKey })
    })
  }

  /** Fold one appended board event: a lead opens, a confirmation settles, a stopped worker's claims reopen. */
  observe(e: SwarmBoardEvent): void {
    if (e.kind === 'note' && e.audience === 'lead') {
      const priorAttempts = this.attaching?.row.priorAttempts ?? 0
      const state = this.birthStateOf(e)
      this.leads.set(e.seq, { lead: e, state, priorAttempts, beside: [] })
      if (state.kind === 'open') this.count('board.lead_opened')
      this.routes.board(e)
      for (const c of this.confirmations) this.settle(c)
    } else if (e.kind === 'confirmed') {
      this.confirmations.push(e)
      this.settle(e)
      this.settleClaimedBy(e)
    } else if (e.kind === 'lifecycle' && e.phase === 'stopped')
      this.releaseWorkerClaims(e.workerId, e.seq)
  }

  /**
   * Fold one settled proof of `workerId`: `rounds` are its own `p<N>` and the explore round it replayed (`--from`, `r<N>`
   * or a peer's `w<N>:r<M>`). Only a claim the kernel judged and left open bars its rounds from a wire acquittal: an
   * enforced control (a refusal, an empty `200 []` answer) is the negative control itself, so its own round may be cited. A
   * proof whose effect the host sealed for the policy review settles the prover's lead on it.
   */
  observeProof(workerId: string, rounds: readonly [string, ...string[]], outcome: ObservedProof) {
    const settled = proofSettlementStateOf(outcome)
    const roundId = `${workerId}:${rounds[0]}`
    switch (settled.kind) {
      case 'confirmed':
      case 'host_unarmed':
        return
      case 'policy_sealed':
        this.barRounds(workerId, rounds)
        return this.settlePolicySealed(workerId, roundId, outcome)
      case 'kernel_judged':
        if (settled.outcome === 'open') return this.barRounds(workerId, rounds)
        if (settled.outcome === 'enforced_control') this.keepEnforced(workerId, rounds[0], outcome)
        return
      default:
        return assertNever(settled, 'ProofSettlementState')
    }
  }

  private barRounds(workerId: string, rounds: readonly string[]): void {
    for (const r of rounds) this.rejectedRounds.add(r.includes(':') ? r : `${workerId}:${r}`)
  }

  private keepEnforced(workerId: string, roundId: string, outcome: ObservedProof): void {
    const wire = enforcedControlWireOf(workerId, roundId, outcome)
    if (wire === null) return this.count('board.enforced_control_unattested')
    const held = this.rows().filter(r => holdsClaim(r.state, workerId))
    this.enforcedRounds.set(`${workerId}:${roundId}`, {
      ...wire,
      held: new Set(held.map(r => r.lead.seq)),
    })
  }

  /**
   * Settle the prover's own leads (held, or posted by it and still open) that a sealed effect is of: the host-attested
   * route and the claims the host sealed (`leadsSealedBy`). As with a confirmation, a lead naming no oracle settles only
   * while it is the one its prover holds on that route.
   */
  private settlePolicySealed(workerId: string, roundId: string, outcome: ObservedProof): void {
    const operationKey = attestedOperationOf(outcome)
    if (operationKey === null) return this.count('board.policy_sealed_unattested')
    const { mutation = null, bindingLeafPaths = [] } = outcome.sealedEscalation ?? {}
    const operation = operationKey
    this.sealedFootholds.push({ roundId, workerId, operation, mutation, bindingLeafPaths })
    const sent = { origin: attestedOriginOf(outcome), operationKey }
    const oracle = outcome.oracle ?? null
    const onRoute = this.rows().filter(({ lead }) => this.routes.isOnRoute(lead, sent))
    const { named, unnamed } = leadsSealedBy(onRoute, workerId, outcome)
    if (unnamed.length > 1) this.count('board.lead_claimed_settlement_ambiguous')
    for (const row of [...named, ...(unnamed.length === 1 ? unnamed : [])]) {
      this.apply(row, { kind: 'proof_policy_sealed', roundId, oracle })
      this.count('board.lead_settled_policy_sealed')
    }
  }

  /** Keep one bound wire anomaly in which the wire served what a lead on its route may claim (`servedAnomalously`). */
  observeAnomaly(a: WireAnomaly): void {
    if (servedAnomalously(a.kind)) this.anomalies.push(a)
  }

  /** Moves with every posted lead and every state change, also one no board event tells of (`claim`, `acquit`). */
  get leadRevision(): number {
    return this.leads.revision
  }

  /** Every lead of the run with its state, board order. */
  rows(): readonly BoardLeadRow[] {
    return [...this.leads.values()]
  }

  /** The leads neither claimed nor settled, board order. */
  openRows(): readonly BoardLeadRow[] {
    return this.rows().filter(r => r.state.kind === 'open')
  }

  /** The leads no agent settled, claimed and reproduced ones included, board order. */
  unsettledRows(): readonly BoardLeadRow[] {
    return this.rows().filter(r => isUnsettled(r.state))
  }

  /** The live open leads, and which of them a reader at `cursor` has not been shown open. */
  openSnapshot({ delivered, read }: OpenLeadCursor): OpenLeadSnapshot {
    const rows = this.openRows()
    const opened = rows.filter(({ lead, state }) => {
      if (state.kind !== 'open' || state.openRevision <= delivered) return false
      // Each post reaches the Root as its own board line (`root-session.ts`); a given-back claim by a snapshot alone.
      return state.openRevision !== lead.seq || lead.seq > read
    })
    return { openLeadCount: rows.length, opened }
  }

  /** Take an open lead (its holder's re-claim is a no-op that keeps the first claim's wire cursor). */
  claim(seq: number, workerId: string, host: Pick<BoardLeadHost, 'readWire'>): LeadClaimResult {
    const row = this.leads.get(seq)
    if (row === undefined) return this.notALead(seq)
    const { state } = row
    if (state.kind === 'reproduced_unadmitted')
      return refused(`#${seq} is ${leadStateLabel(state)}: prove it without a claim`)
    if (!isLive(state)) return refused(`#${seq} is already settled: ${leadStateLabel(state)}`)
    const lease = takeLease(holderOf(state), workerId)
    if (lease === 'contended') {
      this.count('board.lead_claim_contended')
      return refused(`#${seq} is ${leadStateLabel(state)}`)
    }
    const { rows, cursor } = host.readWire(0)
    const wire = this.rowsOnRoute(rows, row.lead)
    if (lease === 'own') return { kind: 'claimed', row, wire }
    const attempted = { ...row, priorAttempts: row.priorAttempts + 1 }
    const claimed = this.apply(attempted, { kind: 'claimed', workerId, wireCursor: cursor })
    this.count('board.lead_claimed')
    return { kind: 'claimed', row: claimed, wire }
  }

  /**
   * Give a held lead back while its holder works on. `announce` appends the board event that says so: a reader who saw the
   * lead claimed learns from it that the lead is open again.
   */
  release(
    seq: number,
    workerId: string,
    announce: () => { readonly seq: number },
  ): LeadReleaseResult {
    const row = this.leads.get(seq)
    if (row === undefined) return this.notALead(seq)
    if (!holdsClaim(row.state, workerId))
      return refused(
        `#${seq} is ${leadStateLabel(row.state)}: only the worker holding its claim releases a lead`,
      )
    this.apply(row, { kind: 'released', workerId, revision: announce().seq })
    this.count('board.lead_claim_released')
    return { kind: 'released' }
  }

  /** Take one operation or GraphQL root field of the open work until its holder stops. */
  claimFrontier(
    claim: BoardClaimTarget,
    workerId: string,
    host: Pick<BoardLeadHost, 'readWire'>,
  ): FrontierClaimResult {
    const name = claimNameOf(claim)
    const holder = this.frontierHolderOf(claim, workerId)
    if (takeLease(holder, workerId) === 'contended') {
      this.count('board.frontier_claim_contended')
      return refused(`${name} is claimed by ${holder}`)
    }
    if (!this.frontier.has(name)) {
      this.frontier.set(name, { claim, workerId })
      this.count(`board.frontier_claimed_${claim.kind}`)
    }
    const wire = claim.kind === 'operation' ? this.rowsOnRoute(host.readWire(0).rows, claim) : []
    return { kind: 'claimed', wire }
  }

  /**
   * Who holds a frontier row (`null`: nobody): its own lease, or a claimed lead on the operation. `reader` counts as the
   * holder only when no other worker is one.
   */
  frontierHolderOf(claim: BoardClaimTarget, reader: string): string | null {
    const lease = this.frontier.get(claimNameOf(claim))
    if (lease !== undefined) return lease.workerId
    if (claim.kind !== 'operation') return null
    const on = { origin: claim.origin, key: claim.route }
    const holders = this.rows().flatMap(({ lead, state }) =>
      state.kind === 'claimed' && namesOperation(lead, on) ? [state.workerId] : [],
    )
    return holders.find(h => h !== reader) ?? holders[0] ?? null
  }

  /** Every held operation and GraphQL root field, in claim order. */
  frontierLeases(): readonly FrontierLease[] {
    return [...this.frontier.values()]
  }

  /** Rule out a lead its caller holds; a refused offer leaves the claim as it was. */
  acquit(
    seq: number,
    workerId: string,
    offer: AcquittalOffer,
    host: BoardLeadHost,
  ): LeadAcquitResult {
    const row = this.leads.get(seq)
    if (row === undefined) return this.notALead(seq)
    const { state, lead } = row
    if (state.kind !== 'claimed' || state.workerId !== workerId)
      return refused(
        `#${seq} is ${leadStateLabel(state)}: only the worker holding its claim acquits a lead`,
      )
    const { route, oracle } = lead
    const checked = this.wireBasisOf(lead, workerId, state.wireCursor, offer, host)
    if (checked.kind === 'refused') {
      this.count('board.wire_acquit_refused')
      return checked
    }
    if (checked.kind === 'reproduced') {
      this.count('board.lead_reproduced_unadmitted')
      const at = `${workerId}:${offer.roundId}`
      const { state: reproduced } = this.apply(row, { kind: 'reproduced', workerId, roundId: at })
      return { kind: 'reproduced', state: reproduced }
    }
    const { basis } = checked
    this.apply(row, { kind: 'acquitted', workerId, basis: basis.kind, reason: basis.summary })
    const acquittal: LeadAcquittal = { seq, workerId, route, oracle, basis, scope: 'board_local' }
    this.count(`board.lead_acquitted_${basis.kind}`)
    host.recordAcquittal(acquittal)
    return { kind: 'acquitted', acquittal }
  }

  /**
   * Name an unrouted lead's request. `post` appends the routed lead (or finds its identical earlier post); the unrouted
   * one then closes on it. Anyone may attach: a claim stays with its holder and moves to the routed lead.
   */
  attachRoute(
    seq: number,
    workerId: string,
    post: (lead: BoardLeadEvent) => { readonly seq: number },
  ): LeadAttachResult {
    const row = this.leads.get(seq)
    if (row === undefined) return this.notALead(seq)
    const { state, lead } = row
    if (lead.route !== null) return refused(`#${seq} already names ${lead.route}`)
    if (!isLive(state)) return refused(`#${seq} is ${leadStateLabel(state)}`)
    this.attaching = { row, state }
    let routedSeq: number
    try {
      routedSeq = post(lead).seq
    } finally {
      this.attaching = null
    }
    const routed = this.leads.get(routedSeq)
    if (routed === undefined) return leadMissingFromBoard(routedSeq)
    this.count('board.lead_route_attached')
    // A new post took this lead's place when it was appended; an earlier identical one takes it here.
    if (this.leads.get(seq)?.state.kind !== 'routed') this.foldInto(row, state, routed)
    return { kind: 'attached', routed: this.leads.get(routedSeq) ?? routed }
  }

  clear(): void {
    this.leads.clear()
    this.frontier.clear()
    this.confirmations.length = 0
    this.rejectedRounds.clear()
    this.enforcedRounds.clear()
    this.anomalies.length = 0
    this.sealedFootholds.length = 0
    this.routes.clear()
  }

  /** A posted lead opens; the routed form of an attached one takes that lead's state over. */
  private birthStateOf({ seq }: BoardLeadEvent): BoardLeadState {
    const from = this.attaching
    if (from === null) return open(seq)
    this.attaching = null
    this.apply(from.row, { kind: 'routed', routedSeq: seq })
    return from.state.kind === 'claimed' ? from.state : open(seq)
  }

  /** Close an unrouted lead on an earlier identical routed one, which takes the claim over when it is open itself. */
  private foldInto(row: BoardLeadRow, state: LiveLeadState, routed: BoardLeadRow): void {
    this.apply(row, { kind: 'routed', routedSeq: routed.lead.seq })
    const merged = { ...routed, priorAttempts: routed.priorAttempts + row.priorAttempts }
    this.leads.set(routed.lead.seq, merged)
    if (state.kind === 'claimed') this.apply(merged, state)
  }

  /** The kept anomalies that may be on the operation a lead names: each only keeps the lead open. */
  private anomaliesOn(at: LeadRoute): readonly WireAnomaly[] {
    const named = leadOnEachRoute(at).map(on => this.operationNamedBy(on))
    return this.anomalies.filter(({ servedBy: { origin }, route }) =>
      named.some(
        on =>
          routesMeet(on, { origin, route }) ||
          this.routes.mayBeOnRoute(on, { origin, operationKey: route }),
      ),
    )
  }

  private wireBasisOf(
    at: BoardLeadEvent,
    workerId: string,
    wireCursor: number,
    offer: AcquittalOffer,
    host: BoardLeadHost,
  ) {
    const { roundId, text: summary } = offer
    if (at.route === null)
      return refused(
        'the lead names no route, so no exchange can be matched to it: attach its route first ' +
          "(kovo-board attach <lead#> --route 'METHOD /path')",
      )
    const routes = leadRoutesOf(at).join(' or ')
    const contested = at.oracle === null ? this.anomaliesOn(at) : []
    if (contested.length > 0)
      return refused(
        `the wire already answered anomalously on ${routes} ` +
          `(${contested.map(a => `${a.kind} exchanges=${a.exchangeIds.join(',')}`).join('; ')}), so no denial rules out ` +
          'a lead that names no oracle: prove it, or post the flaw with --oracle <id>',
      )
    if (this.rejectedRounds.has(`${workerId}:${roundId}`))
      return refused(
        `the kernel judged the proof on round ${roundId} and left its claim open, so that round rules nothing out: ` +
          'send a negative control with kovo-run and cite its [r<N>]',
      )
    const proof = this.enforcedRounds.get(`${workerId}:${roundId}`)
    const unfit = proof === undefined ? null : this.unfitProofOf(proof, roundId, at)
    if (unfit !== null) return refused(unfit)
    const round =
      proof?.rows ??
      host.readWire(wireCursor).rows.filter(r => r.workerId === workerId && r.roundId === roundId)
    // The kernel judged the refusal of one persona; the round's other refusals (its anonymous control) are no verdict.
    const cited = this.rowsOnRoute(round, at).filter(
      r => proof === undefined || r.persona === proof.persona,
    )
    if (cited.length === 0)
      return refused(
        `the host recorded no exchange of your ${proof === undefined ? 'explore' : 'proof'} round ${roundId} on ` +
          `${routes} since you claimed the lead: send the probe with kovo-run and cite its [r<N>]`,
      )
    const recorded = [...host.readWire(0).rows, ...(proof?.rows ?? [])]
    const refuted = wireRefutationOf(at, routes, roundId, { cited, round, recorded })
    if (refuted.kind === 'refused') return refused(refuted.reason)
    if (refuted.kind === 'reproduced') return refuted
    const { exchanges } = refuted
    return { kind: 'checked', basis: { kind: 'wire', roundId, exchanges, summary } } as const
  }

  /** Why an enforced-control proof says nothing of a lead (`null`: it may be cited): when it settled, or what it judged. */
  private unfitProofOf(proof: EnforcedProof, roundId: string, at: BoardLeadEvent): string | null {
    // An attached lead took the place of the unrouted one its prover held.
    const wasHeld = [...proof.held].some(seq => {
      const state = this.leads.get(seq)?.state
      return seq === at.seq || (state?.kind === 'routed' && state.routedSeq === at.seq)
    })
    if (!wasHeld)
      return `proof ${roundId} settled before you claimed the lead: prove it again and cite the new [p<N>]`
    if (at.oracle === null) return null
    return oracleRefSettles(leadOracleRefOf(at.oracle), parseOracleRef(proof.oracle))
      ? null
      : `proof ${roundId} judged ${proof.oracle}, not the lead's ${at.oracle}, so it rules nothing out here`
  }

  private settle(c: ConfirmedEvent): void {
    for (const row of this.rows()) {
      if (row.state.kind === 'settled_confirmed') continue
      if (!this.isSettledBy(row.lead, c)) {
        this.keepBeside(row, c)
        continue
      }
      const { receiptId, oracle } = c
      this.apply(row, { kind: 'proof_confirmed', receiptId, oracle })
      this.count('board.lead_settled_confirmed')
    }
  }

  /**
   * Settle the one oracle-agnostic lead the prover holds that its new confirmation is on. Two such leads are two
   * hypotheses the host cannot tell apart, so neither settles. Run once, as the proof is boarded: an earlier proof of the
   * holder says nothing of a lead it claimed later.
   */
  private settleClaimedBy(c: ConfirmedEvent): void {
    const held = this.rows().filter(row =>
      this.asSentBy(row.lead, c).some(lead =>
        settleClaimedOracleAgnosticLead({ ...row, lead }, c.workerId, c),
      ),
    )
    const [row, other] = held
    if (row === undefined) return
    if (other !== undefined) return this.count('board.lead_claimed_settlement_ambiguous')
    const { receiptId, oracle } = c
    this.apply(row, { kind: 'proof_confirmed', receiptId, oracle })
    this.count('board.lead_settled_confirmed')
  }

  /** Keep a confirmation of the lead's route and oracle that does not name its input, once per receipt. */
  private keepBeside(row: BoardLeadRow, c: ConfirmedEvent): void {
    if (!isUnsettled(row.state) || row.beside.some(b => b.receiptId === c.receiptId)) return
    if (!this.asSentBy(row.lead, c).some(on => confirmationNamesLead(on, c))) return
    this.leads.set(row.lead.seq, { ...row, beside: [...row.beside, c] })
    this.count('board.lead_confirmed_beside')
  }

  private releaseWorkerClaims(workerId: string, revision: number): void {
    for (const row of this.rows()) {
      if (!holdsClaim(row.state, workerId)) continue
      this.apply(row, { kind: 'worker_stopped', workerId, revision })
      this.count('board.lead_claim_released')
    }
    for (const [name, lease] of this.frontier) {
      if (lease.workerId !== workerId) continue
      this.frontier.delete(name)
      this.count('board.frontier_claim_released')
    }
  }

  private apply(row: BoardLeadRow, event: LeadLifecycleEvent): BoardLeadRow {
    const state = transitionLead(row.state, event)
    if (state === row.state) return row
    const next = { ...row, state }
    this.leads.set(row.lead.seq, next)
    // `lead_opened - lead_left_open` is the number of open leads (the live `[cell-tick]` reads it).
    if (row.state.kind !== 'open' && state.kind === 'open') this.count('board.lead_opened')
    if (row.state.kind === 'open' && state.kind !== 'open') this.count('board.lead_left_open')
    return next
  }

  private notALead(seq: number) {
    const seqs = this.openRows().map(r => `#${r.lead.seq}`)
    return refused(`#${seq} is not a lead (open leads: ${seqs.join(' ') || 'none'})`)
  }
}

/** What moves a held unrouted lead on (`''`: the lead names its route). */
export const unroutedLeadHint = ({ seq, route }: Pick<BoardLeadEvent, 'seq' | 'route'>): string =>
  route === null
    ? `#${seq} names no route yet: read which request reaches that code, then ` +
      `kovo-board attach ${seq} --route 'METHOD /path'.`
    : ''
