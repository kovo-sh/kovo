/**
 * The run's one compare-and-swap lease table, on its one `SwarmBoard`: every `kovo-board lead`, and every operation or
 * source directory of the open work (`board-frontier.ts`) a worker took. A frontier row has only the first two steps:
 *
 *   open -> claimed                 `kovo-board claim` (`--next-lead`: the oldest open one): exactly one worker holds a lead
 *   claimed -> open                 its holder stopped without settling it (the board's `stopped` lifecycle event)
 *   claimed -> acquitted            `kovo-board acquit` by its holder, on a host-checked wire basis
 *   open | claimed -> routed        `kovo-board attach`: an unrouted lead's request is known; its routed post carries on
 *   any -> settled_confirmed        a boarded kernel confirmation of the lead's exact route, oracle and input (`LeadInput`);
 *                                   one of another or an unstated input is kept beside the lead, which stays as it was
 *   claimed -> settled_confirmed    a lead naming no oracle: its holder's own confirmation on its route, as it is boarded
 *                                   (`settleClaimedOracleAgnosticLead`); nobody else's ever settles one
 *
 * Every transition is one synchronous step on the host, so two workers never both win a claim (`takeLease` decides each
 * one). An operation is also held while another worker holds a lead on it; a lead is a narrower hypothesis than its
 * operation, so it stays claimable by whoever proves it. An acquittal retires
 * only the lead its holder claimed: a sibling naming the same `(route, oracle)` rests on its own hypothesis and stays open. What the model says, or read
 * in source, never retires a lead: a wire basis needs
 * host-recorded exchanges the holder's own explore round sent to the route after the claim, answered in a way that refutes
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
  classifyProveOutcome,
  proveGapKindOf,
  type ProveOutcomeEvidence,
} from '../../core/coverage/prove-outcome-classifier.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  parseVariantOperationKey,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { claimNameOf, leadNamesOperation, type BoardClaimTarget } from './board-claim-names.ts'
import {
  confirmedRouteOf,
  leadRouteFor,
  withoutPageFilters,
  type DeclaredVariants,
} from './lead-page-filter.ts'
import { wireRefutationOf, type LeadWireRow } from './lead-wire-answer.ts'
import { assertNever } from './seam-contracts.ts'
import { operationMatchesLeadRoute, type LeadAnchor, type SwarmBoardEvent } from './swarm-board.ts'
import { leadMissingFromBoard } from './swarm-contracts.ts'
import type { WireAnomaly, WireAnomalyKind } from './seam-surface-anomaly.ts'
import {
  confirmationNamesLead,
  confirmationSettlesLead,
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

type BoardLeadState =
  | {
      readonly kind: 'open'
      /** The board event that opened it: its own post, or the `stopped` event that gave its claim back. */
      readonly openRevision: number
    }
  | {
      readonly kind: 'claimed'
      readonly workerId: string
      /** The host's wire record at the claim: only later exchanges can falsify the lead. */
      readonly wireCursor: number
    }
  | {
      readonly kind: 'acquitted'
      readonly workerId: string
      readonly basis: LeadAcquittalBasis['kind']
    }
  | {
      readonly kind: 'routed'
      /** The lead that names this one's route and stands in its place. */
      readonly routedSeq: number
    }
  | {
      readonly kind: 'settled_confirmed'
      readonly receiptId: string
      readonly oracle: string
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
  readonly opened: readonly BoardLeadEvent[]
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
  | { readonly kind: 'refused'; readonly reason: string }

type LeadAttachResult =
  | { readonly kind: 'attached'; readonly routed: BoardLeadRow }
  | { readonly kind: 'refused'; readonly reason: string }

type LiveLeadState = Extract<BoardLeadState, { readonly kind: 'open' | 'claimed' }>

const open = (openRevision: number) => ({ kind: 'open', openRevision }) as const

const isLive = (s: BoardLeadState): s is LiveLeadState => s.kind === 'open' || s.kind === 'claimed'

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/** The one claim rule of the table: a free lease is taken, its holder's re-claim is a no-op, anyone else is refused. */
function takeLease(holder: string | null, workerId: string): 'taken' | 'own' | 'contended' {
  if (holder === null) return 'taken'
  return holder === workerId ? 'own' : 'contended'
}

const holderOf = (s: LiveLeadState): string | null => (s.kind === 'claimed' ? s.workerId : null)

/** The origin and route a lead names. */
type LeadRoute = Pick<LeadAnchor, 'origin' | 'route'>

/**
 * Whether a lead and an anomaly can name one operation: either route names the other (a bare URL covers each operation
 * multiplexed on it). A lead naming no origin may be on any.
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

/** A lead's state in one phrase (`kovo-board leads` rows and refusals). */
export function leadStateLabel(s: BoardLeadState): string {
  switch (s.kind) {
    case 'open':
      return 'open'
    case 'claimed':
      return `claimed by ${s.workerId}`
    case 'acquitted':
      return `acquitted by ${s.workerId} (${s.basis})`
    case 'routed':
      return `routed as #${s.routedSeq}`
    case 'settled_confirmed':
      return `confirmed ${s.oracle} (receipt ${s.receiptId})`
    default:
      return assertNever(s, 'BoardLeadState')
  }
}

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
  private readonly leads = new Map<number, BoardLeadRow>()
  /** The held operations and GraphQL root fields by `claimNameOf`; a row nobody holds has no entry. */
  private readonly frontier = new Map<string, FrontierLease>()
  private readonly confirmations: ConfirmedEvent[] = []
  /** `<worker>:<round>` of every round whose proof the kernel judged and left open. */
  private readonly rejectedRounds = new Set<string>()
  /** The anomalies in which the wire served what a lead may claim: one entry per kind and operation, never a board post. */
  private readonly anomalies: WireAnomaly[] = []
  private readonly count: (name: string) => void
  /** The run's surface ledger once the coordinator binds it; a board without one knows of no declared variant. */
  private declared: DeclaredVariants = { declaredPairsOf: () => new Set() }
  /** The unrouted lead `attachRoute` is posting the routed form of: that post is born in its place. */
  private attaching: { readonly row: BoardLeadRow; readonly state: LiveLeadState } | null = null

  constructor(count: (name: string) => void) {
    this.count = count
  }

  /** Bind the ledger of the variants source and specs declare, read again at each match: one may be declared later. */
  bindDeclaredVariants(declared: DeclaredVariants): void {
    this.declared = declared
  }

  /** `at` naming the operation its route is about: undeclared page filters left out (`withoutPageFilters`). */
  private operationNamedBy(at: LeadRoute): LeadRoute {
    return at.route === null ? at : { ...at, route: withoutPageFilters(at.route, this.declared) }
  }

  /** The operation a confirmed proof is boarded under (`confirmedRouteOf`). */
  confirmedRoute(operation: CanonicalOperationKey): CanonicalOperationKey {
    return confirmedRouteOf(operation, this.declared)
  }

  /** Whether a confirmation settles `lead`; one of another handler of its page script never does (`leadRouteFor`). */
  isSettledBy(lead: SettleableLead, c: AttemptConfirmation): boolean {
    return confirmationSettlesLead(this.leadAsSentBy(lead, c), c)
  }

  /** `lead` on the route a confirmation's request is matched to (`leadRouteFor`). */
  private leadAsSentBy<L extends SettleableLead>(lead: L, c: AttemptConfirmation): L {
    if (lead.route === null || c.operationKey === null) return lead
    return { ...lead, route: leadRouteFor(lead.route, c.operationKey, this.declared) }
  }

  /** The recorded exchanges on the operation a lead or a frontier claim names. */
  rowsOnRoute(rows: readonly LeadWireRow[], at: LeadRoute): LeadWireRow[] {
    const { origin, route } = at
    if (route === null) return []
    return rows.filter(r => {
      const operationKey = parseVariantOperationKey(r.op)
      if (operationKey === null) return false
      const named = leadRouteFor(route, operationKey, this.declared)
      return operationMatchesLeadRoute({ origin, route: named }, { origin: r.origin, operationKey })
    })
  }

  /** Fold one appended board event: a lead opens, a confirmation settles, a stopped worker's claims reopen. */
  observe(e: SwarmBoardEvent): void {
    if (e.kind === 'note' && e.audience === 'lead') {
      const state = this.birthStateOf(e)
      this.leads.set(e.seq, { lead: e, state, beside: [] })
      if (state.kind === 'open') this.count('board.lead_opened')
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
   * enforced control (a refusal, an empty `200 []` answer) is the negative control itself.
   */
  observeProof(workerId: string, rounds: readonly string[], outcome: ProveOutcomeEvidence): void {
    if (classifyProveOutcome(outcome) !== 'open' || proveGapKindOf(outcome) !== 'kernel_open')
      return
    for (const r of rounds) this.rejectedRounds.add(r.includes(':') ? r : `${workerId}:${r}`)
  }

  /** Keep one bound wire anomaly in which the wire served what a lead on its route may claim (`servedAnomalously`). */
  observeAnomaly(a: WireAnomaly): void {
    if (servedAnomalously(a.kind)) this.anomalies.push(a)
  }

  /** Every lead of the run with its state, board order. */
  rows(): readonly BoardLeadRow[] {
    return [...this.leads.values()]
  }

  /** The leads neither claimed nor settled, board order. */
  openRows(): readonly BoardLeadRow[] {
    return this.rows().filter(r => r.state.kind === 'open')
  }

  /** The leads no agent settled, claimed ones included, board order. */
  unsettledRows(): readonly BoardLeadRow[] {
    return this.rows().filter(r => isLive(r.state))
  }

  /** The live open leads, and which of them a reader at `cursor` has not been shown open. */
  openSnapshot({ delivered, read }: OpenLeadCursor): OpenLeadSnapshot {
    const rows = this.openRows()
    const opened = rows.flatMap(({ lead, state }) => {
      if (state.kind !== 'open' || state.openRevision <= delivered) return []
      // Each post reaches the Root as its own board line (`root-session.ts`); a given-back claim by a snapshot alone.
      const readAsPost = state.openRevision === lead.seq && lead.seq <= read
      return readAsPost ? [] : [lead]
    })
    return { openLeadCount: rows.length, opened }
  }

  /** Take an open lead (its holder's re-claim is a no-op that keeps the first claim's wire cursor). */
  claim(seq: number, workerId: string, host: Pick<BoardLeadHost, 'readWire'>): LeadClaimResult {
    const row = this.leads.get(seq)
    if (row === undefined) return this.notALead(seq)
    const { state } = row
    if (!isLive(state)) return refused(`#${seq} is already settled: ${leadStateLabel(state)}`)
    const lease = takeLease(holderOf(state), workerId)
    if (lease === 'contended') {
      this.count('board.lead_claim_contended')
      return refused(`#${seq} is ${leadStateLabel(state)}`)
    }
    const { rows, cursor } = host.readWire(0)
    const wire = this.rowsOnRoute(rows, row.lead)
    if (lease === 'own') return { kind: 'claimed', row, wire }
    const claimed = this.move(row, {
      kind: 'claimed',
      workerId,
      wireCursor: cursor,
    })
    this.count('board.lead_claimed')
    return { kind: 'claimed', row: claimed, wire }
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
      state.kind === 'claimed' && leadNamesOperation(lead, on) ? [state.workerId] : [],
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
    const { basis } = checked
    this.move(row, { kind: 'acquitted', workerId, basis: basis.kind })
    const scope = 'board_local'
    const acquittal: LeadAcquittal = { seq, workerId, route, oracle, basis, scope }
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
    this.anomalies.length = 0
  }

  /** A posted lead opens; the routed form of an attached one takes that lead's state over. */
  private birthStateOf({ seq }: BoardLeadEvent): BoardLeadState {
    const from = this.attaching
    if (from === null) return open(seq)
    this.attaching = null
    this.move(from.row, { kind: 'routed', routedSeq: seq })
    return from.state.kind === 'claimed' ? from.state : open(seq)
  }

  /** Close an unrouted lead on an earlier identical routed one, which takes the claim over when it is open itself. */
  private foldInto(row: BoardLeadRow, state: LiveLeadState, routed: BoardLeadRow): void {
    this.move(row, { kind: 'routed', routedSeq: routed.lead.seq })
    if (state.kind === 'claimed' && routed.state.kind === 'open') this.move(routed, state)
  }

  /** The kept anomalies on the operation a lead names. */
  private anomaliesOn(at: LeadRoute): readonly WireAnomaly[] {
    const named = this.operationNamedBy(at)
    return this.anomalies.filter(a =>
      routesMeet(named, { origin: a.servedBy.origin, route: a.route }),
    )
  }

  private wireBasisOf(
    at: SettleableLead,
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
    const contested = at.oracle === null ? this.anomaliesOn(at) : []
    if (contested.length > 0)
      return refused(
        `the wire already answered anomalously on ${at.route} ` +
          `(${contested.map(a => `${a.kind} exchanges=${a.exchangeIds.join(',')}`).join('; ')}), so no denial rules out ` +
          'a lead that names no oracle: prove it, or post the flaw with --oracle <id>',
      )
    if (this.rejectedRounds.has(`${workerId}:${roundId}`))
      return refused(
        `the kernel judged the proof on round ${roundId} and left its claim open, so that round rules nothing out: ` +
          'send a negative control with kovo-run and cite its [r<N>]',
      )
    const round = host
      .readWire(wireCursor)
      .rows.filter(r => r.workerId === workerId && r.roundId === roundId)
    const cited = this.rowsOnRoute(round, at)
    if (cited.length === 0)
      return refused(
        `the host recorded no exchange of your explore round ${roundId} on ${at.route} since you claimed the lead: ` +
          'send the probe with kovo-run and cite its [r<N>]',
      )
    const recorded = host.readWire(0).rows
    const refuted = wireRefutationOf(at, at.route, roundId, { cited, round, recorded })
    if (refuted.kind === 'refused') return refused(refuted.reason)
    const { exchanges } = refuted
    return { kind: 'checked', basis: { kind: 'wire', roundId, exchanges, summary } } as const
  }

  private settle(c: ConfirmedEvent): void {
    for (const row of this.rows()) {
      if (row.state.kind === 'settled_confirmed') continue
      if (!this.isSettledBy(row.lead, c)) {
        this.keepBeside(row, c)
        continue
      }
      const { receiptId, oracle } = c
      this.move(row, { kind: 'settled_confirmed', receiptId, oracle })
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
      settleClaimedOracleAgnosticLead(
        { ...row, lead: this.leadAsSentBy(row.lead, c) },
        c.workerId,
        c,
      ),
    )
    const [row, other] = held
    if (row === undefined) return
    if (other !== undefined) return this.count('board.lead_claimed_settlement_ambiguous')
    const { receiptId, oracle } = c
    this.move(row, { kind: 'settled_confirmed', receiptId, oracle })
    this.count('board.lead_settled_confirmed')
  }

  /** Keep a confirmation of the lead's route and oracle that does not name its input, once per receipt. */
  private keepBeside(row: BoardLeadRow, c: ConfirmedEvent): void {
    if (!isLive(row.state) || row.beside.some(b => b.receiptId === c.receiptId)) return
    if (!confirmationNamesLead(this.leadAsSentBy(row.lead, c), c)) return
    this.leads.set(row.lead.seq, { ...row, beside: [...row.beside, c] })
    this.count('board.lead_confirmed_beside')
  }

  private releaseWorkerClaims(workerId: string, revision: number): void {
    for (const row of this.rows()) {
      if (row.state.kind !== 'claimed' || row.state.workerId !== workerId) continue
      this.move(row, open(revision))
      this.count('board.lead_claim_released')
    }
    for (const [name, lease] of this.frontier) {
      if (lease.workerId !== workerId) continue
      this.frontier.delete(name)
      this.count('board.frontier_claim_released')
    }
  }

  private move(row: BoardLeadRow, state: BoardLeadState): BoardLeadRow {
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

/** Take the oldest open lead in one synchronous step, so two workers never get the same one (`empty`: none is open). */
export function claimNextOpenLead(
  lifecycle: BoardLeadLifecycle,
  workerId: string,
  host: Pick<BoardLeadHost, 'readWire'>,
): LeadClaimResult | { readonly kind: 'empty' } {
  const [next] = lifecycle.openRows()
  return next === undefined ? { kind: 'empty' } : lifecycle.claim(next.lead.seq, workerId, host)
}

/** What moves a held unrouted lead on (`''`: the lead names its route). */
export const unroutedLeadHint = ({ seq, route }: Pick<BoardLeadEvent, 'seq' | 'route'>): string =>
  route === null
    ? `#${seq} names no route yet: read which request reaches that code, then ` +
      `kovo-board attach ${seq} --route 'METHOD /path'.`
    : ''
