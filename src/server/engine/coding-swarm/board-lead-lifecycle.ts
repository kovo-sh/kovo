/**
 * The compare-and-swap lifecycle of every `kovo-board lead` on the run's one `SwarmBoard`:
 *
 *   open -> claimed                 `kovo-board claim`: exactly one worker holds a lead
 *   claimed -> open                 its holder stopped without settling it (the board's `stopped` lifecycle event)
 *   claimed -> acquitted            `kovo-board acquit` by its holder, on a host-checked source or wire basis
 *   open | claimed -> routed        `kovo-board attach`: an unrouted lead's request is known; its routed post carries on
 *   any -> settled_confirmed        a boarded kernel confirmation of the lead's exact route and oracle
 *
 * Every transition is one synchronous step on the host, so two workers never both win a claim. An acquittal retires
 * only the lead its holder claimed: a sibling naming the same `(route, oracle)` rests on its own hypothesis and stays open. What the model says never retires a lead alone: a source basis needs a live line of the checkout
 * (`LEXICAL_SPAN_LIVENESS`) and no standing wire anomaly on the route; a wire basis needs host-recorded exchanges the
 * holder's own explore round sent to the route after the claim, at least one of them answered with a decision (a `5xx`,
 * `408` or `429` decides nothing: `LeadWireAnswer`), and never a round whose proof the kernel judged and left
 * open (`observeProof`): that verdict refuted nothing.
 *
 * An acquittal is `board_local`: it settles the lead for the live board's scheduling only. The lead's durable post stays,
 * and the post-run blind review still checks it unless the wire refuted it.
 *
 * An unrouted lead (`kovo-board lead --at` with no `--route`) names code only: a source basis closes it, a wire basis
 * needs its route attached first. The board is append-only, so `attach` posts the routed lead as its own event (delivered
 * and settled like any other; the durable row takes the route in place) and closes the unrouted one in the same step. The
 * claim (its holder, wire cursor) and the Prover slot move along, whoever attached: no append listener ever sees both
 * leads waiting for a Prover.
 *
 * Every live lead a session authored has one host Prover slot, keyed by its seq alone (two leads on one `(origin, route, oracle)` are two
 * hypotheses and two slots): `queued` until a Prover is spawned on it, `held` while that Prover has the claim, then
 * `spent`, so a lead whose Prover stopped without settling it reopens but never queues a second one. Only a Prover lost to
 * an infra outage (`WorkerStopCause`) judged nothing: its lead waits once more (`requeued_after_infra`), and the Prover that
 * takes it (`held_retry`) is the last, however it stops. `proverQueue()`
 * lists the waiting leads, `claimForSpawn` takes one, and `onProverCancelled` reports each lead that closed with its slot
 * waiting or held. A wire-fact lead is a raw host observation, no hypothesis: its slot is `none`, so the host never starts
 * a Prover on it (`claimForSpawn` on one trips `engine.swarm.wire_lead_in_prover_queue`). A session that reads a flaw in
 * one posts its own lead (or claims the fact itself).
 *
 * A prover holds its one lead through the same claim from its start on (`worker-dispatch-queue.ts`); an Explorer
 * (`finder`) settles no lead, so it never holds one. Any session may still `claim` a queued lead: that takes it off the
 * queue, which is how the Root retires a duplicate or takes a lead itself.
 */
import {
  classifyProveOutcome,
  proveGapKindOf,
  type ProveOutcomeEvidence,
} from '../../core/coverage/prove-outcome-classifier.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../verify/policy-corroboration/lexical-liveness.ts'
import { loadJailedSourceLines } from '../source-tools.ts'
import { assertNever } from './seam-contracts.ts'
import type { SourceAnchorPacket, SourceRouteSink } from './source-route-sink.ts'
import { operationMatchesLeadRoute, type LeadAnchor, type SwarmBoardEvent } from './swarm-board.ts'
import { leadMissingFromBoard, proverLeadIsNoWireFact } from './swarm-contracts.ts'
import type { WireAnomalyKind } from './seam-surface-anomaly.ts'
import { confirmationSettlesLead } from './worker-prefix-fork.ts'
import type { WorkerStopCause } from './worker-stop-cause.ts'

/** Who a lead rests on: a worker's reading, or a host-recorded wire anomaly. */
type LeadOrigin =
  | { readonly kind: 'board_lead' }
  | { readonly kind: 'wire_fact'; readonly anomaly: WireAnomalyKind }

/** Whether the target decided the request, or never got to (its status says nothing about access). */
export type LeadWireAnswer =
  | { readonly kind: 'decided'; readonly status: number }
  | {
      readonly kind: 'undecided'
      readonly status: number
      readonly why: 'server_error' | 'rate_limited' | 'timeout'
    }

/** Read a recorded status; one below `200` is no final answer (`0`: the hop got none). */
export function leadWireAnswerOf(status: number): LeadWireAnswer {
  if (status < 200 || status === 408 || status === 504)
    return { kind: 'undecided', status, why: 'timeout' }
  if (status === 429) return { kind: 'undecided', status, why: 'rate_limited' }
  if (status >= 500) return { kind: 'undecided', status, why: 'server_error' }
  return { kind: 'decided', status }
}

/** The state a recorded exchange ran against (`unattested`: its hop named none). */
export type LeadWireUniverse = EgressUniverse | { readonly kind: 'unattested' }

/** One exchange the host recorded on a route (a `route-ledger.jsonl` row). */
export interface LeadWireRow {
  readonly workerId: string
  readonly roundId: string
  /** The origin that answered. */
  readonly origin: CanonicalOrigin
  /** `METHOD /path[?dispatch][#protocol-op]`. */
  readonly op: string
  readonly persona: string
  readonly universe: LeadWireUniverse
  readonly answer: LeadWireAnswer
}

/** The host's recorded exchanges from one cursor on; `cursor` is where the next read starts. */
export interface LeadWireRead {
  readonly rows: readonly LeadWireRow[]
  readonly cursor: number
}

/** What a lead was ruled out on. */
type LeadAcquittalBasis =
  | { readonly kind: 'source'; readonly anchor: SourceAnchorPacket; readonly steelman: string }
  | {
      readonly kind: 'wire'
      readonly roundId: string
      readonly exchanges: readonly LeadWireRow[]
      readonly summary: string
    }

/** A Prover is due: the lead's first, or the one retry after an infra outage took the first. */
type WaitingProver = 'queued' | 'requeued_after_infra'
/** The Prover running on the claim: the first, or that retry. */
type HeldProver = 'held' | 'held_retry'
/** The lead's one host Prover; `spent`: gone for good. `none`: a wire-fact lead, which never gets one. */
type ProverSlot = WaitingProver | HeldProver | 'spent' | 'none'
type OpenProverSlot = Exclude<ProverSlot, HeldProver>

const isWaiting = (p: ProverSlot): p is WaitingProver =>
  p === 'queued' || p === 'requeued_after_infra'
const isHeld = (p: ProverSlot): p is HeldProver => p === 'held' || p === 'held_retry'

/** The slot once the host starts a Prover on the lead: only the first one leaves a retry behind. */
function takenSlot(p: ProverSlot): ProverSlot {
  switch (p) {
    case 'queued':
    case 'held':
      return 'held'
    case 'requeued_after_infra':
    case 'held_retry':
    case 'spent':
      return 'held_retry'
    case 'none':
      return 'none'
    default:
      return assertNever(p, 'ProverSlot')
  }
}

/** The slot once the claim's holder stopped; a holder that is not the lead's Prover leaves it as it was. */
function releasedSlot(p: ProverSlot, cause: WorkerStopCause): OpenProverSlot {
  switch (p) {
    case 'held':
      return cause.kind === 'infra_outage' ? 'requeued_after_infra' : 'spent'
    case 'held_retry':
      return 'spent'
    case 'queued':
    case 'requeued_after_infra':
    case 'spent':
    case 'none':
      return p
    default:
      return assertNever(p, 'ProverSlot')
  }
}

type BoardLeadState =
  | {
      readonly kind: 'open'
      readonly prover: OpenProverSlot
      /** The board event that opened it: its own post, or the `stopped` event that gave its claim back. */
      readonly openRevision: number
    }
  | {
      readonly kind: 'claimed'
      readonly workerId: string
      /** The host's wire record at the claim: only later exchanges can falsify the lead. */
      readonly wireCursor: number
      /** Held: `workerId` is the Prover spawned on this lead; any other holder leaves the slot as it was. */
      readonly prover: ProverSlot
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
  /** Live board scheduling only: the post-run review reads every stored lead, acquitted or not. */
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
export type AcquittalOffer =
  | { readonly kind: 'source'; readonly at: string; readonly text: string }
  | { readonly kind: 'wire'; readonly roundId: string; readonly text: string }

type BoardLeadEvent = Extract<SwarmBoardEvent, { readonly kind: 'note'; readonly audience: 'lead' }>
type ConfirmedEvent = Extract<SwarmBoardEvent, { readonly kind: 'confirmed' }>

export interface BoardLeadRow {
  readonly lead: BoardLeadEvent
  readonly origin: LeadOrigin
  readonly state: BoardLeadState
}

/** A lead the host may start a Prover on: one a session authored, never a raw wire fact. */
export interface ProvableLeadRow extends BoardLeadRow {
  readonly origin: Extract<LeadOrigin, { readonly kind: 'board_lead' }>
}

const isProvable = (r: BoardLeadRow): r is ProvableLeadRow => r.origin.kind === 'board_lead'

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

type LeadAcquitResult =
  | { readonly kind: 'acquitted'; readonly acquittal: LeadAcquittal }
  | { readonly kind: 'refused'; readonly reason: string }

type LeadAttachResult =
  | { readonly kind: 'attached'; readonly routed: BoardLeadRow }
  | { readonly kind: 'refused'; readonly reason: string }

type LiveLeadState = Extract<BoardLeadState, { readonly kind: 'open' | 'claimed' }>
type ClosedLeadState = Exclude<BoardLeadState, LiveLeadState>

/** A lead that closed while its Prover was still waiting to be spawned (`queued`) or running on it (`active`). */
export type LeadProverCancellation = {
  readonly seq: number
  /** Who closed it: the Prover's own id when it settled the lead itself. */
  readonly closedBy: string
  /** The closing state in one phrase ({@link leadStateLabel}). */
  readonly reason: string
} & ({ readonly kind: 'queued' } | { readonly kind: 'active'; readonly workerId: string })

type ProverCancelListener = (cancelled: LeadProverCancellation) => void

const open = (openRevision: number, prover: OpenProverSlot) =>
  ({ kind: 'open', openRevision, prover }) as const

const isLive = (s: BoardLeadState): s is LiveLeadState => s.kind === 'open' || s.kind === 'claimed'

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/** The origin and route a lead names. */
type LeadRoute = Pick<LeadAnchor, 'origin' | 'route'>

/**
 * Whether two leads can name one operation: either route names the other (a bare URL covers each operation multiplexed on
 * it). Two named origins must agree; a lead naming none may be on either.
 */
function routesMeet(a: LeadRoute, b: LeadRoute): boolean {
  if (a.route === null || b.route === null) return false
  if (a.origin !== null && b.origin !== null && a.origin !== b.origin) return false
  const [x, y] = [a.route, b.route]
  const covers = (route: string, operationKey: string): boolean =>
    operationMatchesLeadRoute({ origin: null, route }, { origin: null, operationKey })
  return covers(x, y) || covers(y, x)
}

function rowsOnRoute(rows: readonly LeadWireRow[], { origin, route }: LeadRoute): LeadWireRow[] {
  if (route === null) return []
  return rows.filter(r =>
    operationMatchesLeadRoute({ origin, route }, { origin: r.origin, operationKey: r.op }),
  )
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

/** Verify a `file:line` against the checkout and require that line to hold executable source. */
function liveAnchorOf(
  repoRoot: string,
  sources: Pick<SourceRouteSink, 'readAnchor'>,
  at: string,
): { readonly kind: 'live'; readonly anchor: SourceAnchorPacket } | ReturnType<typeof refused> {
  const read = sources.readAnchor(at)
  if (read.kind === 'refused') return refused(`--at ${read.reason}`)
  const { path, line } = read.packet
  const source = loadJailedSourceLines(repoRoot, path)
  if (!source.ok) return refused(`--at ${path}:${line}: ${source.errorCode}: ${source.message}`)
  if (LEXICAL_SPAN_LIVENESS.liveLines(path, source.lines.join('\n'))[line - 1] !== true)
    return refused(
      `--at ${path}:${line} is a comment, blank or prose line, not executable source: cite the line that enforces the guard`,
    )
  return { kind: 'live', anchor: read.packet }
}

/** Run-scoped (one per `SwarmBoard`, which feeds it every appended event and clears it on dispose). */
export class BoardLeadLifecycle {
  private readonly leads = new Map<number, BoardLeadRow>()
  private readonly confirmations: ConfirmedEvent[] = []
  /** `<worker>:<round>` of every round whose proof the kernel judged and left open. */
  private readonly rejectedRounds = new Set<string>()
  private readonly count: (name: string) => void
  /** The unrouted lead `attachRoute` is posting the routed form of: that post is born in its place. */
  private attaching: { readonly row: BoardLeadRow; readonly state: LiveLeadState } | null = null
  private proverCancelListener: ProverCancelListener | null = null
  /** Cancellations of the step in progress, delivered once its state is final ({@link notifyCancelled}). */
  private cancelled: LeadProverCancellation[] = []

  constructor(count: (name: string) => void) {
    this.count = count
  }

  /** Fold one appended board event: a lead opens, a confirmation settles, a stopped worker's claims reopen. */
  observe(e: SwarmBoardEvent): void {
    if (e.kind === 'note' && e.audience === 'lead') {
      const state = this.birthStateOf(e)
      this.leads.set(e.seq, { lead: e, origin: { kind: 'board_lead' }, state })
      if (state.kind === 'open') this.count('board.lead_opened')
      for (const c of this.confirmations) this.settle(c)
    } else if (e.kind === 'confirmed') {
      this.confirmations.push(e)
      this.settle(e)
    } else if (e.kind === 'lifecycle' && e.phase === 'stopped')
      this.releaseWorkerClaims(e.workerId, e.seq, e.cause)
    this.notifyCancelled()
  }

  /**
   * Bind the single Prover cancellation listener (replaces any earlier one): called synchronously, once per lead, when a
   * lead closes with its Prover queued or running.
   */
  onProverCancelled(listener: ProverCancelListener): void {
    this.proverCancelListener = listener
  }

  /** The open leads waiting for a host Prover, board order (never a wire-fact lead). */
  proverQueue(): readonly ProvableLeadRow[] {
    return this.rows()
      .filter(isProvable)
      .filter(r => r.state.kind === 'open' && isWaiting(r.state.prover))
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

  /**
   * Lead `seq` is the host's own report of a wire anomaly: source reading alone never retires it, and it leaves the
   * Prover queue for good.
   */
  bindWireFact(seq: number, anomaly: WireAnomalyKind): void {
    const row = this.leads.get(seq)
    if (row === undefined) return leadMissingFromBoard(seq)
    const { state } = row
    const unqueued: BoardLeadState =
      isLive(state) && isWaiting(state.prover) ? { ...state, prover: 'none' } : state
    this.leads.set(seq, { ...row, origin: { kind: 'wire_fact', anomaly }, state: unqueued })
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
      // A given-back claim shows on no board line, so only a snapshot delivers it.
      const readAsPost = state.openRevision === lead.seq && lead.seq <= read
      return readAsPost ? [] : [lead]
    })
    return { openLeadCount: rows.length, opened }
  }

  /** Claim a queued lead for the Prover the host is starting on it; a wire-fact lead here is a host bug and throws. */
  claimForSpawn(
    workerId: string,
    seq: number,
    host: Pick<BoardLeadHost, 'readWire'>,
  ): LeadClaimResult {
    const row = this.leads.get(seq)
    if (row !== undefined) proverLeadIsNoWireFact(row)
    const claim = this.claim(seq, workerId, host)
    if (claim.kind === 'refused' || claim.row.state.kind !== 'claimed') return claim
    const { state } = claim.row
    return {
      ...claim,
      row: this.move(claim.row, { ...state, prover: takenSlot(state.prover) }),
    }
  }

  /** Take an open lead (its holder's re-claim is a no-op that keeps the first claim's wire cursor). */
  claim(seq: number, workerId: string, host: Pick<BoardLeadHost, 'readWire'>): LeadClaimResult {
    const row = this.leads.get(seq)
    if (row === undefined) return this.notALead(seq)
    const { state } = row
    switch (state.kind) {
      case 'open':
        break
      case 'claimed':
        if (state.workerId === workerId) break
        this.count('board.lead_claim_contended')
        return refused(`#${seq} is ${leadStateLabel(state)}`)
      case 'acquitted':
      case 'routed':
      case 'settled_confirmed':
        return refused(`#${seq} is already settled: ${leadStateLabel(state)}`)
      default:
        return assertNever(state, 'BoardLeadState')
    }
    const { rows, cursor } = host.readWire(0)
    const wire = rowsOnRoute(rows, row.lead)
    if (state.kind === 'claimed') return { kind: 'claimed', row, wire }
    const claimed = this.move(row, {
      kind: 'claimed',
      workerId,
      wireCursor: cursor,
      prover: state.prover,
    })
    this.count('board.lead_claimed')
    return { kind: 'claimed', row: claimed, wire }
  }

  /** Rule out a lead its caller holds; a refused offer leaves the claim as it was. */
  acquit(
    seq: number,
    workerId: string,
    offer: AcquittalOffer,
    sources: Pick<SourceRouteSink, 'readAnchor'>,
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
    const checked =
      offer.kind === 'source'
        ? this.sourceBasisOf(row, offer, sources, host)
        : this.wireBasisOf(lead, workerId, state.wireCursor, offer, host)
    if (checked.kind === 'refused') {
      this.count(`board.${offer.kind}_acquit_refused`)
      return checked
    }
    const { basis } = checked
    this.close(row, { kind: 'acquitted', workerId, basis: basis.kind }, workerId)
    const scope = 'board_local'
    const acquittal: LeadAcquittal = { seq, workerId, route, oracle, basis, scope }
    this.count(`board.lead_acquitted_${basis.kind}`)
    host.recordAcquittal(acquittal)
    this.notifyCancelled()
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
    if (this.leads.get(seq)?.state.kind !== 'routed') this.foldInto(row, state, routed, workerId)
    this.notifyCancelled()
    return { kind: 'attached', routed: this.leads.get(routedSeq) ?? routed }
  }

  clear(): void {
    this.leads.clear()
    this.confirmations.length = 0
    this.rejectedRounds.clear()
    this.proverCancelListener = null
    this.cancelled = []
  }

  /** A posted lead opens queued for its Prover; the routed form of an attached one takes that lead's state over. */
  private birthStateOf({ seq }: BoardLeadEvent): BoardLeadState {
    const from = this.attaching
    if (from === null) return open(seq, 'queued')
    this.attaching = null
    this.move(from.row, { kind: 'routed', routedSeq: seq })
    return from.state.kind === 'claimed' ? from.state : open(seq, from.state.prover)
  }

  /** Close an unrouted lead on an earlier identical routed one, which takes the claim over when it is open itself. */
  private foldInto(
    row: BoardLeadRow,
    state: LiveLeadState,
    routed: BoardLeadRow,
    workerId: string,
  ): void {
    const closed = { kind: 'routed', routedSeq: routed.lead.seq } as const
    if (state.kind !== 'claimed' || routed.state.kind !== 'open')
      return this.close(row, closed, workerId)
    this.move(row, closed)
    // Each lead keeps its own slot, unless this one's Prover came along with the claim.
    const prover = isHeld(state.prover) ? state.prover : routed.state.prover
    this.move(routed, { ...state, prover })
  }

  private sourceBasisOf(
    row: BoardLeadRow,
    offer: Extract<AcquittalOffer, { readonly kind: 'source' }>,
    sources: Pick<SourceRouteSink, 'readAnchor'>,
    host: BoardLeadHost,
  ) {
    const onWire = 'send the probe with kovo-run, then acquit with --basis wire --round r<N>'
    const repoRoot = host.repoRoot()
    if (repoRoot === null) return refused(`this run has no source checkout: ${onWire}`)
    const anomalies = this.standingAnomalies(row)
    if (anomalies.length > 0)
      return refused(
        `the wire already answered anomalously on ${row.lead.route} (lead ${anomalies.map(s => `#${s}`).join(' ')}), ` +
          `so source reading cannot rule it out: ${onWire}`,
      )
    const live = liveAnchorOf(repoRoot, sources, offer.at)
    if (live.kind === 'refused') return live
    const basis = { kind: 'source', anchor: live.anchor, steelman: offer.text } as const
    return { kind: 'checked', basis } as const
  }

  private wireBasisOf(
    at: LeadRoute,
    workerId: string,
    wireCursor: number,
    offer: Extract<AcquittalOffer, { readonly kind: 'wire' }>,
    host: BoardLeadHost,
  ) {
    const { roundId, text: summary } = offer
    if (at.route === null)
      return refused(
        'the lead names no route, so no exchange can be matched to it: attach its route first ' +
          "(kovo-board attach <lead#> --route 'METHOD /path')",
      )
    if (this.rejectedRounds.has(`${workerId}:${roundId}`))
      return refused(
        `the kernel judged the proof on round ${roundId} and left its claim open, so that round rules nothing out: ` +
          'send a negative control with kovo-run and cite its [r<N>]',
      )
    const exchanges = rowsOnRoute(host.readWire(wireCursor).rows, at).filter(
      r => r.workerId === workerId && r.roundId === roundId,
    )
    if (exchanges.length === 0)
      return refused(
        `the host recorded no exchange of your explore round ${roundId} on ${at.route} since you claimed the lead: ` +
          'send the probe with kovo-run and cite its [r<N>]',
      )
    if (!exchanges.some(r => r.answer.kind === 'decided')) {
      const drawn = exchanges.map(({ persona, answer: a }) =>
        a.kind === 'undecided' ? `${persona} ${a.status} ${a.why}` : `${persona} ${a.status}`,
      )
      return refused(
        `the target decided nothing on ${at.route} in round ${roundId} (${[...new Set(drawn)].join(', ')}), so that ` +
          'round rules nothing out: send the probe again with kovo-run and cite the [r<N>] it answers',
      )
    }
    return { kind: 'checked', basis: { kind: 'wire', roundId, exchanges, summary } } as const
  }

  /**
   * The host wire-fact leads no wire round has ruled out on the lead's route (the lead itself when it is one). A browser
   * `unexplored_template` is a coverage fact, so it stands only against its own lead.
   */
  private standingAnomalies(row: BoardLeadRow): number[] {
    return this.rows().flatMap(r => {
      if (r.origin.kind !== 'wire_fact' || r.state.kind === 'acquitted') return []
      if (r.lead.seq === row.lead.seq) return [r.lead.seq]
      const differential = r.origin.anomaly !== 'unexplored_template'
      return differential && routesMeet(r.lead, row.lead) ? [r.lead.seq] : []
    })
  }

  private settle(c: ConfirmedEvent): void {
    for (const row of this.rows()) {
      if (row.state.kind === 'settled_confirmed' || !confirmationSettlesLead(row.lead, c)) continue
      const { receiptId, oracle } = c
      this.close(row, { kind: 'settled_confirmed', receiptId, oracle }, c.workerId)
      this.count('board.lead_settled_confirmed')
    }
  }

  private releaseWorkerClaims(workerId: string, revision: number, cause: WorkerStopCause): void {
    for (const row of this.rows()) {
      if (row.state.kind !== 'claimed' || row.state.workerId !== workerId) continue
      const prover = releasedSlot(row.state.prover, cause)
      if (isHeld(row.state.prover) && isWaiting(prover))
        this.count('board.prover_requeued_after_infra')
      this.move(row, open(revision, prover))
      this.count('board.lead_claim_released')
    }
  }

  /** Settle a lead; a Prover it still had waiting or running is cancelled when the step ends. */
  private close(row: BoardLeadRow, closed: ClosedLeadState, closedBy: string): void {
    const { state: prior, lead } = row
    this.move(row, closed)
    if (!isLive(prior) || !(isWaiting(prior.prover) || isHeld(prior.prover))) return
    const fact = { seq: lead.seq, closedBy, reason: leadStateLabel(closed) }
    this.cancelled.push(
      prior.kind === 'claimed' && isHeld(prior.prover)
        ? { ...fact, kind: 'active', workerId: prior.workerId }
        : { ...fact, kind: 'queued' },
    )
  }

  /** Deliver the step's cancellations; the listener may re-enter the board, whose state is already final. */
  private notifyCancelled(): void {
    const cancelled = this.cancelled
    this.cancelled = []
    for (const c of cancelled) this.proverCancelListener?.(c)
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

/** What moves a held unrouted lead on (`''`: the lead names its route). */
export const unroutedLeadHint = ({ seq, route }: Pick<BoardLeadEvent, 'seq' | 'route'>): string =>
  route === null
    ? `#${seq} names no route yet: read which request reaches that code, then ` +
      `kovo-board attach ${seq} --route 'METHOD /path'.`
    : ''

/** The proof flag of a lead that names an oracle (`''`: it names none, so the host picks one from the wire). */
const leadOracleHint = ({ oracle }: Pick<BoardLeadEvent, 'oracle'>): string =>
  oracle
    ? `It names oracle ${oracle}: \`kovo-run --oracle ${oracle} --dry-run\` prints that oracle's contract (0 requests); ` +
      `run your proof script with \`kovo-run --oracle ${oracle}\`.`
    : ''

/** The line closing a prover's brief: its claim, and that every other session-authored lead has a prover of its own. */
export const heldLeadLine = (lead: Pick<BoardLeadEvent, 'seq' | 'route' | 'oracle'>): string =>
  [
    `[board] You hold the claim on lead #${lead.seq}.`,
    unroutedLeadHint(lead),
    'It is your one lead: the host starts another prover on every other open lead except [wire_fact] ones. A claim you ' +
      'still hold when you stop reopens the lead for the Root.',
    leadOracleHint(lead),
  ]
    .filter(Boolean)
    .join(' ')
