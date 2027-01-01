/**
 * Universal Root Agent orchestration port (C47-MWPI W0-S5): the Turn-0 Root's control-tool semantics over the run's
 * ONE `SwarmBoard`, consumed by the Root session of the worker loop (`worker-loop.ts` via `root-session.ts`, W1-S4).
 * Host-owned facts only; the Root (an LLM) owns every decision about what to spawn, message, or finish.
 *
 *   - `spawn_worker({ area, brief, duty, lead?, fork_from?, attempt? })` (optional: the Root spawns only on its own
 *     judgment): a Source Auditor (reads and posts leads) or a prover (`worker-mode.ts`) on a canonical path-prefix area
 *     (`root-spawn-focus.ts`); running workers' areas may overlap. The host starts no worker on a lead. A prover on an
 *     auditor's lead opens on a copy of that auditor's context (`worker-context-fork.ts`).
 *     The two are admitted apart (`liveSlots`): auditors by `resolveMaxConcurrentAuditors`, provers by money and memory.
 *     When provers hold every slot (`max_children === 0` included: the tool stays in the run-constant schema)
 *     or a pass@k attempt group has no free slot, the call is refused with ONE raw `[host facts]` line, never an error.
 *   - Board leads are raw `kovo-board lead` notes (`boardLeadRows`): `board_leads` on the footer and the `open_lead`
 *     rows (each one's board-bounded text, route and oracle) of a `[worker events]` push.
 *     `max_children` is live (Harness Law #2): the opening topology, re-sized at every turn and spawn by the run's
 *     realized USD per agent-second once the burn meter is warm (`resolveBurnBoundMaxSubWorkers`), so an expensive
 *     model funds fewer, deeper workers and a cheap one widens up to the host-memory agent ceiling, read from the
 *     host's free memory at that moment: with no container slot free, no worker starts.
 *   - `message_worker({ workerId, message })`: a targeted board note the
 *     recipient reads through `SwarmBoard.readScopedDeltaFor` (O(N) delivery, never a full-board fan-out).
 *   - `stop_worker({ workerId, reason })`: aborts that ONE child's own signal (`SwarmWorkerPool.stop`); siblings and
 *     the run signal are untouched, and the child's report is pushed to the Root once it settles.
 *   - `finish_scan({ disposition, summary })` (C87 M2): accepted on the first valid call. The holds are structural
 *     (`FCJ-DISPATCH-3`): while runway remains, sub-workers still running (the live `active_children=N`) or settled
 *     reports not delivered yet (`uncollected_reports`) return one raw `[host facts]` line at once, and the session
 *     parks until a worker has something for the Root (`takeYield`), so re-issuing it never busy-polls. A tool result
 *     the model has not read yet (`noteToolResult`) holds it too and is
 *     never parked on; `acknowledgeDeliveries` clears it once a turn was served with it
 *     in context, so a checkpoint reset in between keeps the hold. A spent budget or window
 *     accepts at once (the host drains any sub-worker). No reflection, tier-0, runway or label gate: a `verified`
 *     with no host confirmation is reported `inconclusive` (`reportedFinishOf`), recorded with the receipt-derived
 *     `hostVerified` and every raw list (unclipped) in
 *     `/kovo-shared/finish-facts.json` (`root-finish-telemetry.ts`) once the run plane is bound (`bindSharedPlane`).
 *   - `hostFacts()`: the raw per-turn `[host progress]` footer (`renderRootFooter`), appended to the Root's turn
 *     (never a prefix rewrite). `open_leads` counts the board's `open` leads (`BoardLeadLifecycle`: neither claimed
 *     nor settled); a Root with no sub-worker claims and settles them itself.
 *   - `narrationOnly()`: a tool-less Root turn is NEVER terminal: it yields one `[host notice]` fact line to append.
 */
import {
  resolveBurnBoundMaxSubWorkers,
  resolveMaxConcurrentAuditors,
  resolveMaxSubWorkers,
  resolveSwarmAgentHostCeiling,
  type HostMemoryHeadroom,
  type LiveMaxSubWorkers,
  type ResolvedMaxSubWorkers,
} from '../../core/budgets/run-safety-budgets-workload.ts'
import type { KovoEngineConfig, TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import { keepOne } from '../../interlock/memory.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import type { LeadPacketReader } from './anchor-packet-attach.ts'
import { coordinatorWindowSec, renderNarrationOnlyNotice } from './coordinator-prompts.ts'
import { unvisitedSourceDirsOf } from './live-source-dirs.ts'
import type { LeadWireRead } from './board-lead-lifecycle.ts'
import {
  boardLeadRows,
  isDisposition,
  renderRootFooter,
  reportedFinishOf,
  rootFooterSegments,
  splitTotal,
  writeFinishFacts,
  type FinishFacts,
  type RejectClassCount,
  type RootFooterFacts,
  type RootFooterSegment,
} from './root-finish-telemetry.ts'
import { rootOpenWorkOf, type RootOpenWork } from './root-open-work-lines.ts'
import { namedOpenRowsOf, openActedWritesOf } from './unproved-operations.ts'
import {
  rootFooterFactsOf,
  rootFrontierOf,
  type RootFrontier,
  type RootSurface,
  type RootSurfaceHost,
} from './root-surface-facts.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  nonEmpty,
  ROOT_TERMINAL_DISPOSITIONS,
  rootToolArgs,
  SPAWN_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
  type RootToolArgs,
} from './coordinator-tool-surface.ts'
import type { LoopStepResult } from '../../observability/loop-call-facts.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import { finishScanDrained } from './swarm-contracts.ts'
import {
  canonicalLeaseArea,
  UNANCHORED_LEAD,
  type AttemptLease,
  type SwarmBoard,
  type SwarmBoardEvent,
} from './swarm-board.ts'
import {
  focusedWorkerBrief,
  forkedProverBrief,
  parseSpawnFocus,
  spawnFocusFacts,
  type SpawnFocus,
} from './root-spawn-focus.ts'
import { readLedgerRows } from './source-leads.ts'
import type { SwarmLlmToolCall } from './swarm-llm-types.ts'
import { AgentBurnMeter } from './root-burn-meter.ts'
import type { PendingWorkerEventBatch, RootWorkerEventsPort } from './root-worker-events.ts'
import {
  auditorSlotFacts,
  liveWorkerSlotsOf,
  maxChildrenOf,
  type LiveWorkerSlots,
} from './root-worker-slots.ts'
import { On, Root, rootMachine, unreadIn } from './root-session-machine.ts'
import { RouteCoverageSpill } from './route-coverage-spill.ts'
import type { RootWorkerSpec } from './root-worker-spec.ts'
import { ContextSnapshots, forksProver, type ActiveForks } from './worker-context-fork.ts'
import { workerSourceOf, type SubWorkerDuty } from './worker-mode.ts'
import { forkBranchFactor, type SettleableLead } from './worker-prefix-fork.ts'

// ---- Root orchestration port ----

export type { FollowedLead, RootWorkerSpec, WorkerStart } from './root-worker-spec.ts'

/** Host capabilities behind the Root's control tools (bound by `coordinator-engine.ts` over the worker pool). */
export interface RootOrchestrationHost extends RootSurfaceHost {
  /** Start one sub-worker session; a throw releases its attempt slot and propagates (never swallowed). */
  launch(spec: RootWorkerSpec): void
  isRunning(workerId: string): boolean
  /** Abort one running sub-worker's own signal (`stop_requested`), or report why it cannot be stopped. */
  stopWorker(workerId: string, reason: string): RootStopWorkerOutcome
  /** Reject codes more than one settled non-dry-run prove ended on, most frequent first (`ProveRejectTally`). */
  repeatedRejectClasses(): readonly RejectClassCount[]
}

export type { OracleClassSplit } from './root-finish-telemetry.ts'

/** One batch of worker events as the Root is pushed it: with what is left to try, named, as of the push. */
export interface RootEventPush extends PendingWorkerEventBatch {
  readonly workers: readonly (PendingWorkerEventBatch['workers'][number] & ActiveForks)[]
  readonly frontier: RootFrontier
  /** Path the Root can read the full coverage at, once the first spill is written. */
  readonly routeCoverageFile: string | null
}

/** The pool's events as the Root's session reads them. */
export interface RootEventsPort extends Omit<RootWorkerEventsPort, 'parkUntilEvent'> {
  peekEvents(): RootEventPush | null
  /** {@link RootWorkerEventsPort.parkUntilEvent} over the run's live prover slots. */
  parkUntilEvent(signal: AbortSignal): Promise<void>
}

/** Sub-worker results a `finish_scan` waits for. */
interface ChildrenInFlight {
  readonly active: number
  readonly uncollected: number
}

/** `stopWorker` result: the abort was raised now, was already raised earlier, or the worker is not running. */
export type RootStopWorkerOutcome = 'stop_requested' | 'already_stopping' | 'not_running'

export interface RootOrchestratorOptions {
  /** The engine config: its `deadlineMs` is re-read on every fact (a live, stall-credited read on the live seam). */
  readonly cfg: Pick<KovoEngineConfig, 'budgetUsd' | 'deadlineMs' | 'concurrencyTopology'>
  /** The run's one board (attempt slots, lifecycle, targeted messages). */
  readonly board: SwarmBoard
  readonly host: RootOrchestrationHost
  /** Board id the Root posts under. */
  readonly rootId: string
  /** Memory the swarm may still take, read live at every topology check: sizes the host agent ceiling. */
  readonly hostMemory: () => HostMemoryHeadroom
  /** The cached source lines of an anchored board lead, attached to the worker spawned on it. */
  readonly leadPacket: LeadPacketReader
  readonly now: () => number
}

/** What a control call answers: its text, and what that says, typed, which only the run timeline reads. */
interface RootAnswer {
  readonly text: string
  readonly decision: LoopStepResult
}
/** Told what a control call decided, before its outcome is returned. */
export type RootDecisionSink = (decision: LoopStepResult) => void

/** A Root control-tool result: text to append as the tool message, or the accepted terminal finish. */
export type RootToolOutcome =
  | { readonly kind: 'output'; readonly text: string }
  | {
      readonly kind: 'finished'
      readonly disposition: TerminalDisposition
      readonly summary: string
    }

/** A narration-only Root turn: always `continue`, with the one fact line to append. */
export interface RootNarrationOutcome {
  readonly kind: 'continue'
  readonly notice: string
}

const answer = (text: string, decision: LoopStepResult): RootAnswer => ({ text, decision })
const refusal = (text: string): RootAnswer => answer(text, { kind: 'refused', reason: text })

/** The Root Agent's control-tool state machine (one per run; holds counters only, no per-worker buffers). */
export class RootOrchestrator {
  private readonly o: RootOrchestratorOptions
  private readonly bootTopology: ResolvedMaxSubWorkers
  private readonly burnMeter: AgentBurnMeter
  private spawned = 0
  private readonly auditorIds = new Set<string>()
  /** The latest context each sub-worker published, for the provers that fork it. */
  readonly contextSnapshots = new ContextSnapshots()
  private readonly session = keepOne(rootMachine, Root.UpToDate())
  /** The worker pool's events (`null` until `bindWorkerEvents`). */
  private events: RootEventsPort | null = null
  /** The run-shared plane `finish-facts.json` is spilled into (`null` until `bindSharedPlane`). */
  private plane: RunSharedPlane | null = null
  /** The `route-coverage.json` writer, bound with the plane. */
  private coverage: RouteCoverageSpill | null = null

  constructor(o: RootOrchestratorOptions) {
    this.o = o
    this.bootTopology = this.topologyNow()
    this.burnMeter = new AgentBurnMeter(o.host, RUN_WORKER_CONCURRENCY_DEFAULTS.burnWarmupAgentSec)
  }

  /** The run is over. */
  dispose(): void {
    this.contextSnapshots.dispose()
  }

  private nextWorkerId(): string {
    this.spawned += 1
    return `w${this.spawned}`
  }

  /**
   * Resolved sub-worker topology at boot (`maxChildren === 0` = solo Root; `spawn_worker` stays offered and refuses).
   * Every spawn re-resolves it (`topologyNow`) from the money and host memory left by then.
   */
  get topology(): ResolvedMaxSubWorkers {
    return this.bootTopology
  }

  /** One agent (the Root or a sub-worker) starts a `$0` provider-outage or fork-checkout wait; the returned call ends it. */
  beginStall(): () => void {
    return this.burnMeter.beginStall()
  }

  /** Accepted terminal disposition (`null` while the scan is still running). */
  get disposition(): TerminalDisposition | null {
    const now = this.session.read()
    return now.kind === 'Finished' ? now.disposition : null
  }

  /** Bind the run-shared plane (known once the Root's workspace opens) every later `finish_scan` spills into. */
  bindSharedPlane(plane: RunSharedPlane): void {
    const { host } = this.o
    this.plane = plane
    this.coverage = new RouteCoverageSpill(
      plane,
      () => host.routeCoverage(),
      name => host.counter(name),
    )
  }

  /** Bind the events of the run's worker pool, before the Root's session starts. */
  bindWorkerEvents(events: RootWorkerEventsPort): void {
    const { host } = this.o
    this.events = {
      peekEvents: () => {
        const batch = events.peekEvents()
        if (batch === null) return null
        const workers = this.contextSnapshots.withActiveForks(batch.workers, this.isRunning)
        const frontier = rootFrontierOf(host.surfaceTally())
        return { ...batch, workers, frontier, routeCoverageFile: this.coverage?.file ?? null }
      },
      eventsShown: () => events.eventsShown(),
      eventsRead: () => events.eventsRead(),
      conversationOpened: () => events.conversationOpened(),
      parkUntilEvent: signal => events.parkUntilEvent(signal, () => this.liveSlots()),
      hasActiveChildren: () => events.hasActiveChildren(),
      hasUncollectedEvents: () => events.hasUncollectedEvents(),
    }
  }

  get workerEvents(): RootEventsPort {
    if (this.events === null) throw new Error('RootOrchestrator: no worker events bound')
    return this.events
  }

  /** The Root has nothing to do until a worker does: its session parks at the next turn boundary. */
  yieldToWorkers(): void {
    this.session.send(On.Yielded())
  }

  /** Whether the last turn yielded (read once, at the turn boundary). */
  takeYield(): boolean {
    const { kind } = this.session.read()
    this.session.send(On.Parked())
    return kind === 'Yielded'
  }

  /** One `bash` result was appended to the Root's current turn: its next turn reads it at once. */
  noteToolResult(): void {
    this.session.send(On.ResultAdded())
  }

  /** Ask for a rewrite of `/kovo-shared/route-coverage.json` in the background (`kovo-board route`). */
  spillRouteCoverage(): void {
    this.boundCoverage()?.request()
  }

  /** The same, settled once every fact recorded so far is on disk (boot, each round fold and `finish_scan`). */
  async flushRouteCoverage(): Promise<void> {
    await this.boundCoverage()?.flush()
  }

  /** The run's last coverage write; later requests write nothing. */
  async closeRouteCoverage(): Promise<void> {
    await this.boundCoverage()?.close()
  }

  /** The bound writer; a call before a run plane exists is counted. */
  private boundCoverage(): RouteCoverageSpill | null {
    if (this.coverage === null) this.o.host.counter('root.route_coverage.plane_unbound')
    return this.coverage
  }

  /**
   * The Root was served a turn with every earlier tool result in context: a `finish_scan` in that turn or later is no
   * longer paired with an unread one.
   */
  acknowledgeDeliveries(): void {
    this.session.send(On.ResultsRead())
  }

  /** Dispatch one Root control-tool call (`bash` and every other tool stay with the caller's tool surface). */
  async dispatch(
    call: SwarmLlmToolCall,
    decided: RootDecisionSink = () => {},
  ): Promise<RootToolOutcome> {
    const output = ({ text, decision }: RootAnswer): RootToolOutcome => {
      decided(decision)
      return { kind: 'output', text }
    }
    const name = call.function.name
    this.o.host.counter(`root.tool.${name}`)
    this.burnMeter.sample()
    const { disposition } = this
    if (disposition !== null)
      return output(
        refusal(`[host facts] finish_scan already accepted (disposition=${disposition})`),
      )
    const args = rootToolArgs(call)
    if (typeof args === 'string') return output(refusal(args))
    switch (name) {
      case SPAWN_WORKER_PI_TOOL.name:
        return output(this.spawn(args, call.id))
      case MESSAGE_WORKER_PI_TOOL.name:
        return output(this.message(args))
      case STOP_WORKER_PI_TOOL.name:
        return output(this.stopWorker(args))
      case FINISH_SCAN_PI_TOOL.name:
        return this.finishScan(args, output, decided)
      default:
        return output(
          refusal(
            `unknown tool '${name}' (root tools: ${COORDINATOR_SWARM_TOOLS.map(t => t.name).join(', ')})`,
          ),
        )
    }
  }

  /** Raw sub-worker, prove and coverage facts the Root's `[host progress]` line carries every turn (never a gate). */
  hostFacts(): string {
    return renderRootFooter(this.liveFooterFacts())
  }

  /** {@link hostFacts} by segment: what the per-turn footer delta compares. */
  footerSegments(): readonly RootFooterSegment[] {
    return rootFooterSegments(this.liveFooterFacts())
  }

  /** The open work named under the `[host progress]` line, as of now. */
  openWork(): RootOpenWork {
    const { host } = this.o
    const unvisited = unvisitedSourceDirsOf(host.anchoredDirs(), host.liveSourceDirs())
    return rootOpenWorkOf(host.surfaceTally(), unvisited)
  }

  private liveFooterFacts(): RootFooterFacts {
    this.burnMeter.sample()
    return this.footerFacts(this.o.board.readDeltaSince(0).events)
  }

  /** The run's wire record (before a run plane is bound no round has written a row). */
  private readWire(cursor: number): LeadWireRead {
    const { host } = this.o
    return this.plane === null
      ? { rows: [], cursor }
      : readLedgerRows(this.plane.hostDir, cursor, () =>
          host.counter('board.route_ledger_row_unparsable'),
        )
  }

  /** A tool-less (narration-only) Root turn is never a finish: append the returned notice and keep looping. */
  narrationOnly(): RootNarrationOutcome {
    const { o } = this
    o.host.counter('root.narration_only')
    const { activeProvers, liveMaxProvers } = this.liveSlots()
    const elapsedSec = o.host.elapsedSec()
    const notice = renderNarrationOnlyNotice({
      activeWorkers: o.host.activeChildren(),
      idleSlots: Math.max(0, liveMaxProvers - activeProvers),
      spendUsd: o.host.spendUsd(),
      money: o.host.mainPartMoney(),
      elapsedSec,
      windowSec: coordinatorWindowSec(elapsedSec, o.cfg.deadlineMs ?? null, o.now()),
    })
    return { kind: 'continue', notice }
  }

  /** The Root's live surface as its fact projections read it (`root-surface-facts.ts`). */
  private surface(): RootSurface {
    const { board, host } = this.o
    const slots = this.liveSlots()
    return {
      host,
      board,
      activeAuditors: slots.activeAuditors,
      maxChildren: maxChildrenOf(slots),
      secondsLeft: this.secondsLeft(),
      routeCoverageFile: this.coverage?.file ?? null,
    }
  }

  private footerFacts(events: readonly SwarmBoardEvent[]): RootFooterFacts {
    return rootFooterFactsOf(this.surface(), events)
  }

  private spawn(args: RootToolArgs, toolCallId: string): RootAnswer {
    const { board, host } = this.o
    const brief = nonEmpty(args.brief)
    const rawArea = nonEmpty(args.area)
    if (rawArea === null || brief === null)
      return refusal('spawn_worker: area and brief are required non-empty strings')
    const area = canonicalLeaseArea(rawArea)
    if (area === null)
      return refusal(
        `spawn_worker: area '${rawArea}' is not a repo-relative path prefix or label (empty or '..')`,
      )
    const source = workerSourceOf(host.liveSourceDirs())
    const focus = parseSpawnFocus(args, board, this.o.leadPacket, source)
    if (typeof focus === 'string') return refusal(focus)
    const unforkable = this.contextSnapshots.refusalOf(focus.forkFrom)
    if (unforkable !== null) return refusal(unforkable)
    const slots = this.liveSlots()
    const refused = this.refuseFull(focus.duty, slots)
    if (refused !== null) return refusal(refused)
    const openingWave = this.topologyNow().maxChildren
    const workerId = this.nextWorkerId()
    const lease = this.claimAttempt(workerId, area, focus)
    if (typeof lease === 'string') {
      this.spawned -= 1
      return refusal(lease)
    }
    const poster = focus.lead?.workerId ?? ''
    const parent = focus.forkFrom ?? (this.auditorIds.has(poster) ? poster : null)
    const request = { workerId, area, brief: forkedProverBrief(focus, lease, brief) }
    const opened = this.contextSnapshots.open(focus.duty, parent, request)
    this.launch({
      workerId,
      duty: focus.duty,
      area,
      // An auditor's fork reads this one only after a rollover, which leaves that auditor's reading behind.
      brief: forksProver(opened.context) ? request.brief : focusedWorkerBrief(focus, lease, brief),
      lead: focus.lead ?? UNANCHORED_LEAD,
      start: {
        toolCallId,
        lead: focus.lead && { seq: focus.lead.seq, postedBy: focus.lead.workerId },
      },
      context: opened.context,
    })
    const after = this.liveSlots()
    // A spawn past the opening wave is a realized-burn widening (Harness Law #2): counted so live width is attributable.
    if (focus.duty === 'prover' && slots.activeProvers >= openingWave)
      host.counter('root.spawn.burn_widened')
    const forkRoom =
      focus.attempt === null
        ? ''
        : ` attempt_fork_room=${forkBranchFactor(focus.attempt.k, slots.provers, slots.activeProvers)}`
    if (focus.attempt !== null) host.counter('root.spawn.attempt')
    if (opened.counter !== null) host.counter(opened.counter)
    if (focus.lead !== null) host.counter('root.spawn.lead_followup')
    if (focus.packet !== null) host.counter('root.spawn.anchor_packet_attached')
    return answer(
      `spawned ${workerId} area='${area}'${spawnFocusFacts(focus, lease)}${opened.facts}; ` +
        `active_children=${host.activeChildren()} max_children=${maxChildrenOf(after)}${forkRoom}` +
        auditorSlotFacts(after),
      { kind: 'started', agentId: workerId },
    )
  }

  /** Record the spawn, then start the session; a failed launch records `stopped` and frees its attempt slot. */
  private launch(spec: RootWorkerSpec): void {
    const { board, host } = this.o
    const { workerId, area } = spec
    if (spec.duty === 'auditor') this.auditorIds.add(workerId)
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
    try {
      host.launch(spec)
    } catch (err) {
      board.releaseAttempt(workerId)
      const cause = { kind: 'worker_error', status: 'launch_failed' } as const
      board.recordWorkerLifecycle(workerId, { phase: 'stopped', cause })
      throw err
    }
    host.counter('root.spawn')
  }

  /** The pass@k slot the spawn takes (`null`: no attempt group), else the refusal text. */
  private claimAttempt(
    workerId: string,
    area: string,
    { attempt }: SpawnFocus,
  ): AttemptLease | null | string {
    if (attempt === null) return null
    const { board, host } = this.o
    const { group, k } = attempt
    const claim = board.claimAttempt(workerId, area, attempt)
    if (claim.kind === 'claimed') return claim.lease
    host.counter('root.spawn.refused_attempt')
    const refused = `[host facts] spawn_worker refused: attempt group '${group}'`
    switch (claim.kind) {
      case 'attempt_k_mismatch':
        return `${refused} was declared with k=${claim.k}`
      case 'slots_held':
        return `${refused} has all k=${k} slots running on area '${area}'`
      default:
        return assertNever(claim, 'AttemptClaim')
    }
  }

  private message(args: RootToolArgs): RootAnswer {
    const { board, host, rootId } = this.o
    const workerId = nonEmpty(args.workerId)
    const text = nonEmpty(args.message)
    if (workerId === null || text === null)
      return refusal('message_worker: workerId and message must be non-empty strings')
    if (!host.isRunning(workerId))
      return refusal(
        `[host facts] message_worker refused: ${workerId} is not running (active_children=${host.activeChildren()})`,
      )
    const event = board.postMessage(rootId, workerId, text)
    return answer(
      `queued for ${workerId} as board #${event.seq}: read before its next turn; ` +
        `if it settles without one, its report lists #${event.seq} under undelivered_messages`,
      { kind: 'message_sent', agentId: workerId, seq: event.seq },
    )
  }

  private stopWorker(args: RootToolArgs): RootAnswer {
    const { host } = this.o
    const workerId = nonEmpty(args.workerId)
    const reason = nonEmpty(args.reason)
    if (workerId === null || reason === null)
      return refusal('stop_worker: workerId and reason must be non-empty strings')
    const outcome = host.stopWorker(workerId, reason)
    switch (outcome) {
      case 'stop_requested':
        return answer(
          `stop requested for ${workerId}: its report is pushed to you as [worker events] once it settles`,
          { kind: 'stop_requested', agentId: workerId },
        )
      case 'already_stopping':
        return refusal(
          `[host facts] stop_worker: ${workerId} is already stopping (its report is pushed to you as [worker events])`,
        )
      case 'not_running':
        return refusal(
          `[host facts] stop_worker refused: ${workerId} is not running (active_children=${host.activeChildren()})`,
        )
      default:
        return assertNever(outcome, 'RootStopWorkerOutcome')
    }
  }

  /**
   * Accepted unless runway remains and sub-worker results are undelivered or delivered but still unread;
   * every valid call but an unread-delivery hold (its facts spill on the next call) spills its facts.
   */
  private async finishScan(
    args: RootToolArgs,
    output: (held: RootAnswer) => RootToolOutcome,
    decided: RootDecisionSink,
  ): Promise<RootToolOutcome> {
    const summary = nonEmpty(args.summary)
    if (!isDisposition(args.disposition) || summary === null)
      return output(
        refusal(
          `finish_scan: disposition (${ROOT_TERMINAL_DISPOSITIONS.join(' | ')}) and a non-empty summary are required`,
        ),
      )
    const { host } = this.o
    const disposition = reportedFinishOf(args.disposition, host.confirmed())
    const spent = this.runwaySpent()
    const inFlight = spent ? null : this.childrenInFlight()
    const held = inFlight === null ? null : this.holdOnChildren(inFlight)
    const unread = spent || held !== null ? null : this.unreadResults()
    if (unread !== null) return output(unread)
    await this.spillFinishFacts(disposition, held === null ? 'accepted' : 'held_children_in_flight')
    if (held !== null) return output(held)
    const [active, uncollected] = [host.activeChildren(), host.uncollectedReports()]
    finishScanDrained({ runwaySpent: spent, active, uncollected })
    this.session.send(On.FinishAccepted({ disposition }))
    host.counter(`root.finish.${disposition}`)
    decided({ kind: 'accepted', disposition })
    return { kind: 'finished', disposition, summary }
  }

  /** Write `finish-facts.json` (full lists); counted while no run plane is bound. */
  private async spillFinishFacts(
    disposition: TerminalDisposition,
    status: FinishFacts['status'],
  ): Promise<void> {
    const { host, board } = this.o
    if (this.plane === null) {
      host.counter('root.finish.facts_plane_unbound')
      return
    }
    await this.flushRouteCoverage()
    const events = board.readDeltaSince(0).events
    const footer = this.footerFacts(events)
    writeFinishFacts(this.plane, {
      disposition,
      status,
      hostVerified: splitTotal(footer.confirmed) > 0,
      footer,
      elapsedSec: host.elapsedSec(),
      repeatedRejectClasses: host.repeatedRejectClasses(),
      boardLeads: boardLeadRows(board.leads.rows()),
      refusedWrites: host.refusedWrites(),
      unprovedServedWrites: namedOpenRowsOf(openActedWritesOf(footer.surface.open)),
    })
    host.counter('root.finish.facts_spilled')
  }

  /**
   * The topology a spawn is sized by right now: the lanes the main part's money left affords under the host-memory agent
   * ceiling (never a per-second window clause). Auditors are left out of the census: what one does hold already left the
   * live memory reading, and a slot reserved for one would starve a prover.
   */
  private topologyNow(): ResolvedMaxSubWorkers {
    const { host, hostMemory } = this.o
    const agents = 1 + host.activeChildren() - this.activeAuditors()
    const hostCeiling = resolveSwarmAgentHostCeiling(hostMemory(), {
      containerized: agents,
      containerless: 0,
      unopened: Math.min(host.workerLeases().unopened, agents),
    })
    return this.topologyUnder(hostCeiling)
  }

  private topologyUnder(hostAgentCeiling: number): ResolvedMaxSubWorkers {
    const { cfg, host } = this.o
    const money = host.mainPartMoney()
    const leftUsd = money.kind === 'limited' ? money.leftUsd : undefined
    return resolveMaxSubWorkers(cfg.concurrencyTopology, leftUsd, hostAgentCeiling, {
      RUN_WORKER_CONCURRENCY_DEFAULTS,
      RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
    })
  }

  private readonly isRunning = (workerId: string): boolean => this.o.host.isRunning(workerId)

  private activeAuditors(): number {
    return [...this.auditorIds].filter(this.isRunning).length
  }

  /** The sub-worker slots by duty, re-read from the live money, memory and burn. */
  private liveSlots(): LiveWorkerSlots {
    return liveWorkerSlotsOf({
      activeChildren: this.o.host.activeChildren(),
      activeAuditors: this.activeAuditors(),
      auditorLimit: resolveMaxConcurrentAuditors(),
      provers: this.liveMaxChildren(),
      anyHost: this.topologyUnder(Number.MAX_SAFE_INTEGER),
    })
  }

  /** The refusal of a spawn whose duty has no free slot (`null`: it has one). */
  private refuseFull(duty: SubWorkerDuty, slots: LiveWorkerSlots): string | null {
    switch (duty) {
      case 'auditor':
        if (slots.activeAuditors < slots.maxAuditors) return null
        this.o.host.counter('root.spawn.refused_auditors_full')
        return (
          `[host facts] spawn_worker refused: active_auditors=${slots.activeAuditors} ` +
          `max_auditors=${slots.maxAuditors}`
        )
      case 'prover':
        return slots.activeProvers < slots.liveMaxProvers ? null : this.refuseSpawn(slots)
      default:
        return assertNever(duty, 'SubWorkerDuty')
    }
  }

  /** Live prover ceiling: the topology, re-sized by the realized burn over the live runway. */
  private liveMaxChildren(): LiveMaxSubWorkers {
    const money = this.o.host.mainPartMoney()
    return resolveBurnBoundMaxSubWorkers(this.topologyNow(), this.burnMeter.burn(), {
      budgetLeftUsd: money.kind === 'limited' ? money.leftUsd : null,
      secondsLeft: this.secondsLeft(),
    })
  }

  /** Raw `[host facts]` refusal for a prover past the live bound (counted per bound). */
  private refuseSpawn(slots: LiveWorkerSlots): string {
    const { host } = this.o
    const { bound } = slots.provers
    host.counter('root.spawn.refused_full')
    const topology = this.topologyNow()
    const head =
      `[host facts] spawn_worker refused: active_children=${host.activeChildren()} ` +
      `max_children=${maxChildrenOf(slots)}${auditorSlotFacts(slots)}`
    switch (bound) {
      case 'topology':
        return head
      case 'burn_rate':
        host.counter('root.spawn.refused_burn_rate')
        return `${head} (burn-rate sized: ${this.burnMeter.burnFact()} topology_max_children=${topology.maxChildren})`
      case 'agent_ceiling':
        host.counter('root.spawn.refused_agent_ceiling')
        return `${head} (host agent ceiling: ${this.burnMeter.burnFact()} ceiling_children=${topology.ceilingChildren})`
      default:
        return assertNever(bound, 'LiveSubWorkerBound')
    }
  }

  /** Seconds to the run deadline (`null`: no deadline). */
  private secondsLeft(): number | null {
    const { deadlineMs } = this.o.cfg
    return deadlineMs === undefined
      ? null
      : Math.max(0, Math.round((deadlineMs - this.o.now()) / 1000))
  }

  /** The budget is spent or the deadline passed: `finish_scan` accepts at once. */
  private runwaySpent(): boolean {
    return !this.budgetLeft(this.o.host.spendUsd()) || this.secondsLeft() === 0
  }

  /** Any spend budget is left (always `true` on an unbounded budget). */
  private budgetLeft(spend: number): boolean {
    const budget = this.o.cfg.budgetUsd
    return !(budget > 0) || spend < budget
  }

  /** Tool results no served turn has read yet: one raw fact line, applied by a call in a later turn. */
  private unreadResults(): RootAnswer | null {
    const unread = unreadIn(this.session.read())
    if (unread === 0) return null
    this.o.host.counter('root.finish.held_same_turn_tool_results')
    const reason = `tool calls returned tool_results=${unread} that no earlier turn has read yet`
    return answer(
      `[host facts] finish_scan not applied: ${reason}; a finish_scan in a later turn applies`,
      { kind: 'held_back', reason },
    )
  }

  /** Sub-workers still running (the live `active_children`) or settled reports not yet delivered to the Root. */
  private childrenInFlight(): ChildrenInFlight | null {
    const { host } = this.o
    const [active, uncollected] = [host.activeChildren(), host.uncollectedReports()]
    return active === 0 && uncollected === 0 ? null : { active, uncollected }
  }

  /**
   * Hold a `finish_scan` on the children in flight, at once. With only running workers left to wait for, the session
   * parks (`takeYield`), so a Root that only re-issues `finish_scan` spends one turn per worker event, never one per poll.
   */
  private holdOnChildren({ active, uncollected }: ChildrenInFlight): RootAnswer {
    this.o.host.counter('root.finish.refused_children_in_flight')
    if (uncollected === 0 && unreadIn(this.session.read()) === 0) this.yieldToWorkers()
    const why = 'sub-worker results not delivered yet'
    const counts = `active_children=${active} uncollected_reports=${uncollected}`
    return answer(
      `[host facts] finish_scan not applied: ${why} (${counts}): ` +
        `${this.hostFacts()}\n` +
        '[host facts] each report is pushed to you as [worker events] before a later turn; a finish_scan applies once no sub-worker ' +
        'result is outstanding',
      { kind: 'held_back', reason: `${why} (${counts})` },
    )
  }
}
