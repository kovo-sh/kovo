/**
 * Universal Root Agent orchestration port (C47-MWPI W0-S5): the Turn-0 Root's control-tool semantics over the run's
 * ONE `SwarmBoard`, consumed by the Root session of the worker loop (`worker-loop.ts` via `root-session.ts`, W1-S4).
 * Host-owned facts only; the Root (an LLM) owns every decision about what to spawn, message, or finish.
 *
 *   - `spawn_worker({ area, brief, lead?, attempt? })` (optional: the Root spawns only on its own judgment): a finder
 *     with the full Script API on a canonical path-prefix area (`root-spawn-focus.ts`); running workers' areas may overlap.
 *     When finders hold every sub-worker slot (`max_children === 0` included: the tool stays in the run-constant schema)
 *     or a pass@k attempt group has no free slot, the call is refused with ONE raw `[host facts]` line, never an error.
 *     With provers in the slots it is queued ahead of them instead.
 *   - Provers are the host's alone: `dispatchQueued` (`worker-dispatch-queue.ts`, woken by the engine on every board
 *     event and worker exit) starts one per open board lead in the slots no finder waits for, under the same live ceiling,
 *     burn meter, budget and deadline. An accepted finish, a spent budget or a passed deadline starts nothing more.
 *   - Board leads are raw `kovo-board lead` notes (`boardLeadRows`): `board_leads` on the footer and `openLeads`
 *     (the live open leads: each one's board-bounded text, route and oracle) on every `wait_for_workers` result.
 *     `max_children` is live (Harness Law #2): the opening topology, re-sized at every turn and spawn by the run's
 *     realized USD per agent-second once the burn meter is warm (`resolveBurnBoundMaxSubWorkers`), so an expensive
 *     model funds fewer, deeper workers and a cheap one widens up to the host-memory agent ceiling. Only agents with a
 *     container of their own take host memory: full slots hold back a prover, never a finder on the shared pool.
 *   - `wait_for_workers` / `message_worker`: the Coordinator's wire names; a message is a targeted board note the
 *     recipient reads through `SwarmBoard.readScopedDeltaFor` (O(N) delivery, never a full-board fan-out).
 *   - `stop_worker({ workerId, reason })`: aborts that ONE child's own signal (`SwarmWorkerPool.stop`); siblings and
 *     the run signal are untouched, and the child's report reaches the Root through `wait_for_workers` once it settles.
 *   - `finish_scan({ disposition, summary })` (C87 M2): accepted on the first valid call. The holds are structural
 *     (`FCJ-DISPATCH-3`): while runway remains, sub-workers still running (the live `active_children=N`) or settled
 *     reports not delivered yet (`uncollected_reports`) return one raw `[host facts]` line plus the next
 *     `wait_for_workers` delivery (the held call joins the workers, so re-issuing it never busy-polls), and so
 *     does a `finish_scan` paired with a `wait_for_workers` that delivered new reports / open leads, or with any
 *     non-control tool result (`noteToolResult`), earlier in the SAME Root turn (the model has not read them yet; `acknowledgeDeliveries` clears it once a turn was served with them
 *     in context, so a checkpoint reset in between keeps the hold); a spent budget or window
 *     accepts at once (the host drains any sub-worker). No reflection, tier-0, runway or label gate: the disposition
 *     is the model's advisory
 *     label, recorded with the receipt-derived `hostVerified` and every raw list (unclipped) in
 *     `/kovo-shared/finish-facts.json` (`root-finish-telemetry.ts`) once the run plane is bound (`bindSharedPlane`).
 *   - `hostFacts()`: the raw per-turn `[host progress]` footer (`renderRootFooter`), appended to the Root's turn
 *     (never a prefix rewrite). `open_leads` counts the board's `open` leads (`BoardLeadLifecycle`: neither claimed
 *     nor settled), `queued_provers` the ones still waiting for their prover; a Root with no sub-worker claims and
 *     settles them itself.
 *   - `narrationOnly()`: a tool-less Root turn is NEVER terminal: it yields one `[host notice]` fact line to append.
 */
import {
  resolveBurnBoundMaxSubWorkers,
  resolveMaxSubWorkers,
  resolveSwarmAgentHostCeiling,
  type HostMemoryHeadroom,
  type LiveMaxSubWorkers,
  type ResolvedMaxSubWorkers,
} from '../../core/budgets/run-safety-budgets-workload.ts'
import type { KovoEngineConfig, TerminalDisposition } from '../../core/ports/kovo-scan-runtime.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import type { LeadPacketReader } from './anchor-packet-attach.ts'
import { coordinatorWindowSec, renderNarrationOnlyNotice } from './coordinator-prompts.ts'
import type { LeadProverCancellation, LeadWireRead } from './board-lead-lifecycle.ts'
import {
  boardLeadRows,
  isDisposition,
  renderRootFooter,
  rootFooterSegments,
  splitTotal,
  writeFinishFacts,
  writeRouteCoverage,
  type FinishFacts,
  type RejectClassCount,
  type RootFooterFacts,
  type RootFooterSegment,
} from './root-finish-telemetry.ts'
import {
  rootFooterFactsOf,
  rootHostSummaryOf,
  type RootHostSummary,
  type RootSurface,
  type RootSurfaceHost,
} from './root-surface-facts.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  ROOT_TERMINAL_DISPOSITIONS,
  SPAWN_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
} from './coordinator-tool-surface.ts'
import type { LoopStepResult } from '../../observability/loop-call-facts.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import { finishScanDrained, observeProverStarvation } from './swarm-contracts.ts'
import {
  canonicalLeaseArea,
  UNANCHORED_LEAD,
  type AttemptLease,
  type LeadAnchor,
  type SwarmBoard,
  type SwarmBoardEvent,
} from './swarm-board.ts'
import {
  focusedWorkerBrief,
  parseSpawnFocus,
  spawnFocusFacts,
  type SpawnFocus,
} from './root-spawn-focus.ts'
import { readLedgerRows } from './source-leads.ts'
import type { SwarmLlmToolCall } from './swarm-llm-types.ts'
import { AgentBurnMeter } from './root-burn-meter.ts'
import { WorkerDispatchQueue } from './worker-dispatch-queue.ts'
import { forkBranchFactor } from './worker-prefix-fork.ts'
import type { WorkerMode } from './worker-mode.ts'

// ---- Root orchestration port ----

/** The board lead a sub-worker follows, and the session that posted it. */
export interface FollowedLead {
  readonly seq: number
  readonly postedBy: string
}

/** Who started a sub-worker, and on what. */
export type WorkerStart =
  | {
      readonly by: 'root'
      /** The Root's `spawn_worker` call. */
      readonly toolCallId: string
      readonly lead: FollowedLead | null
    }
  | { readonly by: 'kovo'; readonly lead: FollowedLead }

/** One sub-worker the Root launched (every one runs the full Script API). */
export interface RootWorkerSpec {
  readonly workerId: string
  /** Canonical area (scopes the board leads and lifecycle it reads). */
  readonly area: string
  readonly mode: WorkerMode
  readonly brief: string
  /** The exact operation of the board lead it follows (`UNANCHORED_LEAD`: none named). */
  readonly lead: LeadAnchor
  readonly start: WorkerStart
}

/** Host capabilities behind the Root's control tools (bound by `coordinator-engine.ts` over the worker pool). */
export interface RootOrchestrationHost extends RootSurfaceHost {
  /** Start one sub-worker session; a throw releases its attempt slot and propagates (never swallowed). */
  launch(spec: RootWorkerSpec): void
  isRunning(workerId: string): boolean
  /** Abort one running sub-worker's own signal (`stop_requested`), or report why it cannot be stopped. */
  stopWorker(workerId: string, reason: string): RootStopWorkerOutcome
  /**
   * Next worker report / board event or a bounded host heartbeat, rendered as raw JSON facts; `hostSummary` is read
   * once the wait wakes.
   */
  waitForWorkers(
    waitSec: number | undefined,
    hostSummary: () => RootHostSummary,
  ): Promise<RootWaitDelivery>
  /** Reject codes more than one settled non-dry-run prove ended on, most frequent first (`ProveRejectTally`). */
  repeatedRejectClasses(): readonly RejectClassCount[]
}

export type { OracleClassSplit } from './root-finish-telemetry.ts'

/** One `wait_for_workers` result: its raw JSON facts text and the new results it delivered into the Root's turn. */
export interface RootWaitDelivery {
  readonly text: string
  /** Settled sub-worker reports this wait delivered (`reports`). */
  readonly reports: number
  /** Open board leads posted or given back since the previous wait (`openLeads`). */
  readonly openLeads: number
}

/** New `wait_for_workers` deliveries and non-control tool results that no served Root turn has read yet. */
interface UnreadDelivery {
  readonly reports: number
  readonly openLeads: number
  readonly toolResults: number
}

/** Sub-worker results a `finish_scan` waits for. */
interface ChildrenInFlight {
  readonly active: number
  readonly uncollected: number
}

const NOTHING_UNREAD: UnreadDelivery = { reports: 0, openLeads: 0, toolResults: 0 }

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
  /** Memory the swarm may still take at boot: sizes the host agent ceiling. */
  readonly hostMemory: HostMemoryHeadroom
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

type ToolArgs = Readonly<Record<string, unknown>>

const answer = (text: string, decision: LoopStepResult): RootAnswer => ({ text, decision })
const refusal = (text: string): RootAnswer => answer(text, { kind: 'refused', reason: text })

/** Raw call arguments as an object (blank = zero-parameter call); a string is the usage error text. */
function rootToolArgs(call: SwarmLlmToolCall): ToolArgs | string {
  const { name, arguments: raw } = call.function
  if (raw.trim() === '') return {}
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch (err) {
    return `${name}: arguments are not valid JSON (${err instanceof Error ? err.message : String(err)})`
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return `${name}: arguments must be a JSON object`
  return Object.fromEntries(Object.entries(value))
}

const nonEmpty = (v: unknown): string | null =>
  typeof v === 'string' && v.trim() !== '' ? v.trim() : null

/** The Root Agent's control-tool state machine (one per run; holds counters only, no per-worker buffers). */
export class RootOrchestrator {
  private readonly o: RootOrchestratorOptions
  private readonly bootTopology: ResolvedMaxSubWorkers
  private readonly burnMeter: AgentBurnMeter
  /** Every sub-worker start of the run: the Root's finders, then the host's provers. */
  private readonly queue: WorkerDispatchQueue
  private spawned = 0
  /** Open leads waited with no prover running at the previous dispatch. */
  private proverStarved = false
  private finished: TerminalDisposition | null = null
  /** Results appended since the last served turn that read them (`acknowledgeDeliveries`). */
  private unread: UnreadDelivery = NOTHING_UNREAD
  /** The run-shared plane `finish-facts.json` is spilled into (`null` until `bindSharedPlane`). */
  private plane: RunSharedPlane | null = null
  /** Path of the latest `route-coverage.json` spill (`null` until the first one). */
  private routeCoverageFile: string | null = null

  constructor(o: RootOrchestratorOptions) {
    this.o = o
    this.bootTopology = this.topologyFor('finder')
    this.burnMeter = new AgentBurnMeter(o.host, RUN_WORKER_CONCURRENCY_DEFAULTS.burnWarmupAgentSec)
    this.queue = new WorkerDispatchQueue({
      board: o.board,
      host: o.host,
      leadPacket: o.leadPacket,
      readWire: cursor => this.readWire(cursor),
      nextWorkerId: () => this.nextWorkerId(),
      liveMaxChildren: mode => this.liveMaxChildren(mode),
      admitting: () => this.admitting(),
    })
  }

  /** Start queued finders, then one prover per open lead, in the slots free right now. */
  dispatchQueued(): void {
    this.burnMeter.sample()
    this.queue.drain()
    if (!this.admitting()) return
    const { prover: provers, finder: finders } = this.o.host.activeModes()
    const { queuedProvers } = this.queue
    const now = { queuedProvers, provers, finders }
    this.proverStarved = observeProverStarvation(this.proverStarved, now)
  }

  /** The run still starts queued work. */
  private admitting(): boolean {
    return this.finished === null && !this.runwaySpent()
  }

  /** A lead closed with its prover queued or running. */
  cancelProver(cancelled: LeadProverCancellation): void {
    this.queue.cancelProver(cancelled)
  }

  private nextWorkerId(): string {
    this.spawned += 1
    return `w${this.spawned}`
  }

  /**
   * Resolved sub-worker topology at boot (`maxChildren === 0` = solo Root; `spawn_worker` stays offered and refuses).
   * Every spawn re-resolves it (`topologyFor`): containerless finders free the host-memory slots it assumed.
   */
  get topology(): ResolvedMaxSubWorkers {
    return this.bootTopology
  }

  /** Accepted terminal disposition (`null` while the scan is still running). */
  get disposition(): TerminalDisposition | null {
    return this.finished
  }

  /** Bind the run-shared plane (known once the Root's workspace opens) every later `finish_scan` spills into. */
  bindSharedPlane(plane: RunSharedPlane): void {
    this.plane = plane
  }

  /** One non-control tool result (`bash`) was appended to the Root's current turn: unread until its next turn. */
  noteToolResult(): void {
    this.unread = { ...this.unread, toolResults: this.unread.toolResults + 1 }
  }

  /** (Re)write `/kovo-shared/route-coverage.json` (each round fold and `finish_scan`); counted while unbound. */
  spillRouteCoverage(): void {
    if (this.plane === null) return this.o.host.counter('root.route_coverage.plane_unbound')
    this.routeCoverageFile = writeRouteCoverage(this.plane, this.o.host.routeCoverage())
  }

  /**
   * The Root was served a turn with every earlier tool result (each `wait_for_workers` delivery included) in context:
   * a `finish_scan` in that turn or later is no longer paired with an unread delivery.
   */
  acknowledgeDeliveries(): void {
    this.unread = NOTHING_UNREAD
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
    if (this.finished !== null)
      return output(
        refusal(`[host facts] finish_scan already accepted (disposition=${this.finished})`),
      )
    const args = rootToolArgs(call)
    if (typeof args === 'string') return output(refusal(args))
    switch (name) {
      case SPAWN_WORKER_PI_TOOL.name:
        return output(this.spawn(args, call.id))
      case WAIT_FOR_WORKERS_PI_TOOL.name:
        return output(await this.wait(args))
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
    const active = o.host.activeChildren()
    const elapsedSec = o.host.elapsedSec()
    const notice = renderNarrationOnlyNotice({
      activeWorkers: active,
      activeModes: o.host.activeModes(),
      queuedProvers: this.queue.queuedProvers,
      idleSlots: Math.max(0, this.liveMaxChildren('finder').maxChildren - this.queue.finderLoad()),
      spendUsd: o.host.spendUsd(),
      budgetUsd: o.cfg.budgetUsd,
      elapsedSec,
      windowSec: coordinatorWindowSec(elapsedSec, o.cfg.deadlineMs ?? null, o.now()),
    })
    return { kind: 'continue', notice }
  }

  /** The Root's live surface as its fact projections read it (`root-surface-facts.ts`). */
  private surface(): RootSurface {
    const { board, cfg, host } = this.o
    return {
      host,
      board,
      budgetUsd: cfg.budgetUsd,
      // The Root's own ceiling: a finder's, which full container slots do not refuse.
      maxChildren: this.liveMaxChildren('finder').maxChildren,
      finderLoad: this.queue.finderLoad(),
      queuedFinders: this.queue.queuedFinders,
      secondsLeft: this.secondsLeft(),
      routeCoverageFile: this.routeCoverageFile,
    }
  }

  private footerFacts(events: readonly SwarmBoardEvent[]): RootFooterFacts {
    return rootFooterFactsOf(this.surface(), events)
  }

  private spawn(args: ToolArgs, toolCallId: string): RootAnswer {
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
    const focus = parseSpawnFocus(args, board, this.o.leadPacket)
    if (typeof focus === 'string') return refusal(focus)
    const active = host.activeChildren()
    const live = this.liveMaxChildren('finder')
    if (this.queue.finderLoad() >= live.maxChildren) return refusal(this.refuseSpawn(active, live))
    const openingWave = this.topologyFor('finder').maxChildren
    const workerId = this.nextWorkerId()
    const lease = this.claimAttempt(workerId, area, focus)
    if (typeof lease === 'string') {
      this.spawned -= 1
      return refusal(lease)
    }
    const lead: LeadAnchor =
      focus.lead === null
        ? UNANCHORED_LEAD
        : { origin: focus.lead.origin, route: focus.lead.route, oracle: focus.lead.oracle }
    const opening = focusedWorkerBrief(focus, lease, brief)
    const started = this.queue.offerFinder({
      workerId,
      area,
      mode: 'finder',
      brief: opening,
      lead,
      start: {
        by: 'root',
        toolCallId,
        lead: focus.lead && { seq: focus.lead.seq, postedBy: focus.lead.workerId },
      },
    })
    // A spawn past the opening wave is a realized-burn widening (Harness Law #2): counted so live width is attributable.
    if (started && active >= openingWave) host.counter('root.spawn.burn_widened')
    if (!started) host.counter('root.spawn.queued_finder')
    const forkRoom =
      focus.attempt === null
        ? ''
        : ` attempt_fork_room=${forkBranchFactor(focus.attempt.k, live, active)}`
    if (focus.attempt !== null) host.counter('root.spawn.attempt')
    if (focus.lead !== null) host.counter('root.spawn.lead_followup')
    if (focus.packet !== null) host.counter('root.spawn.anchor_packet_attached')
    const queued = started
      ? ''
      : ` queued_finders=${this.queue.queuedFinders} (starts in the next free slot, ahead of every queued prover)`
    return answer(
      `${started ? 'spawned' : 'queued'} ${workerId} area='${area}'${spawnFocusFacts(focus, lease)}; ` +
        `mode=finder active_children=${host.activeChildren()} max_children=${live.maxChildren}${forkRoom}${queued}`,
      { kind: started ? 'started' : 'queued', agentId: workerId },
    )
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

  private async wait(args: ToolArgs): Promise<RootAnswer> {
    // A JSON `null` on the optional `waitSec` means omitted (DeepSeek Flash emits `"waitSec": null`).
    const waitSec = args.waitSec ?? undefined
    if (waitSec !== undefined && (typeof waitSec !== 'number' || !(waitSec > 0)))
      return refusal('wait_for_workers: waitSec must be a positive number')
    const delivery = await this.o.host.waitForWorkers(waitSec, () =>
      rootHostSummaryOf(this.surface()),
    )
    const { reports, openLeads } = this.unread
    this.unread = {
      ...this.unread,
      reports: reports + delivery.reports,
      openLeads: openLeads + delivery.openLeads,
    }
    const brought = { reports: delivery.reports, openLeads: delivery.openLeads }
    return answer(delivery.text, { kind: 'delivered', ...brought })
  }

  private message(args: ToolArgs): RootAnswer {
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

  private stopWorker(args: ToolArgs): RootAnswer {
    const { host } = this.o
    const workerId = nonEmpty(args.workerId)
    const reason = nonEmpty(args.reason)
    if (workerId === null || reason === null)
      return refusal('stop_worker: workerId and reason must be non-empty strings')
    if (this.queue.withdrawFinder(workerId))
      return answer(`withdrew queued finder ${workerId}: it never started, so no report follows`, {
        kind: 'withdrawn',
        agentId: workerId,
      })
    const outcome = host.stopWorker(workerId, reason)
    switch (outcome) {
      case 'stop_requested':
        return answer(
          `stop requested for ${workerId}: its report arrives through wait_for_workers once it settles`,
          { kind: 'stop_requested', agentId: workerId },
        )
      case 'already_stopping':
        return refusal(
          `[host facts] stop_worker: ${workerId} is already stopping (its report arrives through wait_for_workers)`,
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
    args: ToolArgs,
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
    const { disposition } = args
    const { host } = this.o
    const spent = this.runwaySpent()
    const inFlight = spent ? null : this.childrenInFlight()
    // With no child in flight nothing below awaits, so a queued dispatch cannot start one before the acceptance.
    const held = inFlight === null ? null : await this.joinChildrenInFlight(inFlight)
    const unread = spent || held !== null ? null : this.unreadDelivery()
    if (unread !== null) return output(unread)
    const spill = this.spillFinishFacts(
      disposition,
      held === null ? 'accepted' : 'held_children_in_flight',
    )
    if (held !== null)
      return output(
        spill === null
          ? held
          : { ...held, text: `${held.text}\n[host facts] finish_facts=${spill}` },
      )
    const [active, uncollected] = [host.activeChildren(), host.uncollectedReports()]
    finishScanDrained({ runwaySpent: spent, active, uncollected })
    this.finished = disposition
    host.counter(`root.finish.${disposition}`)
    decided({ kind: 'accepted', disposition })
    return { kind: 'finished', disposition, summary }
  }

  /** Write `finish-facts.json` (full lists); `null` (counted) while no run plane is bound. */
  private spillFinishFacts(
    disposition: TerminalDisposition,
    status: FinishFacts['status'],
  ): string | null {
    const { host, board } = this.o
    if (this.plane === null) {
      host.counter('root.finish.facts_plane_unbound')
      return null
    }
    this.spillRouteCoverage()
    const events = board.readDeltaSince(0).events
    const footer = this.footerFacts(events)
    const path = writeFinishFacts(this.plane, {
      disposition,
      status,
      hostVerified: splitTotal(footer.confirmed) > 0,
      footer,
      elapsedSec: host.elapsedSec(),
      repeatedRejectClasses: host.repeatedRejectClasses(),
      boardLeads: boardLeadRows(events),
      refusedWrites: host.refusedWrites(),
    })
    host.counter('root.finish.facts_spilled')
    return path
  }

  /**
   * The topology a `mode` spawn is sized by right now: the opening wave from the USD budget under the host-memory agent
   * ceiling (never a per-second window clause). Provers are charged a container from the spawn on, finders only while
   * their workspace owns one.
   */
  private topologyFor(mode: WorkerMode): ResolvedMaxSubWorkers {
    const { cfg, host, hostMemory } = this.o
    const { containerless, opensIn } = host.finderLeases()
    const hostCeiling = resolveSwarmAgentHostCeiling(hostMemory, {
      containerized: 1 + host.activeChildren() - containerless,
      containerless,
      nextAgent:
        mode === 'finder' && opensIn === 'lazy_shared_pool' ? 'containerless' : 'containerized',
    })
    return resolveMaxSubWorkers(cfg.concurrencyTopology, cfg.budgetUsd, hostCeiling, {
      RUN_WORKER_CONCURRENCY_DEFAULTS,
      RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
    })
  }

  /** Live sub-worker ceiling of a `mode` spawn: its topology, re-sized by the realized burn over the live runway. */
  private liveMaxChildren(mode: WorkerMode): LiveMaxSubWorkers {
    const budget = this.o.cfg.budgetUsd
    const budgetLeftUsd =
      budget > 0 && Number.isFinite(budget) ? Math.max(0, budget - this.o.host.spendUsd()) : null
    return resolveBurnBoundMaxSubWorkers(this.topologyFor(mode), this.burnMeter.burn(), {
      budgetLeftUsd,
      secondsLeft: this.secondsLeft(),
    })
  }

  /** Raw `[host facts]` refusal for a finder past the live sub-worker bound (counted per bound). */
  private refuseSpawn(active: number, { maxChildren, bound }: LiveMaxSubWorkers): string {
    const { host } = this.o
    host.counter('root.spawn.refused_full')
    const topology = this.topologyFor('finder')
    const head = `[host facts] spawn_worker refused: active_children=${active} max_children=${maxChildren}`
    switch (bound) {
      case 'topology':
        return head
      case 'burn_rate':
        host.counter('root.spawn.refused_burn_rate')
        return `${head} (burn-rate sized: ${this.burnFact()} topology_max_children=${topology.maxChildren})`
      case 'agent_ceiling':
        host.counter('root.spawn.refused_agent_ceiling')
        return `${head} (host agent ceiling: ${this.burnFact()} ceiling_children=${topology.ceilingChildren})`
      default:
        return assertNever(bound, 'LiveSubWorkerBound')
    }
  }

  /** Raw realized-burn fact for a burn-rate-sized refusal. */
  private burnFact(): string {
    const burn = this.burnMeter.burn()
    return burn.kind === 'measured'
      ? `usd_per_agent_sec=${burn.usdPerAgentSec.toPrecision(3)}`
      : 'usd_per_agent_sec=unmeasured'
  }

  /** Seconds to the run deadline (`null`: no deadline). */
  private secondsLeft(): number | null {
    const { deadlineMs } = this.o.cfg
    return deadlineMs === undefined
      ? null
      : Math.max(0, Math.round((deadlineMs - this.o.now()) / 1000))
  }

  /** The budget is spent or the deadline passed: queued work never starts, and `finish_scan` accepts at once. */
  private runwaySpent(): boolean {
    return !this.budgetLeft(this.o.host.spendUsd()) || this.secondsLeft() === 0
  }

  /** Any spend budget is left (always `true` on an unbounded budget). */
  private budgetLeft(spend: number): boolean {
    const budget = this.o.cfg.budgetUsd
    return !(budget > 0) || spend < budget
  }

  /**
   * `wait_for_workers` deliveries or other tool results no served turn has read yet (paired with `finish_scan` in one
   * turn, or archived by a checkpoint reset first): one raw fact line, applied by a call in a later turn.
   */
  private unreadDelivery(): RootAnswer | null {
    const { reports, openLeads, toolResults } = this.unread
    const facts: string[] = []
    if (reports > 0 || openLeads > 0) {
      this.o.host.counter('root.finish.held_same_turn_delivery')
      facts.push(
        `${WAIT_FOR_WORKERS_PI_TOOL.name} delivered reports=${reports} open_leads=${openLeads}`,
      )
    }
    if (toolResults > 0) {
      this.o.host.counter('root.finish.held_same_turn_tool_results')
      facts.push(`tool calls returned tool_results=${toolResults}`)
    }
    if (facts.length === 0) return null
    const reason = `${facts.join(' and ')} that no earlier turn has read yet`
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
   * Hold a `finish_scan` on the children in flight. The held call waits like `wait_for_workers` and returns what it
   * delivered: an earlier wait may have woken on a board post, and a Root that only re-issues `finish_scan` would otherwise spend a turn per poll and never collect the report.
   */
  private async joinChildrenInFlight({
    active,
    uncollected,
  }: ChildrenInFlight): Promise<RootAnswer> {
    this.o.host.counter('root.finish.refused_children_in_flight')
    const { text: delivered } = await this.wait({})
    const why = 'sub-worker results not delivered yet'
    const counts = `active_children=${active} uncollected_reports=${uncollected}`
    return answer(
      `[host facts] finish_scan not applied: ${why} (${counts}; ` +
        `${WAIT_FOR_WORKERS_PI_TOOL.name} delivers them): ${this.hostFacts()}\n` +
        `[host facts] ${WAIT_FOR_WORKERS_PI_TOOL.name} delivery (a finish_scan in a later turn applies once no sub-worker ` +
        `result is outstanding): ${delivered}`,
      { kind: 'held_back', reason: `${why} (${counts})` },
    )
  }
}
