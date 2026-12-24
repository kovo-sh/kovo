/**
 * Universal Root Agent orchestration port (C47-MWPI W0-S5): the Turn-0 Root's control-tool semantics over the run's
 * ONE `SwarmBoard`, consumed by the Root session of the worker loop (`worker-loop.ts` via `root-session.ts`, W1-S4).
 * Host-owned facts only; the Root (an LLM) owns every decision about what to spawn, message, or finish.
 *
 *   - `spawn_worker({ area, brief, mode?, lead?, attempt? })` (optional: the Root spawns only on its own judgment): a full
 *     Script API worker on a canonical path-prefix area (`root-spawn-focus.ts`); running workers' areas may overlap.
 *     When no sub-worker slot is free (`max_children === 0` included: the tool stays in the run-constant schema) or a
 *     pass@k attempt group has no free slot, the call is refused with ONE raw `[host facts]` line, never an error.
 *   - Board leads are raw `kovo-board lead` notes (`boardLeadRows`): `board_leads` on the footer and `openLeads`
 *     (each lead's board-bounded text, route and oracle) on every `wait_for_workers` result. The host never folds a
 *     coverage / settlement claim over them: the Root judges that from worker reports and confirmations.
 *     `max_children` is live (Harness Law #2): the opening topology, re-sized at every turn and spawn by the run's
 *     realized USD per agent-second once the burn meter is warm (`resolveBurnBoundMaxSubWorkers`), so an expensive
 *     model funds fewer, deeper workers and a cheap one widens up to the host-memory agent ceiling.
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
 *     (never a prefix rewrite). `turnFacts()` adds the rows new since the previous one (`RootFooterRows`): leads no
 *     worker was spawned on (`spawnedLeadSeqs`, an observation that never forces a spawn) and unsent live frontier rows.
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
import type {
  KovoEngineConfig,
  ObligationOutcome,
  TerminalDisposition,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
} from '../../run-safety-budgets.ts'
import type { LeadPacketReader } from './anchor-packet-attach.ts'
import { coordinatorWindowSec, renderNarrationOnlyNotice } from './coordinator-prompts.ts'
import { seededSessionLiveness, type PersonaSendTally } from './persona-auth-401-rate.ts'
import {
  boardLeadRows,
  isDisposition,
  noWriteSiblingOpCount,
  renderRootFooter,
  splitTotal,
  untestedStrataOpCount,
  unprobedWriteRouteCount,
  writeFinishFacts,
  writeRouteCoverage,
  type FinishFacts,
  type OpenBoardLead,
  type ForbiddenShare,
  type OracleClassSplit,
  type RejectClassCount,
  type ProveRejectFacts,
  type RootFooterFacts,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import { type PersonaExchangeCount } from './persona-exchange-coverage.ts'
import {
  rootIdleSurfaceOf,
  RootFooterRows,
  UnprobedWriteRouteDeltas,
  type RootIdleSurfaceFacts,
} from './root-idle-surface.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  ROOT_TERMINAL_DISPOSITIONS,
  SPAWN_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
} from './coordinator-tool-surface.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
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
import type { SwarmLlmToolCall } from './swarm-llm-types.ts'
import type { RouteLedgerTally } from './swarm-route-ledger.ts'
import { targetSurfaceCollapseFact } from './target-collapse-watchdog.ts'
import { renderTopThrash } from './root-route-probe-coverage.ts'
import { AgentBurnMeter } from './root-burn-meter.ts'
import { forkBranchFactor } from './worker-prefix-fork.ts'
import type { WorkerMode, WorkerModeCounts } from './worker-mode.ts'

// ---- Root orchestration port ----

/** One sub-worker the Root launched (every one runs the full Script API). */
export interface RootWorkerSpec {
  readonly workerId: string
  /** Canonical area (scopes the board leads and lifecycle it reads). */
  readonly area: string
  readonly mode: WorkerMode
  readonly brief: string
  /** The exact operation of the board lead it follows (`UNANCHORED_LEAD`: none named). */
  readonly lead: LeadAnchor
}

/** Host capabilities behind the Root's control tools (bound by `coordinator-engine.ts` over the worker pool). */
export interface RootOrchestrationHost {
  /** Start one sub-worker session; a throw releases its attempt slot and propagates (never swallowed). */
  launch(spec: RootWorkerSpec): void
  isRunning(workerId: string): boolean
  /** Abort one running sub-worker's own signal (`stop_requested`), or report why it cannot be stopped. */
  stopWorker(workerId: string, reason: string): RootStopWorkerOutcome
  /** Running + queued sub-workers. */
  activeChildren(): number
  /** The same running sub-workers, by mode. */
  activeModes(): WorkerModeCounts
  /** Settled sub-worker reports `waitForWorkers` has not delivered to the Root yet. */
  uncollectedReports(): number
  /**
   * Next worker report / board event or a bounded host heartbeat, rendered as raw JSON facts; `idleSurface` is read
   * once the wait wakes (`null`: every worker slot is busy).
   */
  waitForWorkers(
    waitSec: number | undefined,
    idleSurface: () => RootIdleSurfaceFacts | null,
  ): Promise<RootWaitDelivery>
  /** Kernel prove calls the run has made so far (any worker, any verdict). */
  provesRun(): OracleClassSplit
  /** Kernel-confirmed findings on the run board so far (floor + Root + sub-workers). */
  confirmed(): OracleClassSplit
  /** Prove keys whose latest verdict is still a brokered-send transport failure (`ProveTransportErrorLedger`). */
  unresolvedTransportErrorProves(): number
  /** Reject codes more than one settled non-dry-run prove ended on, most frequent first (`ProveRejectTally`). */
  repeatedRejectClasses(): readonly RejectClassCount[]
  /** Settled non-dry-run prove rejects by disposition (`ProveRejectTally.facts`). */
  proveRejects(): ProveRejectFacts
  /** The run ledger's brokered sends and their HTTP 403 answers (`status_403` in `hostFacts`). */
  forbiddenShare(): ForbiddenShare
  /** Host-attested authenticated personas' brokered sends and HTTP 401 answers (`persona_401`). */
  authenticatedPersonaSends(): readonly PersonaSendTally[]
  /** Every configured persona's brokered sends in roster order, `0`s included (`persona_exchanges`). */
  personaExchanges(): readonly PersonaExchangeCount[]
  /** Coverage obligations still owed an attempt (`open` / `transient_error`), in the ledger's frontier order. */
  openFrontier(): RootOpenFrontier
  /** White-box source modules the run has inspected out of the seeded total (`0/0` when none are seeded). */
  sourceModulesProgress(): SourceModulesProgress
  /** Route families explore rounds observed on the wire that no settled prove named (`SwarmRouteLedger`). */
  unprobedRouteFamilies(): readonly string[]
  /** Unproved 2xx ops, strata gaps, probe coverage, prove thrash, untouched dirs (`route-coverage.json`). */
  routeCoverage(): RouteCoverageFacts
  spendUsd(): number
  elapsedSec(): number
  counter(name: string): void
}

export type { OracleClassSplit } from './root-finish-telemetry.ts'

export type { RootIdleSurfaceFacts } from './root-idle-surface.ts'

/** One `wait_for_workers` result: its raw JSON facts text and the new results it delivered into the Root's turn. */
export interface RootWaitDelivery {
  readonly text: string
  /** Settled sub-worker reports this wait delivered (`reports`). */
  readonly reports: number
  /** Unclaimed board leads posted, changed or re-opened since the previous wait (`openLeads`). */
  readonly openLeads: number
}

/** New `wait_for_workers` deliveries and non-control tool results that no served Root turn has read yet. */
interface UnreadDelivery {
  readonly reports: number
  readonly openLeads: number
  readonly toolResults: number
}

const NOTHING_UNREAD: UnreadDelivery = { reports: 0, openLeads: 0, toolResults: 0 }

/** `stopWorker` result: the abort was raised now, was already raised earlier, or the worker is not running. */
export type RootStopWorkerOutcome = 'stop_requested' | 'already_stopping' | 'not_running'

/** One open coverage obligation as raw facts (a structural subset of the host ledger's obligation). */
export interface RootFrontierLead {
  /** Ledger obligation key (`coverageObligationKey`). */
  readonly key: string
  /** Confirmed obligation key that minted this `variant_sweep` row (`null`: not a post-confirm sweep). */
  readonly parentKey: string | null
  readonly method: string
  readonly pathTemplate: string
  readonly oracleFamily: string
  /** Repo-relative handler / entrypoint file (`null` for black-box surfaces). */
  readonly handlerRef: string | null
  /** Settled attempts on the obligation (`0`: no prove ever attempted it; a transient error still counts one). */
  readonly attempts: number
  /** Ledger outcome (`open` / `transient_error` on the pending frontier). */
  readonly outcome: ObligationOutcome
}

/** The open frontier the Root's facts read (complete, best tier first). */
export interface RootOpenFrontier {
  /** Tier-0 obligations still owed an attempt. */
  readonly tier0Open: readonly RootFrontierLead[]
}

/** Inspected vs seeded source modules (the white-box untouched-surface fact). */
export interface SourceModulesProgress {
  readonly inspected: number
  readonly total: number
  /** Directories holding >= 1 inspected module out of every directory holding one (`dirs_touched`). */
  readonly dirsTouched: number
  readonly dirsTotal: number
}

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

const output = (text: string): RootToolOutcome => ({ kind: 'output', text })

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

/** One turn's `[host progress]` facts: the full footer and the `\n`-led lines of rows new to the conversation. */
export interface RootTurnFacts {
  readonly footer: string
  readonly rows: string
}

/** The Root Agent's control-tool state machine (one per run; holds counters only, no per-worker buffers). */
export class RootOrchestrator {
  private readonly o: RootOrchestratorOptions
  private readonly topologyResolved: ResolvedMaxSubWorkers
  private readonly burnMeter: AgentBurnMeter
  private spawned = 0
  private finished: TerminalDisposition | null = null
  /** Results appended since the last served turn that read them (`acknowledgeDeliveries`). */
  private unread: UnreadDelivery = NOTHING_UNREAD
  /** The run-shared plane `finish-facts.json` is spilled into (`null` until `bindSharedPlane`). */
  private plane: RunSharedPlane | null = null
  /** Live route-ledger counts (`null` until `bindRouteLedger`). */
  private routeLedger: (() => RouteLedgerTally) | null = null
  /** Path of the latest `route-coverage.json` spill (`null` until the first one). */
  private routeCoverageFile: string | null = null
  private readonly writeRouteDeltas = new UnprobedWriteRouteDeltas()
  private readonly footerRows = new RootFooterRows()
  /** Board `#seq`s of the leads the Root spawned a worker on (observed at launch, any mode; never a gate). */
  private readonly spawnedLeadSeqs = new Set<number>()

  constructor(o: RootOrchestratorOptions) {
    this.o = o
    const { cfg } = o
    // Opening wave from the USD budget under the host-memory agent ceiling (never a per-second window clause).
    this.topologyResolved = resolveMaxSubWorkers(
      cfg.concurrencyTopology,
      cfg.budgetUsd,
      resolveSwarmAgentHostCeiling(o.hostMemory),
      {
        RUN_WORKER_CONCURRENCY_DEFAULTS,
        RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
      },
    )
    this.burnMeter = new AgentBurnMeter(o.host, RUN_WORKER_CONCURRENCY_DEFAULTS.burnWarmupAgentSec)
    // Pre-LLM `$0` fact: the floor's sends already show whether any seeded session is live before the Root's turn 0.
    const sessions = seededSessionLiveness(o.host.authenticatedPersonaSends())
    o.host.counter(`root.preflight.seeded_sessions_${sessions}`)
  }

  /**
   * Resolved sub-worker topology at boot (`maxChildren === 0` = solo Root; `spawn_worker` stays offered and refuses):
   * the upper bound the live burn-rate sizing (`liveMaxChildren`) never exceeds.
   */
  get topology(): ResolvedMaxSubWorkers {
    return this.topologyResolved
  }

  /** Accepted terminal disposition (`null` while the scan is still running). */
  get disposition(): TerminalDisposition | null {
    return this.finished
  }

  /** Bind the run-shared plane (known once the Root's workspace opens) every later `finish_scan` spills into. */
  bindSharedPlane(plane: RunSharedPlane): void {
    this.plane = plane
  }

  /** Bind the run's route ledger: the footer's `route_ledger` reads it live every turn. */
  bindRouteLedger(tally: () => RouteLedgerTally): void {
    this.routeLedger = tally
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

  /** The Root's conversation was reset: idle results and footer rows restart from the full lists. */
  noteFreshConversation(): void {
    this.writeRouteDeltas.reset()
    this.footerRows.reset()
  }

  /** Dispatch one Root control-tool call (`bash` and every other tool stay with the caller's tool surface). */
  async dispatch(call: SwarmLlmToolCall): Promise<RootToolOutcome> {
    const name = call.function.name
    this.o.host.counter(`root.tool.${name}`)
    this.burnMeter.sample()
    if (this.finished !== null)
      return output(`[host facts] finish_scan already accepted (disposition=${this.finished})`)
    const args = rootToolArgs(call)
    if (typeof args === 'string') return output(args)
    switch (name) {
      case SPAWN_WORKER_PI_TOOL.name:
        return output(this.spawn(args))
      case WAIT_FOR_WORKERS_PI_TOOL.name:
        return output(await this.wait(args))
      case MESSAGE_WORKER_PI_TOOL.name:
        return output(this.message(args))
      case STOP_WORKER_PI_TOOL.name:
        return output(this.stopWorker(args))
      case FINISH_SCAN_PI_TOOL.name:
        return this.finishScan(args)
      default:
        return output(
          `unknown tool '${name}' (root tools: ${COORDINATOR_SWARM_TOOLS.map(t => t.name).join(', ')})`,
        )
    }
  }

  /** Raw sub-worker, prove and coverage facts the Root's `[host progress]` line carries every turn (never a gate). */
  hostFacts(): string {
    this.burnMeter.sample()
    const { board, host } = this.o
    return renderRootFooter(this.footerFacts(board.readDeltaSince(0).events, host.routeCoverage()))
  }

  /** {@link hostFacts} plus the lead and frontier rows this conversation's footers have not named yet. */
  turnFacts(): RootTurnFacts {
    this.burnMeter.sample()
    const { board, host, leadPacket } = this.o
    const { events } = board.readDeltaSince(0)
    const routes = host.routeCoverage()
    const rows = this.footerRows.next({
      unassignedLeads: this.unassignedLeads(events),
      leadPacket,
      routes,
      counter: name => host.counter(name),
    })
    return { footer: renderRootFooter(this.footerFacts(events, routes)), rows }
  }

  private unassignedLeads(events: readonly SwarmBoardEvent[]): OpenBoardLead[] {
    return boardLeadRows(events).filter(l => !this.spawnedLeadSeqs.has(l.seq))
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
      idleSlots: Math.max(0, this.liveMaxChildren().maxChildren - active),
      spendUsd: o.host.spendUsd(),
      budgetUsd: o.cfg.budgetUsd,
      elapsedSec,
      windowSec: coordinatorWindowSec(elapsedSec, o.cfg.deadlineMs ?? null, o.now()),
    })
    return { kind: 'continue', notice }
  }

  private footerFacts(
    events: readonly SwarmBoardEvent[],
    routes: RouteCoverageFacts,
  ): RootFooterFacts {
    const { host, board } = this.o
    return {
      budgetUsd: this.o.cfg.budgetUsd,
      spendUsd: host.spendUsd(),
      secondsLeft: this.secondsLeft(),
      activeChildren: host.activeChildren(),
      activeModes: host.activeModes(),
      unassignedLeads: this.unassignedLeads(events).length,
      maxChildren: this.liveMaxChildren().maxChildren,
      uncollectedReports: host.uncollectedReports(),
      provesRun: host.provesRun(),
      confirmed: host.confirmed(),
      transportErrorUnresolved: host.unresolvedTransportErrorProves(),
      rejectSplit: host.proveRejects().split,
      forbidden: host.forbiddenShare(),
      personaExchanges: host.personaExchanges(),
      authenticatedSends: host.authenticatedPersonaSends(),
      surfaceCollapse: targetSurfaceCollapseFact(board, n => host.counter(n)),
      boardLeads: boardLeadRows(events).length,
      tier0Open: host.openFrontier().tier0Open.length,
      sourceModules: host.sourceModulesProgress(),
      routeLedger: this.routeLedger === null ? null : this.routeLedger(),
      unprobedRouteFamilies: host.unprobedRouteFamilies().length,
      unproved2xxOps: routes.unprovedLive2xxOps.length,
      untestedStrataOps: untestedStrataOpCount(routes),
      unprobedRoutes: routes.unprobedRoutes.length,
      unprobedWriteRoutes: unprobedWriteRouteCount(routes.unprobedRoutes),
      redirectedWrites: routes.redirected_writes.length,
      notFoundOnlyRoutes: routes.notFoundOnlyRoutes.length,
      noWriteSiblingOps: noWriteSiblingOpCount(routes),
      topThrash: renderTopThrash(routes.thrashRoutes),
      routeCoverageFile: this.routeCoverageFile,
    }
  }

  /** The untouched surface while a slot is idle or the Root is solo; gaps and rejects only while busy. */
  private idleSurface(): RootIdleSurfaceFacts | null {
    const { host } = this.o
    return rootIdleSurfaceOf({
      maxChildren: this.liveMaxChildren().maxChildren,
      activeChildren: host.activeChildren(),
      remainingWallSec: this.secondsLeft(),
      tier0Open: () =>
        host.openFrontier().tier0Open.map(o => `${o.method} ${o.pathTemplate} ${o.oracleFamily}`),
      unprobedRouteFamilies: () => host.unprobedRouteFamilies(),
      routes: host.routeCoverage(),
      routeCoverageFile: this.routeCoverageFile,
      writeRouteDeltas: this.writeRouteDeltas,
      provesRun: host.provesRun(),
      repeatedRejectClasses: host.repeatedRejectClasses(),
    })
  }

  private spawn(args: ToolArgs): string {
    const { board, host } = this.o
    const brief = nonEmpty(args.brief)
    const rawArea = nonEmpty(args.area)
    if (rawArea === null || brief === null)
      return 'spawn_worker: area and brief are required non-empty strings'
    const area = canonicalLeaseArea(rawArea)
    if (area === null)
      return `spawn_worker: area '${rawArea}' is not a repo-relative path prefix or label (empty or '..')`
    const focus = parseSpawnFocus(args, board, this.o.leadPacket)
    if (typeof focus === 'string') return focus
    const active = host.activeChildren()
    const live = this.liveMaxChildren()
    if (active >= live.maxChildren) return this.refuseSpawn(active, live)
    const workerId = `w${this.spawned + 1}`
    const lease = this.claimAttempt(workerId, area, focus)
    if (typeof lease === 'string') return lease
    this.spawned += 1
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
    try {
      const lead: LeadAnchor =
        focus.lead === null
          ? UNANCHORED_LEAD
          : { route: focus.lead.route, oracle: focus.lead.oracle }
      const { mode } = focus
      host.launch({ workerId, area, mode, brief: focusedWorkerBrief(focus, lease, brief), lead })
    } catch (err) {
      board.releaseAttempt(workerId)
      board.recordWorkerLifecycle(workerId, { phase: 'stopped', reason: 'launch_failed' })
      throw err
    }
    host.counter('root.spawn')
    host.counter(`root.spawn.${focus.mode}`)
    // A spawn past the opening wave is a realized-burn widening (Harness Law #2): counted so live width is attributable.
    if (active >= this.topologyResolved.maxChildren) host.counter('root.spawn.burn_widened')
    const forkRoom =
      focus.attempt === null
        ? ''
        : ` attempt_fork_room=${forkBranchFactor(focus.attempt.k, live, active)}`
    if (focus.attempt !== null) host.counter('root.spawn.attempt')
    if (focus.lead !== null) {
      this.spawnedLeadSeqs.add(focus.lead.seq)
      host.counter('root.spawn.lead_followup')
    }
    if (focus.packet !== null) host.counter('root.spawn.anchor_packet_attached')
    return (
      `spawned ${workerId} area='${area}'${spawnFocusFacts(focus, lease)}; ` +
      `mode=${focus.mode} active_children=${active + 1} max_children=${live.maxChildren}${forkRoom}`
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

  private async wait(args: ToolArgs): Promise<string> {
    // A JSON `null` on the optional `waitSec` means omitted (DeepSeek Flash emits `"waitSec": null`).
    const waitSec = args.waitSec ?? undefined
    if (waitSec !== undefined && (typeof waitSec !== 'number' || !(waitSec > 0)))
      return 'wait_for_workers: waitSec must be a positive number'
    const delivery = await this.o.host.waitForWorkers(waitSec, () => this.idleSurface())
    const { reports, openLeads } = this.unread
    this.unread = {
      ...this.unread,
      reports: reports + delivery.reports,
      openLeads: openLeads + delivery.openLeads,
    }
    return delivery.text
  }

  private message(args: ToolArgs): string {
    const { board, host, rootId } = this.o
    const workerId = nonEmpty(args.workerId)
    const text = nonEmpty(args.message)
    if (workerId === null || text === null)
      return 'message_worker: workerId and message must be non-empty strings'
    if (!host.isRunning(workerId))
      return `[host facts] message_worker refused: ${workerId} is not running (active_children=${host.activeChildren()})`
    const event = board.postMessage(rootId, workerId, text)
    return (
      `queued for ${workerId} as board #${event.seq}: read before its next turn; ` +
      `if it settles without one, its report lists #${event.seq} under undelivered_messages`
    )
  }

  private stopWorker(args: ToolArgs): string {
    const { host } = this.o
    const workerId = nonEmpty(args.workerId)
    const reason = nonEmpty(args.reason)
    if (workerId === null || reason === null)
      return 'stop_worker: workerId and reason must be non-empty strings'
    const outcome = host.stopWorker(workerId, reason)
    switch (outcome) {
      case 'stop_requested':
        return `stop requested for ${workerId}: its report arrives through wait_for_workers once it settles`
      case 'already_stopping':
        return `[host facts] stop_worker: ${workerId} is already stopping (its report arrives through wait_for_workers)`
      case 'not_running':
        return `[host facts] stop_worker refused: ${workerId} is not running (active_children=${host.activeChildren()})`
      default:
        return assertNever(outcome, 'RootStopWorkerOutcome')
    }
  }

  /**
   * Accepted unless runway remains and sub-worker results are undelivered or delivered but still unread;
   * every valid call but an unread-delivery hold (its facts spill on the next call) spills its facts.
   */
  private async finishScan(args: ToolArgs): Promise<RootToolOutcome> {
    const summary = nonEmpty(args.summary)
    if (!isDisposition(args.disposition) || summary === null)
      return output(
        `finish_scan: disposition (${ROOT_TERMINAL_DISPOSITIONS.join(' | ')}) and a non-empty summary are required`,
      )
    const { disposition } = args
    const { host } = this.o
    const spent = !this.budgetLeft(host.spendUsd()) || this.secondsLeft() === 0
    const held = spent ? null : await this.joinChildrenInFlight()
    const unread = spent || held !== null ? null : this.unreadDelivery()
    if (unread !== null) return output(unread)
    const spill = this.spillFinishFacts(
      disposition,
      held === null ? 'accepted' : 'held_children_in_flight',
    )
    if (held !== null)
      return output(spill === null ? held : `${held}\n[host facts] finish_facts=${spill}`)
    this.finished = disposition
    host.counter(`root.finish.${disposition}`)
    return { kind: 'finished', disposition, summary }
  }

  /** Write `finish-facts.json` (full lists); `null` (counted) while no run plane is bound. */
  private spillFinishFacts(
    disposition: TerminalDisposition,
    status: FinishFacts<RootFrontierLead>['status'],
  ): string | null {
    const { host, board } = this.o
    if (this.plane === null) {
      host.counter('root.finish.facts_plane_unbound')
      return null
    }
    this.spillRouteCoverage()
    const events = board.readDeltaSince(0).events
    const footer = this.footerFacts(events, host.routeCoverage())
    const path = writeFinishFacts(this.plane, {
      disposition,
      status,
      hostVerified: splitTotal(footer.confirmed) > 0,
      footer,
      elapsedSec: host.elapsedSec(),
      repeatedRejectClasses: host.repeatedRejectClasses(),
      boardLeads: boardLeadRows(events),
      tier0Open: host.openFrontier().tier0Open,
    })
    host.counter('root.finish.facts_spilled')
    return path
  }

  /** Live sub-worker ceiling: the resolved topology, re-sized by the realized per-agent burn over the live runway. */
  private liveMaxChildren(): LiveMaxSubWorkers {
    const budget = this.o.cfg.budgetUsd
    const budgetLeftUsd =
      budget > 0 && Number.isFinite(budget) ? Math.max(0, budget - this.o.host.spendUsd()) : null
    return resolveBurnBoundMaxSubWorkers(this.topologyResolved, this.burnMeter.burn(), {
      budgetLeftUsd,
      secondsLeft: this.secondsLeft(),
    })
  }

  /** Raw `[host facts]` refusal for a spawn past the live sub-worker bound (counted per bound). */
  private refuseSpawn(active: number, { maxChildren, bound }: LiveMaxSubWorkers): string {
    const { host } = this.o
    host.counter('root.spawn.refused_full')
    const head = `[host facts] spawn_worker refused: active_children=${active} max_children=${maxChildren}`
    switch (bound) {
      case 'topology':
        return head
      case 'burn_rate':
        host.counter('root.spawn.refused_burn_rate')
        return `${head} (burn-rate sized: ${this.burnFact()} topology_max_children=${this.topologyResolved.maxChildren})`
      case 'agent_ceiling':
        host.counter('root.spawn.refused_agent_ceiling')
        return `${head} (host agent ceiling: ${this.burnFact()} ceiling_children=${this.topologyResolved.ceilingChildren})`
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

  /** Any spend budget is left (always `true` on an unbounded budget). */
  private budgetLeft(spend: number): boolean {
    const budget = this.o.cfg.budgetUsd
    return !(budget > 0) || spend < budget
  }

  /**
   * `wait_for_workers` deliveries or other tool results no served turn has read yet (paired with `finish_scan` in one
   * turn, or archived by a checkpoint reset first): one raw fact line, applied by a call in a later turn.
   */
  private unreadDelivery(): string | null {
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
    return (
      `[host facts] finish_scan not applied: ${facts.join(' and ')} ` +
      'that no earlier turn has read yet; a finish_scan in a later turn applies'
    )
  }

  /**
   * Sub-workers still running (the live `active_children`) or settled reports not yet delivered to the Root. The held
   * call waits like `wait_for_workers` and returns what it delivered: an earlier wait may have woken on a board post, and
   * a Root that only re-issues `finish_scan` would otherwise spend a turn per poll and never collect the report.
   */
  private async joinChildrenInFlight(): Promise<string | null> {
    const { host } = this.o
    const active = host.activeChildren()
    const uncollected = host.uncollectedReports()
    if (active === 0 && uncollected === 0) return null
    host.counter('root.finish.refused_children_in_flight')
    const delivered = await this.wait({})
    return (
      `[host facts] finish_scan not applied: sub-worker results not delivered yet (active_children=${active} ` +
      `uncollected_reports=${uncollected}; ${WAIT_FOR_WORKERS_PI_TOOL.name} delivers them): ${this.hostFacts()}\n` +
      `[host facts] ${WAIT_FOR_WORKERS_PI_TOOL.name} delivery (a finish_scan in a later turn applies once no sub-worker ` +
      `result is outstanding): ${delivered}`
    )
  }
}
