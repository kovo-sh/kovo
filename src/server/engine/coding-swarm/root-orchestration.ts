/**
 * Universal Root Agent orchestration port (C47-MWPI W0-S5): the Turn-0 Root's control-tool semantics over the run's
 * ONE `SwarmBoard`, consumed by the Root session of the worker loop (`worker-loop.ts` via `root-session.ts`, W1-S4).
 * Host-owned facts only; the Root (an LLM) owns every decision about what to spawn, message, or finish.
 *
 *   - `spawn_worker({ mode?, area, brief, lens?, lead?, attempt? })`: `verify` (live verification through the broker
 *     barrier; the default when `mode` is omitted) on a canonical path-prefix lease keyed on the composite
 *     `(area, lens, attempt slot)` (`root-spawn-focus.ts`), or an explicit opt-in `audit` (source-first lane with the
 *     same full Script API) that acquires NO lease (`board.audit_lease_skipped`): it never blocks a `verify` worker.
 *     When no sub-worker slot is free (`max_children === 0` included: the tool stays in the run-constant schema) or a
 *     `verify` area overlaps a held lease, the call is refused with ONE raw `[host facts]` line, never an error.
 *   - Board leads (`boardLeadClaims`: `open | covering | attempted | settled`) stay unclaimed until a running `verify`
 *     worker covers their area; only a board confirmation of the lead's EXACT operation (route + oracle) settles one
 *     (`proveCalls > 0` alone is an `attempted` lead): `board_leads_unclaimed` on the footer and `openLeads` (with
 *     each lead's board-bounded text, route and oracle) on every `wait_for_workers` result.
 *     `max_children` is live (Harness Law #2): the opening topology, re-sized at every turn and spawn by the run's
 *     realized USD per agent-second once the burn meter is warm (`resolveBurnBoundMaxSubWorkers`), so an expensive
 *     model funds fewer, deeper lanes and a cheap one widens up to the host-memory agent ceiling.
 *   - `wait_for_workers` / `message_worker`: the Coordinator's wire names; a message is a targeted board note the
 *     recipient reads through `SwarmBoard.readScopedDeltaFor` (O(N) delivery, never a full-board fan-out).
 *   - `stop_worker({ workerId, reason })`: aborts that ONE child's own signal (`SwarmWorkerPool.stop`); siblings and
 *     the run signal are untouched, and the child's report reaches the Root through `wait_for_workers` once it settles.
 *   - `finish_scan({ disposition, summary })` (C87 M2): accepted on the first valid call. The holds are structural
 *     (`FCJ-DISPATCH-3`): while runway remains, sub-workers still running (the live `active_children=N`) or settled
 *     reports `wait_for_workers` has not delivered (`uncollected_reports`) return one raw `[host facts]` line, and so
 *     does a `finish_scan` paired with a `wait_for_workers` that delivered new reports / open leads earlier in the SAME
 *     Root turn (the model has not read them yet; `beginTurn` clears it at the next turn); a spent budget or window
 *     accepts at once (the host drains any sub-worker). No reflection, tier-0, runway or label gate: the disposition
 *     is the model's advisory
 *     label, recorded with the receipt-derived `hostVerified` and every raw list (unclipped) in
 *     `/kovo-shared/finish-facts.json` (`root-finish-telemetry.ts`) once the run plane is bound (`bindSharedPlane`).
 *   - `hostFacts()`: the raw per-turn `[host progress]` footer (`renderRootFooter`), appended to the Root's turn
 *     (never a prefix rewrite).
 *   - `narrationOnly()`: a tool-less Root turn is NEVER terminal: it yields one `[host notice]` fact line to append.
 */
import { totalmem } from 'node:os'

import {
  resolveBurnBoundMaxSubWorkers,
  resolveMaxSubWorkers,
  resolveSwarmAgentHostCeiling,
  type LiveMaxSubWorkers,
  type RealizedAgentBurn,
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
import { coordinatorWindowSec, renderNarrationOnlyNotice } from './coordinator-prompts.ts'
import { seededSessionLiveness, type PersonaSendTally } from './persona-auth-401-rate.ts'
import {
  isDisposition,
  noWriteSiblingOpCount,
  noWriteSiblingOpsOf,
  renderRootFooter,
  splitTotal,
  untestedStrataOpCount,
  unprobedWriteRouteCount,
  unprobedWriteRoutesOf,
  writeFinishFacts,
  writeRouteCoverage,
  type FinishFacts,
  type ForbiddenShare,
  type OpenBoardLead,
  type OracleClassSplit,
  type RejectClassCount,
  type ProveRejectFacts,
  type RootFooterFacts,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import { type PersonaExchangeCount } from './persona-exchange-coverage.ts'
import type { RepoMapFailReason, RepoMapOutcome } from './repo-map/repo-map-types.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  DEFAULT_ROOT_WORKER_MODE,
  FINISH_SCAN_PI_TOOL,
  MESSAGE_WORKER_PI_TOOL,
  ROOT_TERMINAL_DISPOSITIONS,
  ROOT_WORKER_MODES,
  SPAWN_WORKER_PI_TOOL,
  STOP_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
  type RootWorkerMode,
} from './coordinator-tool-surface.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import {
  canonicalLeaseArea,
  leaseLaneLabel,
  type HeldLease,
  type SwarmBoard,
  type SwarmBoardEvent,
} from './swarm-board.ts'
import { boardLeadClaims, unclaimedBoardLeads } from './board-lead-claims.ts'
import {
  focusedWorkerBrief,
  parseSpawnFocus,
  spawnFocusFacts,
  spawnFocusLane,
  type SpawnFocus,
} from './root-spawn-focus.ts'
import type { SwarmLlmToolCall } from './swarm-llm-types.ts'
import { targetSurfaceCollapseFact } from './target-collapse-watchdog.ts'
import { renderWorkerActivity, type RootActiveWorkerFacts } from './root-worker-activity.ts'
import {
  renderTopThrash,
  type NotFoundOnlyRoute,
  type ThrashRoute,
} from './root-route-probe-coverage.ts'

// ---- Root orchestration port ----

/** One sub-worker the Root launched (`mode` binds its prompt head, model role and lease; egress is the same). */
export interface RootWorkerSpec {
  readonly workerId: string
  readonly mode: RootWorkerMode
  /** Canonical lease area (held on the board until the worker stops). */
  readonly area: string
  readonly brief: string
}

/** Host capabilities behind the Root's control tools (bound by `coordinator-engine.ts` over the worker pool). */
export interface RootOrchestrationHost {
  /** Start one sub-worker session; a throw releases its lease and propagates (never swallowed). */
  launch(spec: RootWorkerSpec): void
  isRunning(workerId: string): boolean
  /** Abort one running sub-worker's own signal (`stop_requested`), or report why it cannot be stopped. */
  stopWorker(workerId: string, reason: string): RootStopWorkerOutcome
  /** Running + queued sub-workers. */
  activeChildren(): number
  /** Settled sub-worker reports `waitForWorkers` has not delivered to the Root yet. */
  uncollectedReports(): number
  /** Raw live activity of every running sub-worker (`SwarmWorkerPool.activeFacts`), read by a held `finish_scan`. */
  activeWorkerFacts(): readonly RootActiveWorkerFacts[]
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
  /** Settled non-dry-run prove rejects by disposition and each worker's latest (`ProveRejectTally.facts`). */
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

/**
 * Untouched-surface names `wait_for_workers` appends while a worker slot is idle (append-only raw facts, complete,
 * never a partition or a gate): open tier-0 obligations as `METHOD /template oracle`, unprobed write routes by name
 * (live-`2xx` `no_write_sibling` siblings first) and those GET collections, unprobed route families, the
 * `(route x persona-stratum)` probe coverage (`RouteProbeCoverage`) and the seconds to the run deadline.
 */
export interface RootIdleSurfaceFacts {
  readonly idleWorkerSlots: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly remainingWallSec: number | null
  readonly tier0Open: readonly string[]
  /** Unprobed non-GET/HEAD/OPTIONS `METHOD /template` rows, live-`2xx` `no_write_sibling` siblings first. */
  readonly unprobedWriteRoutes: readonly string[]
  /** Live-`2xx` GET collections no write sibling was sent to (`GET /template`). */
  readonly noWriteSiblingOps: readonly string[]
  readonly unprobedRouteFamilies: readonly string[]
  readonly unprobedRoutes: readonly string[]
  readonly notFoundOnlyRoutes: readonly NotFoundOnlyRoute[]
  readonly thrashRoutes: readonly ThrashRoute[]
}

/** One `wait_for_workers` result: its raw JSON facts text and the new results it delivered into the Root's turn. */
export interface RootWaitDelivery {
  readonly text: string
  /** Settled sub-worker reports this wait delivered (`reports`). */
  readonly reports: number
  /** Unclaimed board leads posted, changed or re-opened since the previous wait (`openLeads`). */
  readonly openLeads: number
}

/** New results `wait_for_workers` delivered in the current Root turn (the model reads them on its next turn). */
interface TurnDelivery {
  readonly reports: number
  readonly openLeads: number
}

const NO_TURN_DELIVERY: TurnDelivery = { reports: 0, openLeads: 0 }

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

/**
 * Realized USD per agent-second since the Root started (Harness Law #2 live burn): agent-seconds integrate
 * `1 + active_children` over host-clock samples taken at every Root tool call and footer. Two numbers, no buffers.
 * The burn stays `unmeasured` until `warmupAgentSec` agent-seconds were integrated, so the Root's cold Turn 0 alone
 * (one agent, a full uncached prefix) never extrapolates into an under-sized opening wave.
 */
class AgentBurnMeter {
  private readonly host: Pick<RootOrchestrationHost, 'spendUsd' | 'elapsedSec' | 'activeChildren'>
  private readonly warmupAgentSec: number
  private readonly spend0: number
  private lastSec: number
  private lastAgents = 1
  private agentSec = 0

  constructor(
    host: Pick<RootOrchestrationHost, 'spendUsd' | 'elapsedSec' | 'activeChildren'>,
    warmupAgentSec: number,
  ) {
    this.host = host
    this.warmupAgentSec = warmupAgentSec
    this.spend0 = host.spendUsd()
    this.lastSec = host.elapsedSec()
  }

  /** Fold the wall clock since the previous sample at the previous agent count, then re-read the agent count. */
  sample(): void {
    const sec = this.host.elapsedSec()
    if (sec > this.lastSec) this.agentSec += (sec - this.lastSec) * this.lastAgents
    this.lastSec = Math.max(this.lastSec, sec)
    this.lastAgents = 1 + this.host.activeChildren()
  }

  burn(): RealizedAgentBurn {
    const spent = this.host.spendUsd() - this.spend0
    if (!(spent > 0) || !(this.agentSec > 0) || this.agentSec < this.warmupAgentSec)
      return { kind: 'unmeasured' }
    return { kind: 'measured', usdPerAgentSec: spent / this.agentSec }
  }
}

export interface RootOrchestratorOptions {
  /** The engine config: its `deadlineMs` is re-read on every fact (a live, stall-credited read on the live seam). */
  readonly cfg: Pick<KovoEngineConfig, 'budgetUsd' | 'deadlineMs' | 'concurrencyTopology'>
  /** The run's one board (leases, lifecycle, targeted messages). */
  readonly board: SwarmBoard
  readonly host: RootOrchestrationHost
  /** Board id the Root posts under. */
  readonly rootId: string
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

const isWorkerMode = (v: unknown): v is RootWorkerMode => ROOT_WORKER_MODES.some(m => m === v)

/** The Root Agent's control-tool state machine (one per run; holds counters only, no per-worker buffers). */
export class RootOrchestrator {
  private readonly o: RootOrchestratorOptions
  private readonly topologyResolved: ResolvedMaxSubWorkers
  private readonly burnMeter: AgentBurnMeter
  private spawned = 0
  /** Board leads already counted `board.lead_settled_structural` (settled is final, so a count suffices). */
  private settledLeads = 0
  private finished: TerminalDisposition | null = null
  /** Results `wait_for_workers` delivered since the Root's current turn began (`beginTurn`). */
  private turnDelivery: TurnDelivery = NO_TURN_DELIVERY
  /** The run-shared plane `finish-facts.json` is spilled into (`null` until `bindSharedPlane`). */
  private plane: RunSharedPlane | null = null
  /** Path of the latest `route-coverage.json` spill (`null` until the first one). */
  private routeCoverageFile: string | null = null
  /** Why the settled Turn-0 repo-map recon failed (`repo_map` footer fact; `null` until `bindRepoMap` / not failed). */
  private repoMapFailure: RepoMapFailReason | null = null

  constructor(o: RootOrchestratorOptions) {
    this.o = o
    const { cfg } = o
    // Opening wave from the USD budget under the host-memory agent ceiling (never a per-second window clause).
    this.topologyResolved = resolveMaxSubWorkers(
      cfg.concurrencyTopology,
      cfg.budgetUsd,
      resolveSwarmAgentHostCeiling(totalmem()),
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

  /** Bind the settled Turn-0 repo-map outcome (before the Root's first turn): a failure rides `repo_map=<reason>`. */
  bindRepoMap(outcome: RepoMapOutcome): void {
    this.repoMapFailure = outcome.kind === 'failed' ? outcome.reason : null
  }

  /** (Re)write `/kovo-shared/route-coverage.json` (each round fold and `finish_scan`); counted while unbound. */
  spillRouteCoverage(): void {
    if (this.plane === null) return this.o.host.counter('root.route_coverage.plane_unbound')
    this.routeCoverageFile = writeRouteCoverage(this.plane, this.o.host.routeCoverage())
  }

  /**
   * The Root starts a new LLM turn: every earlier tool result (each `wait_for_workers` delivery included) is now in its
   * context, so a `finish_scan` in this turn is no longer paired with an unread same-turn delivery.
   */
  beginTurn(): void {
    this.turnDelivery = NO_TURN_DELIVERY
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
    return renderRootFooter(this.footerFacts(this.o.board.readDeltaSince(0).events))
  }

  /** A tool-less (narration-only) Root turn is never a finish: append the returned notice and keep looping. */
  narrationOnly(): RootNarrationOutcome {
    const { o } = this
    o.host.counter('root.narration_only')
    const active = o.host.activeChildren()
    const elapsedSec = o.host.elapsedSec()
    const notice = renderNarrationOnlyNotice({
      activeWorkers: active,
      idleSlots: Math.max(0, this.liveMaxChildren().maxChildren - active),
      spendUsd: o.host.spendUsd(),
      budgetUsd: o.cfg.budgetUsd,
      elapsedSec,
      windowSec: coordinatorWindowSec(elapsedSec, o.cfg.deadlineMs ?? null, o.now()),
    })
    return { kind: 'continue', notice }
  }

  /**
   * Board leads nobody covers (`boardLeadClaims`), counting each lead newly `settled` by a board confirmation once as
   * `board.lead_settled_structural` (a settled claim is final: the high-water count only grows).
   */
  private unclaimedLeads(events: readonly SwarmBoardEvent[]): OpenBoardLead[] {
    const claims = boardLeadClaims(events)
    const settled = claims.filter(l => l.claim.kind === 'settled').length
    for (; this.settledLeads < settled; this.settledLeads += 1)
      this.o.host.counter('board.lead_settled_structural')
    return unclaimedBoardLeads(claims)
  }

  private footerFacts(events: readonly SwarmBoardEvent[]): RootFooterFacts {
    const { host, board } = this.o
    const routes = host.routeCoverage()
    return {
      budgetUsd: this.o.cfg.budgetUsd,
      spendUsd: host.spendUsd(),
      secondsLeft: this.secondsLeft(),
      activeChildren: host.activeChildren(),
      maxChildren: this.liveMaxChildren().maxChildren,
      provesRun: host.provesRun(),
      confirmed: host.confirmed(),
      transportErrorUnresolved: host.unresolvedTransportErrorProves(),
      rejectSplit: host.proveRejects().split,
      forbidden: host.forbiddenShare(),
      personaExchanges: host.personaExchanges(),
      authenticatedSends: host.authenticatedPersonaSends(),
      surfaceCollapse: targetSurfaceCollapseFact(board, n => host.counter(n)),
      boardLeadsUnclaimed: this.unclaimedLeads(events).length,
      tier0Open: host.openFrontier().tier0Open.length,
      sourceModules: host.sourceModulesProgress(),
      repoMapFailure: this.repoMapFailure,
      unprobedRouteFamilies: host.unprobedRouteFamilies().length,
      unproved2xxOps: routes.unprovedLive2xxOps.length,
      untestedStrataOps: untestedStrataOpCount(routes),
      unprobedRoutes: routes.unprobedRoutes.length,
      unprobedWriteRoutes: unprobedWriteRouteCount(routes.unprobedRoutes),
      notFoundOnlyRoutes: routes.notFoundOnlyRoutes.length,
      noWriteSiblingOps: noWriteSiblingOpCount(routes),
      topThrash: renderTopThrash(routes.thrashRoutes),
      routeCoverageFile: this.routeCoverageFile,
    }
  }

  /** The untouched surface while `active_children < max_children` (`null` once every slot is busy). */
  private idleSurface(): RootIdleSurfaceFacts | null {
    const { host } = this.o
    const idleWorkerSlots = this.liveMaxChildren().maxChildren - host.activeChildren()
    if (idleWorkerSlots <= 0) return null
    const routes = host.routeCoverage()
    const { unprobedRoutes, notFoundOnlyRoutes, thrashRoutes } = routes
    return {
      idleWorkerSlots,
      remainingWallSec: this.secondsLeft(),
      tier0Open: host
        .openFrontier()
        .tier0Open.map(o => `${o.method} ${o.pathTemplate} ${o.oracleFamily}`),
      unprobedWriteRoutes: unprobedWriteRoutesOf(routes),
      noWriteSiblingOps: noWriteSiblingOpsOf(routes),
      unprobedRouteFamilies: host.unprobedRouteFamilies(),
      unprobedRoutes,
      notFoundOnlyRoutes,
      thrashRoutes,
    }
  }

  private spawn(args: ToolArgs): string {
    const { board, host } = this.o
    const brief = nonEmpty(args.brief)
    const rawArea = nonEmpty(args.area)
    const mode = args.mode ?? DEFAULT_ROOT_WORKER_MODE
    if (!isWorkerMode(mode) || rawArea === null || brief === null)
      return (
        `spawn_worker: mode (${ROOT_WORKER_MODES.join(' | ')}) is optional (default ${DEFAULT_ROOT_WORKER_MODE}); ` +
        'area and brief are required non-empty strings'
      )
    const area = canonicalLeaseArea(rawArea)
    if (area === null)
      return `spawn_worker: area '${rawArea}' is not a repo-relative path prefix or label (empty or '..')`
    const focus = parseSpawnFocus(args, mode === 'verify', area, board)
    if (typeof focus === 'string') return focus
    const active = host.activeChildren()
    const live = this.liveMaxChildren()
    if (active >= live.maxChildren) return this.refuseSpawn(active, live)
    const workerId = `w${this.spawned + 1}`
    const lease = this.claimLease(workerId, mode, area, focus)
    if (typeof lease === 'string') return lease
    this.spawned += 1
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', mode, area })
    try {
      host.launch({ workerId, mode, area, brief: focusedWorkerBrief(focus, lease, brief) })
    } catch (err) {
      board.releaseArea(workerId, area)
      board.recordWorkerLifecycle(workerId, {
        phase: 'stopped',
        reason: 'launch_failed',
        proveCalls: 0,
      })
      throw err
    }
    host.counter(`root.spawn.${mode}`)
    // A spawn past the opening wave is a realized-burn widening (Harness Law #2): counted so live width is attributable.
    if (active >= this.topologyResolved.maxChildren) host.counter('root.spawn.burn_widened')
    if (focus.lens !== null) host.counter(`root.spawn.lens_${focus.lens}`)
    if (focus.attempt !== null) host.counter('root.spawn.attempt')
    if (focus.lead !== null) host.counter('root.spawn.lead_followup')
    return (
      `spawned ${workerId} mode=${mode} area='${area}'${spawnFocusFacts(focus, lease)}; ` +
      `active_children=${active + 1} max_children=${live.maxChildren}`
    )
  }

  /**
   * `verify` takes the composite `(area, lens, attempt slot)` path-prefix lease (the held lease, else the refusal
   * text). A lease-free `audit` worker acquires NO lease (`null`): it never blocks a `verify` worker, nor is blocked.
   */
  private claimLease(
    workerId: string,
    mode: RootWorkerMode,
    area: string,
    focus: SpawnFocus,
  ): HeldLease | null | string {
    const { board, host } = this.o
    switch (mode) {
      case 'audit':
        host.counter('board.audit_lease_skipped')
        return null
      case 'verify': {
        const claim = board.claimLease(workerId, area, spawnFocusLane(focus))
        if (claim.kind === 'claimed') return claim.lease
        host.counter('root.spawn.refused_lease')
        if (claim.kind === 'attempt_k_mismatch')
          return `[host facts] spawn_worker refused: attempt group '${claim.group}' was declared with k=${claim.k}`
        const { held } = claim
        const lane =
          held.lane.kind === 'primary' && held.lane.lens === 'general'
            ? ''
            : ` (lens ${held.lane.lens}, lane ${leaseLaneLabel(held.lane, held.slot)})`
        return `[host facts] spawn_worker refused: area '${area}' overlaps lease '${held.area}' held by ${held.owner}${lane}`
      }
      default:
        return assertNever(mode, 'RootWorkerMode')
    }
  }

  private async wait(args: ToolArgs): Promise<string> {
    // A JSON `null` on the optional `waitSec` means omitted (DeepSeek Flash emits `"waitSec": null`).
    const waitSec = args.waitSec ?? undefined
    if (waitSec !== undefined && (typeof waitSec !== 'number' || !(waitSec > 0)))
      return 'wait_for_workers: waitSec must be a positive number'
    const delivery = await this.o.host.waitForWorkers(waitSec, () => this.idleSurface())
    const { reports, openLeads } = this.turnDelivery
    this.turnDelivery = {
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
    return `queued for ${workerId} as board #${event.seq}: delivered before its next turn`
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
   * Accepted unless runway remains and sub-worker results are undelivered or were delivered unread in this same turn;
   * every valid call but a same-turn hold (its facts spill on the next call) spills its facts.
   */
  private finishScan(args: ToolArgs): RootToolOutcome {
    const summary = nonEmpty(args.summary)
    if (!isDisposition(args.disposition) || summary === null)
      return output(
        `finish_scan: disposition (${ROOT_TERMINAL_DISPOSITIONS.join(' | ')}) and a non-empty summary are required`,
      )
    const { disposition } = args
    const { host } = this.o
    const spent = !this.budgetLeft(host.spendUsd()) || this.secondsLeft() === 0
    const held = spent ? null : this.childrenInFlight()
    const unread = spent || held !== null ? null : this.sameTurnDelivery()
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
    const footer = this.footerFacts(events)
    const path = writeFinishFacts(this.plane, {
      disposition,
      status,
      hostVerified: splitTotal(footer.confirmed) > 0,
      footer,
      elapsedSec: host.elapsedSec(),
      repeatedRejectClasses: host.repeatedRejectClasses(),
      boardLeadsUnclaimed: this.unclaimedLeads(events),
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
   * A `wait_for_workers` earlier in this same turn delivered new reports / open leads the model has not read yet
   * (paired `wait_for_workers` + `finish_scan` in one turn): one raw fact line, applied by a call in a later turn.
   */
  private sameTurnDelivery(): string | null {
    const { reports, openLeads } = this.turnDelivery
    if (reports === 0 && openLeads === 0) return null
    this.o.host.counter('root.finish.held_same_turn_delivery')
    return (
      `[host facts] finish_scan not applied: ${WAIT_FOR_WORKERS_PI_TOOL.name} delivered reports=${reports} ` +
      `open_leads=${openLeads} earlier in this same turn, not read yet; a finish_scan in a later turn applies`
    )
  }

  /** Sub-workers still running (the live `active_children`) or settled reports not yet delivered to the Root. */
  private childrenInFlight(): string | null {
    const { host } = this.o
    const active = host.activeChildren()
    const uncollected = host.uncollectedReports()
    if (active === 0 && uncollected === 0) return null
    host.counter('root.finish.refused_children_in_flight')
    return (
      `[host facts] finish_scan not applied: sub-worker results not delivered yet (active_children=${active} ` +
      `uncollected_reports=${uncollected}; ${WAIT_FOR_WORKERS_PI_TOOL.name} delivers them): ${this.hostFacts()}\n` +
      renderWorkerActivity(host.activeWorkerFacts(), host.proveRejects().lastByWorker)
    )
  }
}
