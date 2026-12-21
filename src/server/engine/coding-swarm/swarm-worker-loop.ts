/**
 * Sub-workers of the Universal Root Agent (C43 W1 pool; C47-MWPI W1-S4 fused cutover, `coding-swarm-coordinator`): a
 * host-owned pool of the shared production coding sessions (`runMinimalCodingWorker`, role `child`) the Root launches
 * through `RootOrchestrator` (`spawn_worker`). The orchestrator owns admission: the run's resolved `max_children`
 * ceiling and (for `verify` only: `audit` holds none) the canonical path-prefix lease are checked (and the lease
 * claimed + `spawned` recorded on the board) BEFORE `launch()`, so the pool never queues, ramps or re-admits.
 *
 *   - `launch()` hands the FULL, untruncated Root brief straight into the child session (`renderRootWorkerBrief`,
 *     appended after its opening facts; never cut at the board entry ceiling) and binds its `mode`: both modes run the
 *     full Script API (`kovo-run` probes and proves); `audit` is the lease-free source-first lane.
 *   - Each child runs on its OWN signal, `AbortSignal.any([runSignal, child.controller.signal])`: the Root's
 *     `stop_worker` (`stop()`) aborts that one child (status `stopped_by_root`, its reason in the report summary),
 *     never a sibling nor the run; it settles through the same path as any other exit (lease released, report queued).
 *   - Root messages are targeted board notes (`SwarmBoard.postMessage`); a child reads them through its O(N) scoped
 *     board view before its next turn, in the same session (its KV-cached prefix stays byte-identical).
 *   - `wait()` wakes on ANY swarm event — a child exits, posts to the board, or a finding is confirmed — or a physical
 *     heartbeat, and returns raw per-child facts `{ workerId, area, status, turns, sourceReads, liveProbes,
 *     proveCalls, live401, live5xx, probesSinceProve, unprovedDiffs, lastReject, ... }` in native units (one shared
 *     `WorkerActivity` tally per child: the same counts its own `[host progress]` line shows), plus the board's
 *     `openLeadCount` plus the delta `openLeads` opened or changed since the previous wake (`openBoardLeadsSince`; a
 *     surfaced non-empty delta counts `root.host_facts_injected`). A settled child's
 *     `stopped` board event carries its `proveCalls` (the coverage fact that settles an overlapping lead).
 *   - A settled child's report `summary` is its actual final text, else an explicit `empty_exit (...)` fact line.
 *   - Isolated child failure (edge `C43-E7`): a child whose LLM provider failed in a way the priority pool could not
 *     route around (typed `ProviderFailureError` with a failover status, or a status-less transport-retryable kind)
 *     retires ALONE (`llm.failure.isolated`), and so does a child dying on ANY other unexpected throw (a `TypeError`,
 *     an `AggregateError` of socket resets, ...: `worker.failed_isolated.unexpected`). Either way its report `summary`
 *     names every unwrapped cause (`describeFailure`: `AggregateError.errors[]` + `cause` chains) and the Root is woken;
 *     siblings keep going. Only a non-isolatable typed provider failure (a request-level status, a hard auth / quota
 *     dead pool: the same provider every session shares) or a dead worker sandbox (`sandbox_unavailable`, or a shell
 *     that died mid-run: `shell-health.ts`) fails the run closed through `failRun`.
 *   - The run's peak live-agent count (the Root + running children) is recorded as `PEAK_CONCURRENCY_COUNTER`.
 *   - `drain()` awaits live children while the run runs; once the run signal is aborted (deadline timer, stop, failure)
 *     the unwind is bounded by the registered physical flush grace (`SWARM_DRAIN_FLUSH_GRACE_MS`): a child still
 *     running then (e.g. a provider call that ignores the abort) is abandoned and counted `worker.drain_grace_expired`,
 *     so the engine's `finally` always commits its stop reason and host summary.
 *
 * One `SwarmBoard` is the run's only board: the pool's `listen()` binding turns each non-Root note / confirmation into
 * a `wait()` wake (the passive run-facts ledger drains the same log).
 */
import { join } from 'node:path'
import {
  SWARM_DRAIN_FLUSH_GRACE_MS,
  SWARM_WAIT_HEARTBEAT_MAX_MS,
} from '../../core/budgets/run-safety-budgets-swarm.ts'
import { exploreAutoMatrixProofsOf } from '../../core/ports/explore-auto-matrix.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  WorkerTenantLane,
} from '../../core/ports/kovo-scan-runtime.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import { isolatableOutageStatus } from '../live-turn-exhaustion.ts'
import { workerSandboxStartupFailureOf } from '../../runtime/sandbox/worker-sandbox-startup-error.ts'
import { errorSummary, type SwarmWorkspace } from './run-artifacts.ts'
import { renderRootWorkerBrief } from './coordinator-prompts.ts'
import { WorkerSettlementGrace } from './worker-settlement-grace.ts'
import type { OpenBoardLead } from './root-finish-telemetry.ts'
import { idleSlotOpenLeads, openBoardLeadsSince } from './board-lead-claims.ts'
import { refusedWriteLeadSink, type RefusedWriteFrontier } from './refused-write-lead.ts'
import type {
  RootIdleSurfaceFacts,
  RootStopWorkerOutcome,
  RootWaitDelivery,
  RootWorkerSpec,
} from './root-orchestration.ts'
import { assertNever } from './seam-contracts.ts'
import { sandboxDeadShellOf } from './shell-health.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import {
  isRootConversationId,
  PEAK_CONCURRENCY_COUNTER,
  SWARM_COORDINATOR_CONVERSATION_ID,
} from './types.ts'
import { AttemptGroupForks } from './worker-prefix-fork.ts'
import { WorkerActivity, type WorkerLastReject } from './worker-activity.ts'
import { runMinimalCodingWorker } from './worker-loop.ts'
import {
  createTenantLanePool,
  type TenantLanePool,
  withWorkerIdentity,
  workerLaneBriefLine,
} from './seam-worker-identity.ts'
import type {
  MinimalSwarmRuntime,
  MinimalWorkerStopReason,
  SwarmLlmPort,
  SwarmRunLedger,
} from './worker-loop.ts'

/** Board identity of the Root (its own posts and messages never wake its own `wait_for_workers`). */
export const COORDINATOR_BOARD_ID = SWARM_COORDINATOR_CONVERSATION_ID

/** The outage classifier the Root / sub-workers isolate on (shared with the turn driver's exhausted-turn throw). */
export { isolatableOutageStatus }

/** One unwrapped cause of a failure: typed fields, then its verbatim message. */
export interface FailureCause {
  readonly name: string
  readonly code: string | null
  readonly status: number | null
  readonly message: string
}

/** The failures an `AggregateError` bundles (recursively); any other value is its own single leaf. */
export function aggregateLeaves(err: unknown, seen: Set<unknown> = new Set()): unknown[] {
  if (seen.has(err)) return []
  seen.add(err)
  if (!(err instanceof AggregateError) || err.errors.length === 0) return [err]
  return err.errors.flatMap(e => aggregateLeaves(e, seen))
}

function causeOf(e: unknown): FailureCause {
  if (typeof e !== 'object' || e === null)
    return { name: typeof e, code: null, status: null, message: String(e) }
  const f = e as {
    name?: unknown
    message?: unknown
    code?: unknown
    status?: unknown
    statusCode?: unknown
  }
  const code = typeof f.code === 'string' || typeof f.code === 'number' ? String(f.code) : null
  const status = [f.status, f.statusCode].find((v): v is number => typeof v === 'number') ?? null
  const name = typeof f.name === 'string' && f.name.length > 0 ? f.name : 'Error'
  return { name, code, status, message: typeof f.message === 'string' ? f.message : String(e) }
}

/**
 * Every cause of `err`, unwrapped: `AggregateError.errors[]` recursively, then each error's `cause` chain (cycle-safe:
 * every object is visited once). A bare `AggregateError` with an empty message never erases its children.
 */
export function failureCausesOf(err: unknown): FailureCause[] {
  const seen = new Set<unknown>()
  const out: FailureCause[] = []
  const visit = (e: unknown): void => {
    for (const leaf of aggregateLeaves(e, seen)) {
      out.push(causeOf(leaf))
      const cause =
        typeof leaf === 'object' && leaf !== null ? (leaf as { cause?: unknown }).cause : undefined
      if (cause !== undefined && !seen.has(cause)) visit(cause)
    }
  }
  visit(err)
  return out
}

/** `Name[code] (status N): message` (empty parts omitted). */
function renderFailureCause(c: FailureCause): string {
  const code = c.code !== null ? `[${c.code}]` : ''
  const status = c.status !== null ? ` (status ${c.status})` : ''
  return `${c.name}${code}${status}${c.message.length > 0 ? `: ${c.message}` : ''}`
}

/** A failure rendered with every unwrapped cause (an `AggregateError` keeps its own head before its children). */
export function describeFailure(err: unknown): string {
  const causes = failureCausesOf(err).map(renderFailureCause).join('; ')
  return err instanceof AggregateError && err.errors.length > 0
    ? `${errorSummary(err)} [${causes}]`
    : causes
}

/** How a child throw settles: retired alone (outage / unexpected), or the run's shared provider is unusable. */
type ChildFailureDisposition =
  | { readonly kind: 'provider_outage'; readonly status: number }
  | { readonly kind: 'unexpected' }
  | { readonly kind: 'fatal_provider' }
  | { readonly kind: 'fatal_sandbox' }

/**
 * Typed fields only: a dead worker sandbox (never started, or died mid-run: `shell-health.ts`) and any non-isolatable
 * typed provider leaf fail the run; every other child throw is isolated.
 */
function childFailureDisposition(err: unknown): ChildFailureDisposition {
  if (workerSandboxStartupFailureOf(err) !== null || sandboxDeadShellOf(err) !== null)
    return { kind: 'fatal_sandbox' }
  const leaves = aggregateLeaves(err)
  const provider = leaves.filter(l => l instanceof ProviderFailureError)
  const statuses = provider.map(isolatableOutageStatus)
  if (statuses.some(s => s === null)) return { kind: 'fatal_provider' }
  const status = statuses[0]
  if (status !== null && status !== undefined && provider.length === leaves.length)
    return { kind: 'provider_outage', status }
  return { kind: 'unexpected' }
}

/** The report summary of a Root-stopped child: the Root's reason, then whatever the child left. */
/** The child's full Root brief, then its tenant lane line (re-read by every checkpoint reset's opening turn). */
function workerBriefOf(
  workerId: string,
  w: { readonly spec: RootWorkerSpec; readonly lane: WorkerTenantLane },
): string {
  const lane = workerLaneBriefLine(w.lane)
  const brief = renderRootWorkerBrief(workerId, w.spec)
  return lane === null ? brief : `${brief}\n${lane}`
}

function stoppedByRootSummary(reason: string, summary: string): string {
  const head = `stopped_by_root (reason: ${reason})`
  return summary === '' ? head : `${head}\n${summary}`
}

/** Resolve when `work` settles or `signal` aborts, whichever is first (the abort listener is always removed). */
function settledOrAborted(work: Promise<void>, signal: AbortSignal): Promise<void> {
  return new Promise(resolve => {
    const done = (): void => {
      signal.removeEventListener('abort', done)
      resolve()
    }
    signal.addEventListener('abort', done, { once: true })
    work.then(done, done)
  })
}

/** `true` when `work` settles within `graceMs`, else `false` at the grace (the timer is always cleared). */
function settledWithin(work: Promise<void>, graceMs: number): Promise<boolean> {
  return new Promise(resolve => {
    const timer = setTimeout(() => resolve(false), graceMs)
    const done = (): void => {
      clearTimeout(timer)
      resolve(true)
    }
    work.then(done, done)
  })
}

/** What woke `wait()` (a set per return: one entry per kind since the previous return). */
export type SwarmWakeReason = 'worker_exit' | 'board_post' | 'confirmed' | 'heartbeat'

/** The `wait()` wake a board event raises: notes and confirmations wake; lifecycle events are the pool's own. */
function boardWake(e: SwarmBoardEvent): 'board_post' | 'confirmed' | null {
  if (isRootConversationId(e.workerId)) return null // the Root's (any outer wave's) own posts never wake its wait
  switch (e.kind) {
    case 'note':
      return 'board_post'
    case 'confirmed':
      return 'confirmed'
    case 'lifecycle':
      return null
    default:
      return assertNever(e, 'SwarmBoardEvent')
  }
}

/** A child's raw status: running, its stop reason, stopped by the Root, or retired by an isolated provider outage. */
export type SwarmWorkerStatus =
  | 'running'
  | MinimalWorkerStopReason
  | 'stopped_by_root'
  | 'failed_isolated'
  | 'failed'

/** Raw per-worker facts (the `wait_for_workers` contract). */
export interface SwarmWorkerFacts {
  readonly workerId: string
  readonly area: string
  readonly status: SwarmWorkerStatus
  readonly turns: number
  /** Executed non-`kovo-run` bash commands (source / scratch reads). */
  readonly sourceReads: number
  readonly readsSinceLiveProbe: number
  readonly browserExchanges: number
  /** Live exchanges (HTTP + browser) of its `kovo-run` explore scripts. */
  readonly liveProbes: number
  /** Live HTTP exchanges; `live2xx + live3xx + live401 + live4xx + live5xx + liveOther` sums to it exactly. */
  readonly httpExchanges: number
  readonly live2xx: number
  readonly live3xx: number
  readonly live401: number
  /** 4xx statuses other than 401. */
  readonly live4xx: number
  readonly live5xx: number
  /** Statuses outside 200–599. */
  readonly liveOther: number
  /** `kovo-run --prove` calls. */
  readonly proveCalls: number
  /** Live exchanges since its latest prove attempt. */
  readonly probesSinceProve: number
  /** Kernel-view route keys with a live 2xx/5xx flip or 2xx byte delta and no prove attempt targeting them. */
  readonly unprovedDiffs: readonly string[]
  /** The outstanding kernel rejection streak (`null` when none, or after a confirmation). */
  readonly lastReject: WorkerLastReject | null
  readonly elapsedSec: number
}

/** A settled worker: its final facts plus confirmations and its final reply (or an explicit `empty_exit` line). */
export interface SwarmWorkerReport extends SwarmWorkerFacts {
  readonly confirmed: number
  readonly summary: string
}

export interface SwarmWaitResult {
  readonly wokeOn: readonly SwarmWakeReason[]
  readonly reports: readonly SwarmWorkerReport[]
  readonly workers: readonly SwarmWorkerFacts[]
  /** Every board lead no `verify` worker covers now (`audit` spawns never clear one); the full set is on the board. */
  readonly openLeadCount: number
  /** Only the uncovered leads opened or whose claim changed since the previous `wait()` (`openBoardLeadsSince`). */
  readonly openLeads: readonly OpenBoardLead[]
  /** Untouched-surface names (`slots: 'idle'`) or busy-slot live write-sibling gaps; `null`: nothing to name. */
  readonly idleSurface: RootIdleSurfaceFacts | null
}

export interface SwarmWorkerPoolOptions {
  readonly rt: MinimalSwarmRuntime
  readonly llm: SwarmLlmPort
  /** The run's one board (area leases, notes, lifecycle, confirmations). */
  readonly board: SwarmBoard
  /** The run's refused shared-explore write frontier (each worker's refusal sink registers into it). */
  readonly refusedWrites: RefusedWriteFrontier
  readonly ledger: SwarmRunLedger
  readonly target: string
  /** Durable transcript session prefix: worker `wN` records under `<prefix>:wN`. */
  readonly sessionPrefix: string
  readonly signal: AbortSignal
  /** Shared run turn admission (abort + USD budget + deadline + operator turn budget). */
  readonly admitTurn: () => boolean
  readonly budgetUsd: number
  /** The run's live deadline (`null`: none): re-read per heartbeat / launch, it moves with credited provider stalls. */
  readonly deadlineMs: () => number | null
  readonly contextWindow: number
  readonly toolOutputMaxBytes: number
  /** Host scratch root: workspace-less workers keep their private dirs under it. */
  readonly scratchRoot: string
  readonly counter: (name: string, delta?: number) => void
  /** A non-isolatable typed provider failure of a child: the engine records it and aborts the run (fail closed). */
  readonly failRun: (err: unknown) => void
  readonly now: () => number
}

interface PoolWorker {
  readonly spec: RootWorkerSpec
  status: SwarmWorkerStatus
  readonly startedMs: number
  endedMs: number | null
  turns: number
  /** Live raw activity tally shared with the worker session (its `[host progress]` counts). */
  readonly activity: WorkerActivity
  /** This child's own abort (the Root's `stop_worker`); its session runs on `signal`. */
  readonly controller: AbortController
  /** `AbortSignal.any([runSignal, controller.signal])`. */
  readonly signal: AbortSignal
  /** The Root's `stop_worker` reason (`null`: never stopped by the Root). */
  stopReason: string | null
  /** Defers a Root stop landing mid prove round until the round settles (bounded by the run deadline). */
  readonly grace: WorkerSettlementGrace
  /** Host-isolation M3: the tenant lane this child holds until it settles (stamped on its every send / round). */
  readonly lane: WorkerTenantLane
  confirmed: number
  summary: string
  done: Promise<void>
}

export class SwarmWorkerPool {
  private readonly o: SwarmWorkerPoolOptions
  private readonly workers = new Map<string, PoolWorker>()
  private readonly running = new Set<PoolWorker>()
  private unreported: SwarmWorkerReport[] = []
  private readonly wakeReasons = new Set<SwarmWakeReason>()
  /** Pending `wait()` callers, each released once by the next swarm event (or its own abort signal). */
  private readonly waiters = new Set<() => void>()
  /** Peak live agents so far (the Root is agent #1 from boot). */
  private peakAgents = 0
  /** Set by `dispose()`: an abandoned child settling later never writes to the run's disposed board. */
  private disposed = false
  /** Board head at the previous `wait()`: `openLeads` reports only leads opened or changed after it. */
  private lastOpenLeadsBoardSeq = 0
  /** Host-isolation M3: the roster's disjoint tenant pairs; a running child holds one (overflow: `shared_fallback`). */
  private readonly lanes: TenantLanePool
  /** KOVO-NEXT-P3: pass@k siblings forked over one verified KV prefix; the first confirmation cancels the rest. */
  private readonly forks: AttemptGroupForks

  constructor(o: SwarmWorkerPoolOptions) {
    this.o = o
    this.lanes = createTenantLanePool(o.rt.personas ?? [])
    this.forks = new AttemptGroupForks(o.counter)
    this.notePeak(1)
    o.board.listen(e => {
      if (e.kind === 'confirmed') this.forks.onConfirmed(e.workerId)
      // A child's own `kovo-board lead` feeds its per-turn `leads_posted` / `reads_since_lead` tail facts.
      if (e.kind === 'note' && e.audience === 'lead')
        this.workers.get(e.workerId)?.activity.noteLead()
      const reason = boardWake(e)
      if (reason !== null) this.notify(reason)
    })
  }

  /** Running sub-workers (the Root's `active_children`). */
  get busy(): number {
    return this.running.size
  }

  /** Settled sub-worker reports the next `wait()` delivers (the Root's `uncollected_reports`). */
  get uncollected(): number {
    return this.unreported.length
  }

  isRunning(workerId: string): boolean {
    const w = this.workers.get(workerId)
    return w !== undefined && this.running.has(w)
  }

  /**
   * Start one admitted sub-worker NOW (`RootOrchestrator` already checked `max_children`, claimed the lease and
   * recorded `spawned`); its lease is released and `stopped` recorded when it settles.
   */
  launch(spec: RootWorkerSpec): void {
    const { counter } = this.o
    if (this.workers.has(spec.workerId))
      throw new Error(`SwarmWorkerPool: worker id '${spec.workerId}' was already launched`)
    const group = this.o.board.attemptGroupOf(spec.workerId)
    if (group !== null)
      this.forks.join(group, spec.workerId, reason => this.stop(spec.workerId, reason))
    const controller = new AbortController()
    const w: PoolWorker = {
      spec,
      status: 'running',
      startedMs: this.o.now(),
      endedMs: null,
      turns: 0,
      activity: new WorkerActivity(),
      controller,
      signal: AbortSignal.any([this.o.signal, controller.signal]),
      stopReason: null,
      grace: new WorkerSettlementGrace(counter),
      lane: this.lanes.acquire(),
      confirmed: 0,
      summary: '',
      done: Promise.resolve(),
    }
    this.workers.set(spec.workerId, w)
    this.running.add(w)
    this.notePeak(1 + this.running.size)
    counter('worker.started')
    counter(`worker.mode_${spec.mode}`)
    counter(`worker.lane.${w.lane.kind === 'tenant_pair' ? 'tenant_pair' : w.lane.reason}`)
    w.done = this.runWorker(w)
  }

  /**
   * `stop_worker`: abort ONE running child's own signal (siblings and the run signal untouched). The child settles
   * through `runWorker` as usual (lease released, `stopped` recorded, report queued, the Root woken). A stop landing
   * mid prove round aborts once that round settles, never past the run deadline (`WorkerSettlementGrace`).
   */
  stop(workerId: string, reason: string): RootStopWorkerOutcome {
    const w = this.workers.get(workerId)
    if (w === undefined || !this.running.has(w)) return 'not_running'
    if (w.stopReason !== null) return 'already_stopping'
    w.stopReason = reason
    this.o.counter('worker.stop_requested_by_root')
    const abort = (): void => w.controller.abort(new Error(`stop_worker: ${reason}`))
    w.grace.requestStop(abort, this.o.deadlineMs(), this.o.now())
    return 'stop_requested'
  }

  /**
   * `wait_for_workers`: the next swarm event (or heartbeat) as raw JSON facts plus the reports / open leads it delivered
   * (the Root's same-turn `finish_scan` hold reads them); a range refusal is the tool text and delivers nothing.
   */
  async waitForWorkers(
    waitSec: number | undefined,
    idleSurface: () => RootIdleSurfaceFacts | null,
  ): Promise<RootWaitDelivery> {
    let result: SwarmWaitResult
    try {
      const waited = await this.wait(this.o.signal, waitSec)
      const surface = idleSurface()
      const events = () => this.o.board.readDeltaSince(0).events
      const openLeads = idleSlotOpenLeads(waited, surface?.slots === 'idle', events)
      if (openLeads !== waited.openLeads) this.o.counter('root.idle_open_leads_resurfaced')
      result = { ...waited, openLeads, idleSurface: surface }
    } catch (err) {
      if (err instanceof RangeError) return { text: err.message, reports: 0, openLeads: 0 }
      throw err
    }
    if (result.idleSurface !== null)
      this.o.counter(
        result.idleSurface.slots === 'idle'
          ? 'root.wait_idle_surface_facts'
          : 'root.wait_busy_write_sibling_facts',
      )
    const text = JSON.stringify(result, null, 1)
    return { text, reports: result.reports.length, openLeads: result.openLeads.length }
  }

  /** Block until the next swarm event (immediately when one is pending or nothing runs), then report raw facts. */
  async wait(signal: AbortSignal, waitSec?: number): Promise<Omit<SwarmWaitResult, 'idleSurface'>> {
    if (waitSec !== undefined && (!Number.isFinite(waitSec) || waitSec <= 0))
      throw new RangeError('wait_for_workers: waitSec must be a positive finite number')
    const deadlineMs = this.o.deadlineMs()
    const remainingMs = deadlineMs === null ? Infinity : Math.max(0, deadlineMs - this.o.now())
    const heartbeatMs = Math.min(
      SWARM_WAIT_HEARTBEAT_MAX_MS,
      remainingMs,
      (waitSec ?? Infinity) * 1000,
    )
    let heartbeat = false
    while (!this.wakePending() && !signal.aborted) {
      await new Promise<void>(resolve => {
        const timer = setTimeout(() => {
          heartbeat = true
          release()
        }, heartbeatMs)
        const release = (): void => {
          clearTimeout(timer)
          this.waiters.delete(release)
          signal.removeEventListener('abort', release)
          resolve()
        }
        this.waiters.add(release)
        signal.addEventListener('abort', release, { once: true })
      })
      if (heartbeat) break
    }
    const wokeOn = [...this.wakeReasons, ...(heartbeat ? ['heartbeat' as const] : [])]
    this.wakeReasons.clear()
    const reports = this.unreported
    this.unreported = []
    const board = this.o.board.readDeltaSince(0)
    const { openLeadCount, openLeads } = openBoardLeadsSince(
      board.events,
      this.lastOpenLeadsBoardSeq,
    )
    this.lastOpenLeadsBoardSeq = board.cursor
    if (openLeads.length > 0) this.o.counter('root.host_facts_injected')
    return { wokeOn, reports, workers: this.activeFacts(), openLeadCount, openLeads }
  }

  /** Facts of every running sub-worker. */
  activeFacts(): SwarmWorkerFacts[] {
    return [...this.running].map(w => this.facts(w))
  }

  /**
   * Await every running sub-worker while the run is live; once the run signal is aborted, the rest of the unwind is
   * bounded by the registered flush grace (a child still running then is abandoned: counted, dropped from the running
   * set, never awaited again).
   */
  async drain(): Promise<void> {
    const { signal, counter } = this.o
    while (this.running.size > 0 && !signal.aborted)
      await settledOrAborted(this.settleRunning(), signal)
    if (this.running.size === 0) return
    if (await settledWithin(this.settleRunning(), SWARM_DRAIN_FLUSH_GRACE_MS)) return
    // Abandoned once: a later drain (the engine's `finally`) never waits a second grace on the same wedged child.
    counter('worker.drain_grace_expired', this.running.size)
    this.running.clear()
  }

  /** Drop all run-scoped state (after `drain()`). */
  dispose(): void {
    this.disposed = true
    this.lastOpenLeadsBoardSeq = 0
    for (const w of this.workers.values()) w.grace.dispose()
    this.workers.clear()
    this.running.clear()
    this.unreported = []
    this.wakeReasons.clear()
    for (const release of [...this.waiters]) release()
  }

  /** Every currently running child settled (launches made meanwhile are awaited by the caller's next loop). */
  private async settleRunning(): Promise<void> {
    await Promise.all([...this.running].map(w => w.done))
  }

  /** A stored event, or nothing running at all. */
  private wakePending(): boolean {
    return this.wakeReasons.size > 0 || this.running.size === 0
  }

  private notify(reason: SwarmWakeReason): void {
    this.wakeReasons.add(reason)
    for (const release of [...this.waiters]) release()
  }

  /** Raise the recorded peak (the counter's total IS the peak: only the increase is added). */
  private notePeak(agents: number): void {
    if (agents <= this.peakAgents) return
    this.o.rt.telemetry.recordCounter(PEAK_CONCURRENCY_COUNTER, agents - this.peakAgents)
    this.peakAgents = agents
  }

  private async runWorker(w: PoolWorker): Promise<void> {
    const o = this.o
    const { workerId, area, mode } = w.spec
    let workspace: SwarmWorkspace | undefined
    // A clean deadline / budget stop raced this launch: never open a workspace or start a child after the abort.
    const abortedAtLaunch = (): boolean => {
      if (!w.signal.aborted) return false
      w.status = this.abortedStatus(w)
      o.counter('worker.aborted_at_launch')
      return true
    }
    try {
      if (abortedAtLaunch()) return
      workspace = o.rt.openWorkspace ? await o.rt.openWorkspace(workerId, w.signal) : undefined
      if (abortedAtLaunch()) return
      const scratchDir = workspace?.scratchDir ?? join(o.scratchRoot, workerId)
      const deadlineMs = o.deadlineMs() // its progress line at launch (the engine's stop gate enforces the live one)
      const result = await runMinimalCodingWorker({
        // C93 M1: the worker's sends / rounds carry its own broker assignment (jar budget + quiesce bucket).
        rt: w.grace.wrap(
          withWorkerIdentity(
            observeWorkerRuntime(o.rt, w.activity, o.counter),
            workerId,
            w.signal,
            w.lane,
            refusedWriteLeadSink(o.board, o.refusedWrites, workerId, o.counter),
          ),
        ),
        llm: this.meteredLlm(w),
        board: o.board,
        ledger: o.ledger,
        workerId,
        area,
        target: o.target,
        role: { kind: 'child', mode, brief: workerBriefOf(workerId, w) },
        activity: w.activity,
        sessionId: `${o.sessionPrefix}:${workerId}`,
        scratchDir,
        ...(workspace ? { workspace } : {}),
        signal: w.signal,
        admitTurn: o.admitTurn,
        budgetUsd: o.budgetUsd,
        ...(deadlineMs !== null ? { deadlineMs } : {}),
        contextWindow: o.contextWindow,
        toolOutputMaxBytes: o.toolOutputMaxBytes,
        nowMs: o.now,
      })
      w.status = result.stopReason === 'aborted' ? this.abortedStatus(w) : result.stopReason
      w.confirmed = result.confirmed.length
      w.summary = w.activity.exitSummary()
    } catch (err) {
      w.summary = describeFailure(err)
      if (w.signal.aborted) {
        // A throw after the run's (or the Root's) abort, e.g. an aborted workspace open, is the stop itself.
        w.status = this.abortedStatus(w)
        o.counter('worker.throw_after_abort')
        return
      }
      o.counter('worker.failed')
      const disposition = childFailureDisposition(err)
      // Retire this worker alone (unless the shared provider is unusable); the Root is woken, siblings keep confirming.
      switch (disposition.kind) {
        case 'provider_outage':
          w.status = 'failed_isolated'
          o.counter('llm.failure.isolated')
          o.counter(`worker.failed_isolated.http_${disposition.status}`)
          break
        case 'unexpected':
          w.status = 'failed_isolated'
          o.counter('worker.failed_isolated.unexpected')
          if (err instanceof AggregateError)
            o.counter('worker.failed_isolated.aggregate_causes', failureCausesOf(err).length)
          break
        case 'fatal_sandbox':
          o.counter('worker.failed.sandbox_dead')
          w.status = 'failed'
          o.failRun(err)
          break
        case 'fatal_provider':
          w.status = 'failed'
          o.failRun(err)
          break
        default:
          assertNever(disposition, 'ChildFailureDisposition')
      }
    } finally {
      w.grace.dispose()
      try {
        await workspace?.release()
      } catch (err) {
        // A failed release never strands the child's lease / report: counted, then the child settles as usual.
        o.counter('worker.workspace_release_failed')
        w.summary ||= errorSummary(err)
      }
      if (w.status === 'stopped_by_root' && w.stopReason !== null)
        w.summary = stoppedByRootSummary(w.stopReason, w.summary)
      if (!this.disposed) this.settle(w)
    }
  }

  /** An aborted child: `stopped_by_root` when only the Root's `stop_worker` fired, else the run's `aborted`. */
  private abortedStatus(w: PoolWorker): 'aborted' | 'stopped_by_root' {
    return w.stopReason !== null && !this.o.signal.aborted ? 'stopped_by_root' : 'aborted'
  }

  /** Record a settled child: lease released, `stopped` on the board, its report queued, the Root woken. */
  private settle(w: PoolWorker): void {
    const o = this.o
    const { workerId, area } = w.spec
    o.board.releaseArea(workerId, area)
    this.forks.leave(workerId)
    w.endedMs = o.now()
    o.board.recordWorkerLifecycle(workerId, {
      phase: 'stopped',
      reason: w.status,
      proveCalls: w.activity.proveCalls,
    })
    this.running.delete(w)
    this.lanes.release(w.lane)
    o.counter(`worker.stop.${w.status}`)
    this.unreported.push(this.report(w))
    this.notify('worker_exit')
  }

  private facts(w: PoolWorker): SwarmWorkerFacts {
    const elapsedSec = Math.round(((w.endedMs ?? this.o.now()) - w.startedMs) / 1000)
    const { status, turns } = w
    const { workerId, area } = w.spec
    const a = w.activity
    return {
      workerId,
      area,
      status,
      turns,
      sourceReads: a.sourceReads,
      readsSinceLiveProbe: a.readsSinceLiveProbe,
      browserExchanges: a.browserExchanges,
      liveProbes: a.liveProbes,
      httpExchanges: a.httpExchanges,
      live2xx: a.live2xx,
      live3xx: a.live3xx,
      live401: a.live401,
      live4xx: a.live4xx,
      live5xx: a.live5xx,
      liveOther: a.liveOther,
      proveCalls: a.proveCalls,
      probesSinceProve: a.probesSinceProve,
      unprovedDiffs: a.unprovedDiffRoutes(),
      lastReject: a.lastReject,
      elapsedSec,
    }
  }

  private report(w: PoolWorker): SwarmWorkerReport {
    return { ...this.facts(w), confirmed: w.confirmed, summary: w.summary }
  }

  /** The worker's LLM port: every served turn counted (the summary comes from its `WorkerActivity`). */
  private meteredLlm(w: PoolWorker): SwarmLlmPort {
    const { llm } = this.o
    const forks = this.forks
    return {
      model: llm.model,
      ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
      async complete(req) {
        forks.observeRequest(w.spec.workerId, req.messages) // attempt siblings: byte-identical KV prefix or throw
        const res = await llm.complete(req)
        w.turns += 1
        return res
      },
      calls: () => llm.calls(),
      spendUsd: () => llm.spendUsd(),
    }
  }
}

/**
 * A session's runtime view: identical ports; the ONE writer of its exchange / prove activity facts into `activity`
 * (results untouched). The pool observes every child; the engine observes the Root the same way.
 */
export function observeWorkerRuntime(
  rt: MinimalSwarmRuntime,
  activity: WorkerActivity,
  counter: (name: string, delta?: number) => void,
): MinimalSwarmRuntime {
  const { runProofScript: prove, runExploreScript: explore } = rt.kernel
  const kernel: MinimalSwarmRuntime['kernel'] = {
    ...rt.kernel,
    runExploreScript: async input => {
      const outcome = await explore.call(rt.kernel, input)
      const before = activity.live5xx
      activity.noteExplore(outcome.exchanges, outcome.browserExchanges)
      if (activity.live5xx > before) counter('activity.http_5xx', activity.live5xx - before)
      // The seam's auto-matrix proofs of the round are prove attempts too (settled inside the round, not via `prove`).
      for (const proof of exploreAutoMatrixProofsOf(outcome)) activity.noteAutoMatrixProof(proof)
      return outcome
    },
    runProofScript: async (input: ProofScriptInput): Promise<ProofScriptOutcome> => {
      if (input.dryRun === true) return prove.call(rt.kernel, input) // static preflight, not an attempt
      activity.noteProveAttempt()
      const outcome = await prove.call(rt.kernel, input)
      activity.noteProveOutcome(input, outcome)
      return outcome
    },
  }
  return { ...rt, kernel }
}
