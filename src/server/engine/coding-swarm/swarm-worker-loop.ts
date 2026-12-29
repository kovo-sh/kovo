/**
 * Sub-workers of the Universal Root Agent (C43 W1 pool; C47-MWPI W1-S4 fused cutover, `coding-swarm-coordinator`): a
 * host-owned pool of the shared production coding sessions (`runMinimalCodingWorker`, role `subworker`), all launched
 * through `RootOrchestrator`: the Root's area workers (`spawn_worker`).
 * The orchestrator owns admission: the run's resolved `max_children` ceiling and a pass@k attempt's group slot are checked (and the slot
 * claimed + `spawned` recorded on the board) BEFORE `launch()`, so the pool never queues, ramps or re-admits.
 *
 *   - `launch()` hands the FULL, untruncated Root brief straight into the child session (`renderRootWorkerBrief`,
 *     appended after its opening facts; never cut at the board entry ceiling); every child runs the
 *     full Script API (`kovo-run` probes and proves).
 *   - Each child runs on its OWN signal, `AbortSignal.any([runSignal, child.controller.signal])`: the Root's
 *     `stop_worker` (`stop()`) aborts that one child (status `stopped_by_root`, its reason in the report summary),
 *     never a sibling nor the run; it settles through the same path as any other exit (attempt slot freed, the board
 *     leads it still claims reopened, report queued).
 *   - Root messages are targeted board notes (`SwarmBoard.postMessage`); a child reads them through its O(N) scoped
 *     board view before its next turn, in the same session (its KV-cached prefix stays byte-identical). One no turn of
 *     the child read before it settled is listed in its report (`undelivered_messages=#N`), never silently dropped.
 *   - `events` (`root-worker-events.ts`) pushes each settled report to the Root and holds a parked Root until one arrives.
 *   - `wait()` wakes on a swarm event — a child exits, posts a board note other than a lead, or a finding is confirmed — or a physical
 *     heartbeat, never on a board event the Root's latest turn already read (`SwarmBoard.reads`), and returns raw per-child facts `{ workerId, area, status, turns, wireHops, proves, confirmed,
 *     elapsedSec }` (host-counted at the child's own runtime / board seams, never model claims), plus the board's
 *     live open leads (`BoardLeadLifecycle.openSnapshot`): `openLeadCount`, and in `openLeads` the ones opened since the
 *     previous wake (a non-empty delta counts `root.host_facts_injected` and `root.open_leads_listed`).
 *   - A settled child's report `summary` is its actual final text, else an explicit `empty_exit (...)` fact line.
 *   - A child sleeps through a soft provider outage and re-sends the same request on its own signal
 *     (`root-provider-outage.ts`, shared with the Root), so `stop_worker` or the run's stop wakes it at once.
 *   - Isolated child failure (edge `C43-E7`): a child whose LLM provider failed in a way neither the priority pool nor
 *     that wait could route around (typed `ProviderFailureError` with a failover status, or a status-less transport-retryable kind)
 *     retires ALONE (`llm.failure.isolated`), and so does a child dying on ANY other unexpected throw (a `TypeError`,
 *     an `AggregateError` of socket resets, ...: `worker.failed_isolated.unexpected`). Either way its report `summary`
 *     names every unwrapped cause (`describeFailure`: `AggregateError.errors[]` + `cause` chains) and the Root is woken;
 *     siblings keep going. A child whose own shell stays dead through replacement containers while the run's other shells
 *     are healthy also retires alone (`worker.failed_isolated.sandbox_dead`). A `context_overflow` or
 *     `request_size_limit` is that child's own conversation, never the shared provider: it retires the child alone.
 *     Only another non-isolatable typed provider failure (a request-level status, a hard auth / quota dead pool: the same provider every session shares), a dead
 *     worker sandbox (`sandbox_unavailable`, or shells dead run-wide: `shell-health.ts`) or a runtime contract breach
 *     (a host defect, even after a stop) fails the run closed through `failRun`.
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
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import {
  errorSummary,
  workerLeasesOf,
  hostOnlyPlaneOf,
  openSwarmWorkspace,
  type WorkerLeases,
  type SwarmWorkspace,
} from './run-artifacts.ts'
import { renderRootWorkerBrief } from './coordinator-prompts.ts'
import { WorkerSettlementGrace } from './worker-settlement-grace.ts'
import { absorbProviderOutages, type RunOutageAccount } from './root-provider-outage.ts'
import { messagesPast } from './board-read-cursors.ts'
import type { OpenBoardLead } from './root-finish-telemetry.ts'
import { refusedWriteLeadSink, type RefusedWriteFrontier } from './refused-write-lead.ts'
import type { RootHostSummary } from './root-surface-facts.ts'
import type {
  RootStopWorkerOutcome,
  RootWaitDelivery,
  RootWorkerSpec,
} from './root-orchestration.ts'
import {
  RootWorkerEvents,
  type LiveWorkerCounters,
  type SettledWorkerReport,
} from './root-worker-events.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import { stoppedWorkerHoldsNoClaim } from './swarm-contracts.ts'
import {
  isRootConversationId,
  PEAK_CONCURRENCY_COUNTER,
  SWARM_COORDINATOR_CONVERSATION_ID,
} from './types.ts'
import { childFailureDisposition, describeFailure, failureCausesOf } from './worker-failure.ts'
import { AttemptGroupForks } from './worker-prefix-fork.ts'
import { runMinimalCodingWorker } from './worker-loop.ts'
import { startWorkerTimeline, type WorkerTimeline } from './worker-timeline.ts'
import { withWorkerIdentity } from './seam-worker-identity.ts'
import {
  sessionStopCause,
  stoppedByRootSummary,
  workerStatusOf,
  type WorkerStopCause,
} from './worker-stop-cause.ts'
import type { MinimalSwarmRuntime, SwarmLlmPort, SwarmRunLedger } from './worker-loop.ts'

/** Board identity of the Root (its own posts and messages never wake its own `wait_for_workers`). */
export const COORDINATOR_BOARD_ID = SWARM_COORDINATOR_CONVERSATION_ID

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
function settledWithin(
  runtime: HostRuntime,
  work: Promise<void>,
  graceMs: number,
): Promise<boolean> {
  return new Promise(resolve => {
    const timer = runtime.schedule(graceMs, () => resolve(false), 'ref')
    const done = (): void => {
      timer.dispose()
      resolve(true)
    }
    work.then(done, done)
  })
}

/** What woke `wait()` (a set per return: one entry per kind since the previous return). */
export type SwarmWakeReason = 'worker_exit' | 'board_post' | 'confirmed' | 'heartbeat'

/**
 * The `wait()` wake a board event raises: notes and confirmations wake. A lead does not (its poster proves it, and
 * the next return lists it in `openLeads` while it is open), and lifecycle events are the pool's own.
 */
function boardWake(e: SwarmBoardEvent): 'board_post' | 'confirmed' | null {
  if (isRootConversationId(e.workerId)) return null // the Root's (any outer wave's) own posts never wake its wait
  switch (e.kind) {
    case 'note':
      return e.audience === 'lead' ? null : 'board_post'
    case 'confirmed':
      return 'confirmed'
    case 'lifecycle':
      return null
    default:
      return assertNever(e, 'SwarmBoardEvent')
  }
}

/** A settled worker as a `wait_for_workers` result carries it. */
export type SwarmWorkerReport = SettledWorkerReport

export interface SwarmWaitResult {
  readonly wokeOn: readonly SwarmWakeReason[]
  readonly reports: readonly SwarmWorkerReport[]
  readonly workers: readonly LiveWorkerCounters[]
  /** Board leads open right now: not claimed, acquitted or confirmed. */
  readonly openLeadCount: number
  /** The open leads posted or given back since the previous `wait()` that no Root turn has read, board order (`openSnapshot`). */
  readonly openLeads: readonly OpenBoardLead[]
  readonly hostSummary: RootHostSummary
}

export interface SwarmWorkerPoolOptions {
  readonly rt: MinimalSwarmRuntime
  readonly llm: SwarmLlmPort
  /** The run's one board (attempt slots, notes, lifecycle, confirmations). */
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
  /** Budget check and burn credit of a child's wait through a soft provider outage (the Root's own is the same object). */
  readonly outage: RunOutageAccount
  readonly contextWindow: number
  readonly toolOutputMaxBytes: number
  /** Host scratch root: workspace-less workers keep their private dirs under it and share its one plane. */
  readonly scratchRoot: string
  readonly counter: (name: string, delta?: number) => void
  /** A non-isolatable typed provider failure of a child: the engine records it and aborts the run (fail closed). */
  readonly failRun: (err: unknown) => void
}

interface PoolWorker {
  readonly spec: RootWorkerSpec
  /** Why it stopped (`null`: still running). */
  stopped: WorkerStopCause | null
  readonly startedMs: number
  endedMs: number | null
  turns: number
  /** This child's own abort (the Root's `stop_worker`); its session runs on `signal`. */
  readonly controller: AbortController
  /** `AbortSignal.any([runSignal, controller.signal])`. */
  readonly signal: AbortSignal
  /** The Root's `stop_worker` reason (`null`: never stopped by the Root). */
  stopReason: string | null
  /** Defers a Root stop landing mid prove round until the round settles (bounded by the run deadline). */
  readonly grace: WorkerSettlementGrace
  wireHops: number
  proves: number
  /** Live count of this child's board `confirmed` events (the pool's `listen()` binding is its only writer). */
  confirmed: number
  summary: string
  /** What the run timeline records of its start, workspace and stop (observes only). */
  readonly timeline: WorkerTimeline
  done: Promise<void>
}

export class SwarmWorkerPool {
  private readonly o: SwarmWorkerPoolOptions
  private readonly runtime: HostRuntime
  private readonly workers = new Map<string, PoolWorker>()
  private readonly running = new Set<PoolWorker>()
  /** The settled reports and wakes the Root's session reads. */
  readonly events: RootWorkerEvents
  /** Newest board seq per board wake kind since the previous `wait()`. */
  private readonly wakes = new Map<SwarmWakeReason, number>()
  /** Peak live agents so far (the Root is agent #1 from boot). */
  private peakAgents = 0
  /** Set by `dispose()`: an abandoned child settling later never writes to the run's disposed board. */
  private disposed = false
  /** KOVO-NEXT-P3: pass@k siblings forked over one verified KV prefix; settling a sibling's own lead cancels it. */
  private readonly forks: AttemptGroupForks

  constructor(o: SwarmWorkerPoolOptions) {
    this.o = o
    this.runtime = o.rt.hostRuntime
    this.forks = new AttemptGroupForks(o.counter)
    this.events = new RootWorkerEvents({
      board: o.board,
      runtime: this.runtime,
      rootId: COORDINATOR_BOARD_ID,
      running: () => this.activeFacts(),
      counter: o.counter,
    })
    this.notePeak(1)
    o.board.listen(e => {
      if (e.kind === 'confirmed') {
        this.forks.onConfirmed(e)
        const w = this.workers.get(e.workerId)
        if (w !== undefined) w.confirmed += 1
      }
      this.events.progressed(e.workerId)
      const reason = boardWake(e)
      if (reason !== null) this.wakes.set(reason, e.seq)
      this.events.wake()
    })
  }

  /** Running sub-workers (the Root's `active_children`). */
  get busy(): number {
    return this.running.size
  }

  /** The running sub-workers without a container of their own. */
  workerLeases(): WorkerLeases {
    return workerLeasesOf(
      this.o.rt.workspaces,
      [...this.running].map(w => w.spec.workerId),
    )
  }

  /** Settled sub-worker reports not handed to the Root yet (its `uncollected_reports`). */
  get uncollected(): number {
    return this.events.queued
  }

  isRunning(workerId: string): boolean {
    const w = this.workers.get(workerId)
    return w !== undefined && this.running.has(w)
  }

  /**
   * Start one admitted sub-worker NOW (`RootOrchestrator` already checked `max_children`, claimed any attempt slot
   * and recorded `spawned`); its slot is freed and `stopped` recorded when it settles.
   */
  launch(spec: RootWorkerSpec): void {
    const { counter } = this.o
    if (this.workers.has(spec.workerId))
      throw new Error(`SwarmWorkerPool: worker id '${spec.workerId}' was already launched`)
    const group = this.o.board.attemptGroupOf(spec.workerId)
    if (group !== null)
      this.forks.join(group, spec.workerId, {
        lead: spec.lead,
        cancel: reason => void this.stop(spec.workerId, reason),
      })
    const controller = new AbortController()
    const signal = AbortSignal.any([this.o.signal, controller.signal])
    const sessionId = this.sessionIdOf(spec.workerId)
    const w: PoolWorker = {
      spec,
      stopped: null,
      startedMs: this.runtime.wallNow(),
      endedMs: null,
      turns: 0,
      controller,
      signal,
      stopReason: null,
      grace: new WorkerSettlementGrace(counter, this.runtime),
      wireHops: 0,
      proves: 0,
      confirmed: 0,
      summary: '',
      timeline: startWorkerTimeline(this.o, spec, sessionId, signal),
      done: Promise.resolve(),
    }
    this.workers.set(spec.workerId, w)
    this.running.add(w)
    this.events.started(spec.workerId)
    this.notePeak(1 + this.running.size)
    counter('worker.started')
    w.done = this.runWorker(w)
  }

  /**
   * `stop_worker`: abort ONE running child's own signal (siblings and the run signal untouched). The child settles
   * through `runWorker` as usual (attempt slot freed, `stopped` recorded, report queued, the Root woken). A stop landing
   * mid prove round aborts once that round settles, never past the run deadline (`WorkerSettlementGrace`).
   */
  stop(workerId: string, reason: string): RootStopWorkerOutcome {
    const w = this.workers.get(workerId)
    if (w === undefined || !this.running.has(w)) return 'not_running'
    if (w.stopReason !== null) return 'already_stopping'
    w.stopReason = reason
    this.o.counter('worker.stop_requested_by_root')
    const abort = (): void => w.controller.abort(new Error(`stop_worker: ${reason}`))
    w.grace.requestStop(abort, this.o.deadlineMs())
    return 'stop_requested'
  }

  /**
   * `wait_for_workers`: the next swarm event (or heartbeat) as raw JSON facts plus the reports / open leads it delivered
   * (the Root's same-turn `finish_scan` hold reads them); a range refusal is the tool text and delivers nothing.
   */
  async waitForWorkers(
    waitSec: number | undefined,
    hostSummary: () => RootHostSummary,
  ): Promise<RootWaitDelivery> {
    let result: SwarmWaitResult
    try {
      const waited = await this.wait(this.o.signal, waitSec)
      result = { ...waited, hostSummary: hostSummary() }
    } catch (err) {
      if (err instanceof RangeError) return { text: err.message, reports: 0, openLeads: 0 }
      throw err
    }
    const text = JSON.stringify(result, null, 1)
    return { text, reports: result.reports.length, openLeads: result.openLeads.length }
  }

  /** Block until the next swarm event (immediately when one is pending or nothing runs), then report raw facts. */
  async wait(signal: AbortSignal, waitSec?: number): Promise<Omit<SwarmWaitResult, 'hostSummary'>> {
    if (waitSec !== undefined && (!Number.isFinite(waitSec) || waitSec <= 0))
      throw new RangeError('wait_for_workers: waitSec must be a positive finite number')
    const deadlineMs = this.o.deadlineMs()
    const remainingMs =
      deadlineMs === null ? Infinity : Math.max(0, deadlineMs - this.runtime.wallNow())
    const heartbeatMs = Math.min(
      SWARM_WAIT_HEARTBEAT_MAX_MS,
      remainingMs,
      (waitSec ?? Infinity) * 1000,
    )
    const beatAtMs = this.runtime.monotonicNow() + heartbeatMs
    let heartbeat = false
    while (!this.wakePending() && !signal.aborted) {
      const leftMs = Math.max(0, Math.ceil(beatAtMs - this.runtime.monotonicNow()))
      heartbeat = (await this.events.next(signal, leftMs)) === 'elapsed'
      if (heartbeat) break
    }
    const wokeOn: SwarmWakeReason[] = [
      ...this.unreadWakes(),
      ...(heartbeat ? (['heartbeat'] as const) : []),
    ]
    this.wakes.clear()
    const reports = this.events.takeReports()
    const { openLeadCount, openLeads } = this.events.openLeadsDelta()
    return { wokeOn, reports, workers: this.activeFacts(), openLeadCount, openLeads }
  }

  /** Facts of every running sub-worker. */
  activeFacts(): LiveWorkerCounters[] {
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
    if (await settledWithin(this.runtime, this.settleRunning(), SWARM_DRAIN_FLUSH_GRACE_MS)) return
    // Abandoned once: a later drain (the engine's `finally`) never waits a second grace on the same wedged child.
    counter('worker.drain_grace_expired', this.running.size)
    for (const w of this.running)
      w.timeline.stopped(this.abortCause(w), w.summary, w.timeline.heldLeads())
    this.running.clear()
  }

  /** Drop all run-scoped state (after `drain()`). */
  dispose(): void {
    this.disposed = true
    for (const w of this.workers.values()) w.grace.dispose()
    this.workers.clear()
    this.running.clear()
    this.wakes.clear()
    this.events.dispose()
  }

  /** Every currently running child settled (launches made meanwhile are awaited by the caller's next loop). */
  private async settleRunning(): Promise<void> {
    await Promise.all([...this.running].map(w => w.done))
  }

  /** An event the Root has not read, or nothing running at all. */
  private wakePending(): boolean {
    return this.unreadWakes().length > 0 || this.running.size === 0
  }

  /** A queued report, and the board wake kinds whose newest event is past the Root's read cursor. */
  private unreadWakes(): SwarmWakeReason[] {
    const read = this.o.board.reads.of(COORDINATOR_BOARD_ID)
    const board = [...this.wakes].filter(([, seq]) => seq > read).map(([reason]) => reason)
    return this.uncollected > 0 ? [...board, 'worker_exit'] : board
  }

  /** Raise the recorded peak (the counter's total IS the peak: only the increase is added). */
  private notePeak(agents: number): void {
    if (agents <= this.peakAgents) return
    this.o.rt.telemetry.recordCounter(PEAK_CONCURRENCY_COUNTER, agents - this.peakAgents)
    this.peakAgents = agents
  }

  private async runWorker(w: PoolWorker): Promise<void> {
    const o = this.o
    const { workerId, area } = w.spec
    let workspace: SwarmWorkspace | undefined
    const session = new AbortController() // aborted once the child's session ended, however it ended
    // Whatever leaves the session without naming its cause is this worker's own error.
    let cause: WorkerStopCause = { kind: 'worker_error', status: 'unexpected' }
    // A clean deadline / budget stop raced this launch: never open a workspace or start a child after the abort.
    const abortedAtLaunch = (): boolean => {
      if (!w.signal.aborted) return false
      cause = this.abortCause(w)
      o.counter('worker.aborted_at_launch')
      return true
    }
    try {
      if (abortedAtLaunch()) return
      // Opens no container: a white-box workspace runs over the shared pool until a command needs private state.
      const opening = () => openSwarmWorkspace(o.rt.workspaces, workerId, w.signal)
      workspace = await w.timeline.openWorkspace(opening)
      if (abortedAtLaunch()) return
      const scratchDir = workspace?.scratchDir ?? join(o.scratchRoot, workerId)
      const result = await runMinimalCodingWorker({
        // C93 M1: the worker's sends / rounds carry its own broker assignment (jar budget + quiesce bucket).
        rt: this.meteredRuntime(
          w,
          w.grace.wrap(
            withWorkerIdentity(
              o.rt,
              workerId,
              w.signal,
              session.signal,
              refusedWriteLeadSink(o.board, o.refusedWrites, workerId, o.counter),
            ),
          ),
        ),
        llm: this.meteredLlm(w),
        board: o.board,
        ledger: o.ledger,
        workerId,
        area,
        target: o.target,
        role: { kind: 'subworker', brief: renderRootWorkerBrief(workerId, w.spec) },
        sessionId: this.sessionIdOf(workerId),
        scratchDir,
        executionPlane: workspace
          ? { kind: 'workspace', workspace }
          : { kind: 'host_only', hostPlane: hostOnlyPlaneOf(o.scratchRoot) },
        signal: w.signal,
        admitTurn: o.admitTurn,
        runway: { kind: 'bounded', budgetUsd: o.budgetUsd, deadlineMs: o.deadlineMs },
        contextWindow: o.contextWindow,
        toolOutputMaxBytes: o.toolOutputMaxBytes,
      })
      // `w.confirmed` is already live: each boarded confirmation reached the pool's `listen()` binding.
      cause = sessionStopCause(result.stopReason, () => this.abortCause(w))
      w.summary = result.summary
    } catch (err) {
      w.summary = describeFailure(err)
      const disposition = childFailureDisposition(err)
      if (w.signal.aborted && disposition.kind !== 'fatal_contract') {
        // A throw after the run's (or the Root's) abort, e.g. an aborted workspace open, is the stop itself.
        cause = this.abortCause(w)
        o.counter('worker.throw_after_abort')
        return
      }
      o.counter('worker.failed')
      // Retire this worker alone (unless the shared provider is unusable); the Root is woken, siblings keep confirming.
      switch (disposition.kind) {
        case 'provider_outage':
          cause = { kind: 'infra_outage', status: 'provider_outage' }
          o.counter('llm.failure.isolated')
          o.counter(`worker.failed_isolated.http_${disposition.status}`)
          break
        case 'unexpected':
          cause = { kind: 'worker_error', status: 'unexpected' }
          o.counter('worker.failed_isolated.unexpected')
          if (err instanceof AggregateError)
            o.counter('worker.failed_isolated.aggregate_causes', failureCausesOf(err).length)
          break
        case 'isolated_sandbox':
          cause = { kind: 'infra_outage', status: 'isolated_sandbox' }
          o.counter('worker.failed_isolated.sandbox_dead')
          break
        case 'fatal_sandbox':
        case 'fatal_provider':
        case 'fatal_contract':
          if (disposition.kind === 'fatal_sandbox') o.counter('worker.failed.sandbox_dead')
          cause = { kind: 'worker_error', status: 'failed' }
          o.failRun(err)
          break
        default:
          assertNever(disposition, 'ChildFailureDisposition')
      }
    } finally {
      session.abort(new Error('worker session ended'))
      w.grace.dispose()
      try {
        await workspace?.release()
      } catch (err) {
        // A failed release never strands the child's attempt slot / report: counted, then the child settles as usual.
        o.counter('worker.workspace_release_failed')
        w.summary ||= errorSummary(err)
      }
      if (cause.kind === 'stopped_by_root' && w.stopReason !== null)
        w.summary = stoppedByRootSummary(w.stopReason, w.summary)
      if (!this.disposed) this.settle(w, cause)
    }
  }

  private sessionIdOf(workerId: string): string {
    return `${this.o.sessionPrefix}:${workerId}`
  }

  /** An aborted child: `stopped_by_root` when only the Root's `stop_worker` fired, else the run's `aborted`. */
  private abortCause(w: PoolWorker): WorkerStopCause {
    return w.stopReason !== null && !this.o.signal.aborted
      ? { kind: 'stopped_by_root' }
      : { kind: 'run_stopped', status: 'aborted' }
  }

  /** Record a settled child: attempt slot freed, `stopped` on the board (its claims reopen), report queued, Root woken. */
  private settle(w: PoolWorker, cause: WorkerStopCause): void {
    const o = this.o
    const { workerId } = w.spec
    o.board.releaseAttempt(workerId)
    this.forks.leave(workerId)
    const held = w.timeline.heldLeads()
    w.stopped = cause
    w.endedMs = this.runtime.wallNow()
    o.board.recordWorkerLifecycle(workerId, { phase: 'stopped', cause })
    this.running.delete(w)
    o.counter('worker.settled')
    o.counter(`worker.stop.${workerStatusOf(cause)}`)
    this.noteUndeliveredMessages(w)
    w.timeline.stopped(cause, w.summary, held)
    this.events.settled({ ...this.facts(w), summary: w.summary })
    try {
      stoppedWorkerHoldsNoClaim(o.board.leads, workerId)
    } catch (err) {
      o.failRun(err) // the child is already settled: nothing awaits this step's throw
    }
  }

  /** Root messages no served turn of the child read (it settled first): one raw fact line heading its report. */
  private noteUndeliveredMessages(w: PoolWorker): void {
    const { board, counter } = this.o
    const { workerId } = w.spec
    const unread = messagesPast(board, workerId, board.reads.of(workerId))
    if (unread.length === 0) return
    counter('worker.messages_undelivered', unread.length)
    const line = `undelivered_messages=${unread.map(seq => `#${seq}`).join(',')} (no turn of ${workerId} read them)`
    w.summary = w.summary === '' ? line : `${line}\n${w.summary}`
  }

  private facts(w: PoolWorker): LiveWorkerCounters {
    const elapsedSec = Math.round(((w.endedMs ?? this.runtime.wallNow()) - w.startedMs) / 1000)
    const { stopped, turns, wireHops, proves, confirmed } = w
    const status = stopped === null ? 'running' : workerStatusOf(stopped)
    const { workerId, area } = w.spec
    return { workerId, area, status, turns, wireHops, proves, confirmed, elapsedSec }
  }

  /** The worker's runtime: every host-recorded wire exchange and non-dry-run prove round counted (ports unchanged). */
  private meteredRuntime(w: PoolWorker, rt: MinimalSwarmRuntime): MinimalSwarmRuntime {
    const { broker, kernel } = rt
    return {
      ...rt,
      broker: {
        ...broker,
        send: async (persona, req) => {
          const res = await broker.send(persona, req)
          w.wireHops += 1
          this.events.progressed(w.spec.workerId)
          return res
        },
      },
      kernel: {
        ...kernel,
        runExploreScript: async input => {
          const out = await kernel.runExploreScript(input)
          w.wireHops += out.exchanges.length + out.browserExchanges
          this.events.progressed(w.spec.workerId)
          return out
        },
        runProofScript: async input => {
          const out = await kernel.runProofScript(input)
          if (input.dryRun !== true) {
            w.proves += 1
            w.wireHops += out.timeline?.length ?? 0
            this.events.progressed(w.spec.workerId)
          }
          return out
        },
      },
    }
  }

  /** The worker's LLM port: soft outages slept through on the child's own signal, every served turn counted. */
  private meteredLlm(w: PoolWorker): SwarmLlmPort {
    const { outage, counter } = this.o
    const llm = absorbProviderOutages(this.o.llm, {
      ...outage,
      owner: 'worker',
      signal: w.signal,
      deadlineMs: this.o.deadlineMs,
      runtime: this.runtime,
      counter,
    })
    const { forks, events } = this
    return {
      model: llm.model,
      ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
      async complete(req) {
        forks.observeRequest(w.spec.workerId, req.messages) // attempt siblings: byte-identical KV prefix or throw
        const res = await llm.complete(req)
        w.turns += 1
        events.progressed(w.spec.workerId)
        return res
      },
      calls: () => llm.calls(),
      spendUsd: () => llm.spendUsd(),
    }
  }
}
