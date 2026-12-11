/**
 * Sub-workers of the Universal Root Agent (C43 W1 pool; C47-MWPI W1-S4 fused cutover, `coding-swarm-coordinator`): a
 * host-owned pool of the shared production coding sessions (`runMinimalCodingWorker`, role `child`) the Root launches
 * through `RootOrchestrator` (`spawn_worker`). The orchestrator owns admission: the run's resolved `max_children`
 * ceiling and the canonical path-prefix lease are checked (and the lease claimed + `spawned` recorded on the board)
 * BEFORE `launch()`, so the pool never queues, ramps or re-admits: a launch starts at once.
 *
 *   - `launch()` hands the FULL, untruncated Root brief straight into the child session (`renderRootWorkerBrief`,
 *     appended after its opening facts; never cut at the board entry ceiling) and binds its `mode`: `audit` children
 *     are refused `kovo-run` (zero broker exchanges), `verify` children probe and prove live.
 *   - Root messages are targeted board notes (`SwarmBoard.postMessage`); a child reads them through its O(N) scoped
 *     board view before its next turn, in the same session (its KV-cached prefix stays byte-identical).
 *   - `wait()` wakes on ANY swarm event — a child exits, posts to the board, or a finding is confirmed — or a physical
 *     heartbeat, and returns raw per-child facts `{ workerId, area, status, turns, sourceReads, liveProbes,
 *     proveCalls, live401, live5xx, probesSinceProve, unprovedDiffs, lastReject, ... }` in native units (one shared
 *     `WorkerActivity` tally per child: the same counts its own `[host progress]` line shows).
 *   - A settled child's report `summary` is its actual final text, else an explicit `empty_exit (...)` fact line.
 *   - Isolated outage recovery (edge `C43-E7`): a child whose LLM provider failed in a way the priority pool could not
 *     route around (typed `ProviderFailureError` with a failover status, or a status-less
 *     transport-retryable kind) retires ALONE (`llm.failure.isolated`) and wakes the Root; siblings keep going. Any
 *     other child throw fails the run closed.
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
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../../core/budgets/run-safety-budgets-swarm.ts'
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { isProfileFailoverStatus } from '../../core/ports/kovo-scan-runtime.ts'
import { failureKindPolicy } from '../../runtime/llm/failure-policy.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import { errorSummary, type SwarmWorkspace } from './run-artifacts.ts'
import { renderRootWorkerBrief } from './coordinator-prompts.ts'
import type { RootWorkerSpec } from './root-orchestration.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import { PEAK_CONCURRENCY_COUNTER, SWARM_COORDINATOR_CONVERSATION_ID } from './types.ts'
import { WorkerActivity, type WorkerLastReject } from './worker-activity.ts'
import { runMinimalCodingWorker } from './worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  MinimalWorkerStopReason,
  SwarmLlmPort,
  SwarmRunLedger,
} from './worker-loop.ts'

/** Board identity of the Root (its own posts and messages never wake its own `wait_for_workers`). */
export const COORDINATOR_BOARD_ID = SWARM_COORDINATOR_CONVERSATION_ID

/**
 * Upstream status of a provider outage the priority pool could not route around (`0` = status-less transport-retryable
 * kind), else `null` (fatal). Typed fields only, never error messages.
 */
export function isolatableOutageStatus(error: unknown): number | null {
  const typed = error instanceof ProviderFailureError
  const status = typed ? error.status : undefined
  if (status !== undefined) return isProfileFailoverStatus(status) ? status : null
  return typed && failureKindPolicy(error.kind).retryable ? 0 : null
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
  if (e.workerId === COORDINATOR_BOARD_ID) return null // the Root's own posts never wake its own wait_for_workers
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

/** A child's raw status: running, its stop reason, or retired by an isolated provider outage. */
export type SwarmWorkerStatus = 'running' | MinimalWorkerStopReason | 'failed_isolated' | 'failed'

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
}

export interface SwarmWorkerPoolOptions {
  readonly rt: MinimalSwarmRuntime
  readonly llm: SwarmLlmPort
  /** The run's one board (area leases, notes, lifecycle, confirmations). */
  readonly board: SwarmBoard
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
  /** A non-isolatable worker throw: the engine records it and aborts the run (fail closed). */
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

  constructor(o: SwarmWorkerPoolOptions) {
    this.o = o
    this.notePeak(1)
    o.board.listen(e => {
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
    const w: PoolWorker = {
      spec,
      status: 'running',
      startedMs: this.o.now(),
      endedMs: null,
      turns: 0,
      activity: new WorkerActivity(),
      confirmed: 0,
      summary: '',
      done: Promise.resolve(),
    }
    this.workers.set(spec.workerId, w)
    this.running.add(w)
    this.notePeak(1 + this.running.size)
    counter('worker.started')
    counter(`worker.mode_${spec.mode}`)
    w.done = this.runWorker(w)
  }

  /** `wait_for_workers`: the next swarm event (or heartbeat) as raw JSON facts; a range refusal is the tool text. */
  async waitForWorkers(waitSec: number | undefined): Promise<string> {
    try {
      return JSON.stringify(await this.wait(this.o.signal, waitSec), null, 1)
    } catch (err) {
      if (err instanceof RangeError) return err.message
      throw err
    }
  }

  /** Block until the next swarm event (immediately when one is pending or nothing runs), then report raw facts. */
  async wait(signal: AbortSignal, waitSec?: number): Promise<SwarmWaitResult> {
    if (waitSec !== undefined && (!Number.isFinite(waitSec) || waitSec <= 0))
      throw new RangeError('wait_for_workers: waitSec must be a positive finite number')
    const deadlineMs = this.o.deadlineMs()
    const remainingMs = deadlineMs === null ? Infinity : Math.max(0, deadlineMs - this.o.now())
    const heartbeatMs = Math.min(30_000, remainingMs / 6, (waitSec ?? Infinity) * 1000)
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
    return { wokeOn, reports, workers: this.activeFacts() }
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
      if (!o.signal.aborted) return false
      w.status = 'aborted'
      o.counter('worker.aborted_at_launch')
      return true
    }
    try {
      if (abortedAtLaunch()) return
      workspace = o.rt.openWorkspace ? await o.rt.openWorkspace(workerId, o.signal) : undefined
      if (abortedAtLaunch()) return
      const scratchDir = workspace?.scratchDir ?? join(o.scratchRoot, workerId)
      const deadlineMs = o.deadlineMs() // its progress line at launch (the engine's stop gate enforces the live one)
      const result = await runMinimalCodingWorker({
        rt: observeWorkerRuntime(o.rt, w.activity, o.counter),
        llm: this.meteredLlm(w),
        board: o.board,
        ledger: o.ledger,
        workerId,
        area,
        target: o.target,
        role: { kind: 'child', mode, brief: renderRootWorkerBrief(workerId, w.spec) },
        activity: w.activity,
        sessionId: `${o.sessionPrefix}:${workerId}`,
        scratchDir,
        ...(workspace ? { workspace } : {}),
        signal: o.signal,
        admitTurn: o.admitTurn,
        budgetUsd: o.budgetUsd,
        ...(deadlineMs !== null ? { deadlineMs } : {}),
        contextWindow: o.contextWindow,
        toolOutputMaxBytes: o.toolOutputMaxBytes,
        nowMs: o.now,
      })
      w.status = result.stopReason
      w.confirmed = result.confirmed.length
      w.summary = w.activity.exitSummary()
    } catch (err) {
      w.summary = errorSummary(err)
      if (o.signal.aborted) {
        // A throw after the run's abort (e.g. an aborted workspace open) is the stop itself, never a run failure.
        w.status = 'aborted'
        o.counter('worker.throw_after_abort')
        return
      }
      o.counter('worker.failed')
      const outage = isolatableOutageStatus(err)
      if (outage !== null) {
        // Retire this worker alone; the Root is woken and siblings keep confirming.
        w.status = 'failed_isolated'
        o.counter('llm.failure.isolated')
        o.counter(`worker.failed_isolated.http_${outage}`)
      } else {
        w.status = 'failed'
        o.failRun(err)
      }
    } finally {
      try {
        await workspace?.release()
      } catch (err) {
        // A failed release never strands the child's lease / report: counted, then the child settles as usual.
        o.counter('worker.workspace_release_failed')
        w.summary ||= errorSummary(err)
      }
      if (!this.disposed) this.settle(w)
    }
  }

  /** Record a settled child: lease released, `stopped` on the board, its report queued, the Root woken. */
  private settle(w: PoolWorker): void {
    const o = this.o
    const { workerId, area } = w.spec
    o.board.releaseArea(workerId, area)
    w.endedMs = o.now()
    o.board.recordWorkerLifecycle(workerId, { phase: 'stopped', reason: w.status })
    this.running.delete(w)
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
    return {
      model: llm.model,
      ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
      async complete(req) {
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
      return outcome
    },
    runProofScript: async (input: ProofScriptInput): Promise<ProofScriptOutcome> => {
      if (input.dryRun === true) return prove.call(rt.kernel, input) // static preflight, not an attempt
      activity.noteProveAttempt(input)
      const outcome = await prove.call(rt.kernel, input)
      activity.noteProveOutcome(outcome)
      return outcome
    },
  }
  return { ...rt, kernel }
}
