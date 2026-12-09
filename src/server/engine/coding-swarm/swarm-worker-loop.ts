/**
 * Dynamic Workers of the Bitter-Lesson Coordinator engine (C43 W1, `coding-swarm-coordinator`): a host-owned pool of
 * the shared production coding workers (`runMinimalCodingWorker`) that outlives any single Coordinator session, so a
 * Coordinator handoff (H3) never interrupts a running worker.
 *
 *   - `spawn()` hands the FULL, untruncated Coordinator brief straight into the worker session (it is the first entry
 *     of the worker's live steering inbox, appended before its first turn — never cut at the board entry ceiling);
 *     when every adaptive slot is busy the spawn waits in a FIFO queue and starts the moment a slot frees or unlocks.
 *   - `message()` appends a steering note to a running worker's inbox: delivered at its next turn boundary in the same
 *     session (its KV-cached prefix stays byte-identical; nothing restarts).
 *   - `wait()` wakes on ANY swarm event — a worker exits, a free slot is available, a worker posts to the board, or a
 *     finding is confirmed — and returns raw per-worker facts
 *     `{ workerId, area, status, turns, sourceReads, liveProbes, proveCalls, live401, live5xx, probesSinceProve,
 *     unprovedDiffs, lastReject, ... }` in native units (one shared
 *     `WorkerActivity` tally per worker: the same counts its own `[host progress]` line shows). `slot_unlocked` is
 *     edge-triggered on the raw free-slot count (`target - busy - queued`): `wait()` returns at once while more slots
 *     are free than its previous return reported (a ramp, an exit, or slots the caller has not filled yet), and a
 *     repeat call without a spawn blocks until the next event — never a busy-spin, never a stale unlock while all
 *     slots are busy. `rearmSlotWake()` re-reports the current free slots to a fresh consumer (a new Coordinator).
 *   - A settled worker's report `summary` is its actual final text, else an explicit `empty_exit (...)` fact line —
 *     never an earlier turn's prose.
 *   - Isolated outage recovery (edge `C43-E7`): a worker whose LLM provider failed in a way the priority pool could not
 *     route around (typed `ProviderFailureError` / `LlmUpstreamHttpError` with a failover status, or a status-less
 *     transport-retryable kind) retires ALONE (`llm.failure.isolated`) and wakes the Coordinator; siblings keep going.
 *     Any other worker throw fails the run closed.
 *
 * One `SwarmBoard` (C44 cutover) is the run's only board: workers, the Coordinator and the floor post to it, it owns
 * every area lease, and the pool's `listen()` binding turns each non-Coordinator note / confirmation into a `wait()`
 * wake (the Coordinator footer and the passive run-facts ledger drain the same log).
 */
import { join } from 'node:path'
import type { ProofScriptInput, ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import {
  isProfileFailoverStatus,
  LlmUpstreamHttpError,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { AdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import { failureKindPolicy } from '../../runtime/llm/failure-policy.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import {
  errorSummary,
  sharedPlaneOf,
  sharedWireIndexFile,
  type SwarmWorkspace,
} from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard, SwarmBoardEvent } from './swarm-board.ts'
import { WorkerActivity, type WorkerLastReject } from './worker-activity.ts'
import { runMinimalCodingWorker } from './worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  MinimalWorkerStopReason,
  SwarmLlmPort,
  SwarmRunLedger,
} from './worker-loop.ts'

/** Board identity of the Coordinator (its own posts never wake its own `wait_for_workers`). */
export const COORDINATOR_BOARD_ID = 'coordinator'

/**
 * Upstream status of a provider outage the priority pool could not route around (`0` = status-less transport-retryable
 * kind), else `null` (fatal). Typed fields only, never error messages.
 */
export function isolatableOutageStatus(error: unknown): number | null {
  const typed = error instanceof ProviderFailureError
  const status = typed || error instanceof LlmUpstreamHttpError ? error.status : undefined
  if (status !== undefined) return isProfileFailoverStatus(status) ? status : null
  return typed && failureKindPolicy(error.kind).retryable ? 0 : null
}

/** What woke `wait()` (a set per return: one entry per kind since the previous return). */
export type SwarmWakeReason =
  | 'worker_exit'
  | 'slot_unlocked'
  | 'board_post'
  | 'confirmed'
  | 'heartbeat'

/** The `wait()` wake a board event raises: notes and confirmations wake; lifecycle events are the pool's own. */
function boardWake(e: SwarmBoardEvent): 'board_post' | 'confirmed' | null {
  if (e.workerId === COORDINATOR_BOARD_ID) return null // its own posts never wake its own wait_for_workers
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

/** A worker's raw status: queued, running, its stop reason, or retired by an isolated provider outage. */
export type SwarmWorkerStatus =
  | 'queued'
  | 'running'
  | MinimalWorkerStopReason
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

export type SwarmSpawnOutcome =
  | {
      readonly kind: 'started'
      readonly workerId: string
      readonly busy: number
      readonly target: number
    }
  | { readonly kind: 'queued'; readonly workerId: string; readonly position: number }
  | { readonly kind: 'refused'; readonly reason: string }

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
  readonly concurrency: AdaptiveWorkerConcurrency
  readonly budgetUsd: number
  readonly deadlineMs: number | null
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
  readonly workerId: string
  readonly area: string
  /** Live steering queue; its first entry is the full brief. Drained by the worker at each turn boundary. */
  readonly inbox: string[]
  status: SwarmWorkerStatus
  startedMs: number | null
  endedMs: number | null
  turns: number
  /** Live raw activity tally shared with the worker session (its `[host progress]` counts). */
  readonly activity: WorkerActivity
  confirmed: number
  summary: string
  done: Promise<void>
}

/** Raw `ramp=` fact of the `[host progress]` footer ({@link SwarmWorkerPool.rampFact}). */
export type SwarmRampFact = 'at_max' | 'need_full_slots' | 'declined' | 'ready'

export class SwarmWorkerPool {
  private readonly o: SwarmWorkerPoolOptions
  private readonly workers = new Map<string, PoolWorker>()
  private readonly running = new Set<PoolWorker>()
  private readonly queue: PoolWorker[] = []
  private unreported: SwarmWorkerReport[] = []
  private readonly proveCallsByOracle = new Map<string, number>()
  private readonly wakeReasons = new Set<SwarmWakeReason>()
  /** Pending `wait()` callers, each released once by the next swarm event (or its own abort signal). */
  private readonly waiters = new Set<() => void>()
  /** Free slots the last `wait()` return reported (the `slot_unlocked` edge memory; lowered as slots fill). */
  private reportedFreeSlots = 0
  private spawned = 0
  private isolated = 0
  /** Epoch ms since which no worker has been running (`null` while any runs). */
  private zeroSinceMs: number | null
  /** Integrated idle slot-milliseconds (`(target - busy) * dt`) up to `idleMarkMs`. */
  private idleSlotMs = 0
  private idleMarkMs: number
  /** The controller declined the last ramp check while every slot was busy. */
  private rampDeclined = false
  /** Host run-shared wire index of every started worker (one file when workspaces mount `/kovo-shared`). */
  private readonly wireIndexFiles = new Set<string>()

  constructor(o: SwarmWorkerPoolOptions) {
    this.o = o
    this.zeroSinceMs = o.now()
    this.idleMarkMs = this.zeroSinceMs
    o.board.listen(e => {
      const reason = boardWake(e)
      if (reason !== null) this.notify(reason)
    })
  }

  get busy(): number {
    return this.running.size
  }

  get queued(): number {
    return this.queue.length
  }

  get target(): number {
    return this.o.concurrency.target
  }

  get maxSlots(): number {
    return this.o.concurrency.maxConcurrency
  }

  /** Seconds the pool has had zero running workers (`null` while any worker runs). */
  get zeroWorkerElapsedSec(): number | null {
    if (this.zeroSinceMs === null) return null
    return Math.max(0, Math.round((this.o.now() - this.zeroSinceMs) / 1000))
  }

  /** Integrated idle slot-seconds of the run so far (one idle slot for one second = 1). */
  get idleSlotSeconds(): number {
    this.markIdle()
    return Math.round(this.idleSlotMs / 1000)
  }

  /**
   * What the adaptive controller's last decision means right now (raw, never a gate): `at_max` (target reached the
   * workload ceiling), `need_full_slots` (a ramp only adds a lane once every slot is busy), `declined` (all slots busy
   * and the last burn-rate / runway check refused a lane) or `ready` (all slots busy; checked at the next boundary).
   */
  get rampFact(): SwarmRampFact {
    const { target, maxConcurrency } = this.o.concurrency
    if (target >= maxConcurrency) return 'at_max'
    if (this.running.size < target) return 'need_full_slots'
    return this.rampDeclined ? 'declined' : 'ready'
  }

  /** Distinct host wire-index files every worker started so far appends to (run-scoped; cleared by `dispose()`). */
  workerWireIndexFiles(): readonly string[] {
    return [...this.wireIndexFiles]
  }

  /** Raw free slots: adaptive target minus running and queued workers. */
  get freeSlots(): number {
    return Math.max(0, this.o.concurrency.target - this.running.size - this.queue.length)
  }

  /** Workers retired by an isolated provider outage so far. */
  get isolatedFailures(): number {
    return this.isolated
  }

  /** Workers that ever started (queued spawns that never ran excluded). */
  get startedCount(): number {
    return [...this.workers.values()].filter(w => w.startedMs !== null).length
  }

  /** Kernel prove calls per oracle across every worker (raw counts, run-scoped). */
  proveCountsByOracle(): ReadonlyMap<string, number> {
    return this.proveCallsByOracle
  }

  /** `true` when any running or queued worker holds `area`. */
  private areaBusy(area: string): boolean {
    return this.o.board.areaOwner(area) !== undefined || this.queue.some(w => w.area === area)
  }

  /** Spawn one worker on `area` with its full brief (queued FIFO when every slot is busy). */
  spawn(area: string, brief: (workerId: string) => string): SwarmSpawnOutcome {
    const { signal, counter, concurrency } = this.o
    if (signal.aborted)
      return { kind: 'refused', reason: 'the run is stopping (budget, deadline or cancellation)' }
    if (this.areaBusy(area)) {
      counter('spawn.refused_area_busy')
      return {
        kind: 'refused',
        reason: `area '${area}' is already held by a running or queued worker`,
      }
    }
    const workerId = `w${++this.spawned}`
    const w: PoolWorker = {
      workerId,
      area,
      inbox: [brief(workerId)],
      status: 'queued',
      startedMs: null,
      endedMs: null,
      turns: 0,
      activity: new WorkerActivity(),
      confirmed: 0,
      summary: '',
      done: Promise.resolve(),
    }
    this.workers.set(workerId, w)
    const busy = this.running.size
    if (busy < concurrency.target || this.ramp(busy)) {
      this.start(w)
      return { kind: 'started', workerId, busy: this.running.size, target: concurrency.target }
    }
    this.queue.push(w)
    counter('spawn.queued')
    return { kind: 'queued', workerId, position: this.queue.length }
  }

  /** Append a steering note to a running worker's warm session; `false` when it is not running. */
  message(workerId: string, text: string): boolean {
    const w = this.workers.get(workerId)
    if (w === undefined || !this.running.has(w)) return false
    w.inbox.push(`[coordinator message] ${text}`)
    this.o.counter('worker.steering_queued')
    return true
  }

  /**
   * Block until the next swarm event (immediately when one is pending, a free slot is unreported, or nothing runs),
   * then report raw facts. `slot_unlocked` is derived from the free-slot edge, never a stored stale reason.
   */
  async wait(signal: AbortSignal, waitSec?: number, timeoutSec?: number): Promise<SwarmWaitResult> {
    if (waitSec !== undefined && timeoutSec !== undefined)
      throw new RangeError('wait_for_workers: supply waitSec or timeoutSec, not both')
    for (const [name, seconds] of [
      ['waitSec', waitSec],
      ['timeoutSec', timeoutSec],
    ] as const)
      if (seconds !== undefined && (!Number.isFinite(seconds) || seconds <= 0))
        throw new RangeError(`wait_for_workers: ${name} must be a positive finite number`)
    const remainingMs =
      this.o.deadlineMs === null ? Infinity : Math.max(0, this.o.deadlineMs - this.o.now())
    const heartbeatMs = Math.min(
      30_000,
      remainingMs / 6,
      (waitSec ?? timeoutSec ?? Infinity) * 1000,
    )
    let heartbeat = false
    this.reportedFreeSlots = Math.min(this.reportedFreeSlots, this.freeSlots)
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
    const free = this.freeSlots
    const wokeOn = [
      ...this.wakeReasons,
      ...(free > this.reportedFreeSlots ? ['slot_unlocked' as const] : []),
      ...(heartbeat ? ['heartbeat' as const] : []),
    ]
    this.wakeReasons.clear()
    this.reportedFreeSlots = free
    const reports = this.unreported
    this.unreported = []
    return { wokeOn, reports, workers: this.activeFacts() }
  }

  /** A fresh `wait()` consumer (a new Coordinator session) has seen no free slot yet: its first wait reports them. */
  rearmSlotWake(): void {
    this.reportedFreeSlots = 0
  }

  /** Facts of every running and queued worker (the active handles a fresh Coordinator session is seeded with). */
  activeFacts(): SwarmWorkerFacts[] {
    return [...this.running, ...this.queue].map(w => this.facts(w))
  }

  /** Await every running worker (queued spawns start as slots free; on abort they are dropped). */
  async drain(): Promise<void> {
    for (;;) {
      if (this.o.signal.aborted) this.dropQueue()
      if (this.running.size === 0) {
        if (this.queue.length === 0) return
        this.startQueued()
        if (this.running.size === 0) this.dropQueue()
        continue
      }
      await Promise.all([...this.running].map(w => w.done))
    }
  }

  /** Drop all run-scoped state (after `drain()`). */
  dispose(): void {
    this.workers.clear()
    this.running.clear()
    this.queue.length = 0
    this.unreported = []
    this.proveCallsByOracle.clear()
    this.wireIndexFiles.clear()
    this.wakeReasons.clear()
    for (const release of [...this.waiters]) release()
  }

  private dropQueue(): void {
    for (const w of this.queue.splice(0)) {
      w.status = 'aborted'
      this.workers.delete(w.workerId)
      this.o.counter('spawn.queued_dropped')
    }
  }

  /** A stored event, more free slots than the last return reported, or nothing running / queued at all. */
  private wakePending(): boolean {
    if (this.wakeReasons.size > 0 || this.freeSlots > this.reportedFreeSlots) return true
    return this.running.size === 0 && this.queue.length === 0
  }

  private notify(reason: Exclude<SwarmWakeReason, 'slot_unlocked'>): void {
    this.wakeReasons.add(reason)
    this.releaseWaiters()
  }

  private releaseWaiters(): void {
    for (const release of [...this.waiters]) release()
  }

  private startQueued(): void {
    while (this.queue.length > 0 && this.running.size < this.o.concurrency.target) {
      if (this.o.signal.aborted) return
      this.start(this.queue.shift()!)
    }
  }

  /** A worker turn boundary: live burn-rate ramp; an unlocked slot starts the next queued spawn or wakes `wait()`. */
  private boundary(): void {
    const before = this.o.concurrency.target
    this.ramp(this.running.size)
    if (this.o.concurrency.target <= before) return
    if (this.queue.length > 0) this.startQueued()
    else this.releaseWaiters() // the new free slot is the `slot_unlocked` edge of the waiter's return
  }

  /** Fold the idle slots since the last mark into `idleSlotMs` (before any `busy` / `target` change). */
  private markIdle(): void {
    const now = this.o.now()
    const idle = Math.max(0, this.o.concurrency.target - this.running.size)
    this.idleSlotMs += idle * Math.max(0, now - this.idleMarkMs)
    this.idleMarkMs = now
  }

  /** One controller ramp check; its outcome is the `ramp=` fact while every slot stays busy. */
  private ramp(busy: number): boolean {
    this.markIdle()
    const ramped = this.o.concurrency.tryRamp(busy)
    this.rampDeclined = !ramped && busy >= this.o.concurrency.target
    return ramped
  }

  private start(w: PoolWorker): void {
    const { board, concurrency, counter } = this.o
    w.status = 'running'
    w.startedMs = this.o.now()
    if (!board.claimArea(w.workerId, w.area))
      throw new Error(`SwarmWorkerPool: area '${w.area}' was claimed before worker start`)
    board.recordWorkerLifecycle(w.workerId, { phase: 'spawned', area: w.area })
    this.markIdle()
    this.running.add(w)
    this.reportedFreeSlots = Math.min(this.reportedFreeSlots, this.freeSlots)
    this.zeroSinceMs = null
    concurrency.noteActive(this.running.size)
    counter('worker.started')
    w.done = this.runWorker(w)
  }

  private async runWorker(w: PoolWorker): Promise<void> {
    const o = this.o
    let workspace: SwarmWorkspace | undefined
    try {
      workspace = o.rt.openWorkspace ? await o.rt.openWorkspace(w.workerId, o.signal) : undefined
      const scratchDir = workspace?.scratchDir ?? join(o.scratchRoot, w.workerId)
      this.wireIndexFiles.add(sharedWireIndexFile(sharedPlaneOf(scratchDir, workspace)))
      const result = await runMinimalCodingWorker({
        rt: this.observedRuntime(w),
        llm: this.meteredLlm(w),
        board: o.board,
        ledger: o.ledger,
        workerId: w.workerId,
        area: w.area,
        target: o.target,
        steeringInbox: w.inbox,
        activity: w.activity,
        sessionId: `${o.sessionPrefix}:${w.workerId}`,
        scratchDir,
        ...(workspace ? { workspace } : {}),
        signal: o.signal,
        admitTurn: () => {
          const ok = o.admitTurn()
          if (ok) this.boundary()
          return ok
        },
        budgetUsd: o.budgetUsd,
        ...(o.deadlineMs !== null ? { deadlineMs: o.deadlineMs } : {}),
        contextWindow: o.contextWindow,
        toolOutputMaxBytes: o.toolOutputMaxBytes,
        nowMs: o.now,
      })
      w.status = result.stopReason
      w.confirmed = result.confirmed.length
      w.summary = w.activity.exitSummary()
    } catch (err) {
      o.counter('worker.failed')
      const outage = isolatableOutageStatus(err)
      w.summary = errorSummary(err)
      if (outage !== null) {
        // Retire this worker alone; the Coordinator is woken and siblings keep confirming.
        w.status = 'failed_isolated'
        this.isolated += 1
        o.counter('llm.failure.isolated')
        o.counter(`worker.failed_isolated.http_${outage}`)
      } else {
        w.status = 'failed'
        o.failRun(err)
      }
    } finally {
      await workspace?.release()
      o.board.releaseArea(w.workerId, w.area)
      const undelivered = w.inbox.splice(0).length
      if (undelivered > 0) o.counter('worker.steering_undelivered', undelivered)
      w.endedMs = o.now()
      o.board.recordWorkerLifecycle(w.workerId, { phase: 'stopped', reason: w.status })
      this.markIdle()
      this.running.delete(w)
      if (this.running.size === 0) this.zeroSinceMs = o.now()
      o.counter(`worker.stop.${w.status}`)
      this.unreported.push(this.report(w))
      this.startQueued()
      this.notify('worker_exit')
    }
  }

  private facts(w: PoolWorker): SwarmWorkerFacts {
    const end = w.endedMs ?? this.o.now()
    const elapsedSec = w.startedMs === null ? 0 : Math.round((end - w.startedMs) / 1000)
    const { workerId, area, status, turns } = w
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

  /**
   * The worker's runtime view: identical ports; the ONE writer of its exchange / prove activity facts and the per-oracle
   * prove counts (results untouched).
   */
  private observedRuntime(w: PoolWorker): MinimalSwarmRuntime {
    const { rt, counter } = this.o
    const { runProofScript: prove } = rt.kernel
    const byOracle = this.proveCallsByOracle
    const kernel = { ...rt.kernel }
    const explore = rt.kernel.runExploreScript
    if (explore !== undefined)
      kernel.runExploreScript = async input => {
        const outcome = await explore.call(rt.kernel, input)
        const before = w.activity.live5xx
        w.activity.noteExplore(outcome.exchanges, outcome.browserExchanges)
        if (w.activity.live5xx > before) counter('activity.http_5xx', w.activity.live5xx - before)
        return outcome
      }
    if (prove !== undefined)
      kernel.runProofScript = async (input: ProofScriptInput): Promise<ProofScriptOutcome> => {
        byOracle.set(input.oracle, (byOracle.get(input.oracle) ?? 0) + 1)
        w.activity.noteProveAttempt(input)
        const outcome = await prove.call(rt.kernel, input)
        w.activity.noteProveOutcome(outcome)
        return outcome
      }
    return { ...rt, kernel }
  }
}
