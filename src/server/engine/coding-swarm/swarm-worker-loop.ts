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
 *     never a sibling nor the run. An attempt sibling whose own lead another attempt proved is aborted the same way by
 *     the host (status `sibling_confirmed`, never counted as the Root's). Either settles through the same path as any other exit (attempt slot freed, the board
 *     leads it still claims reopened, report queued).
 *   - Root messages are targeted board notes (`SwarmBoard.postMessage`); a child reads them through its O(N) scoped
 *     board view before its next turn, in the same session (its KV-cached prefix stays byte-identical). One no turn of
 *     the child read before it settled is listed in its report (`undelivered_messages=#N`), never silently dropped.
 *   - `events` (`root-worker-events.ts`) pushes each settled report to the Root and holds a parked Root until one arrives.
 *   - Every report carries raw per-child facts `{ workerId, area, status, turns, wireHops, proves, confirmed,
 *     elapsedSec }`, host-counted at the child's own runtime / board seams, never model claims.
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
 * One `SwarmBoard` is the run's only board: the pool's `listen()` binding lets a parked Root re-read it on every event
 * (the passive run-facts ledger drains the same log).
 */
import { join } from 'node:path'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../../core/budgets/run-safety-budgets-swarm.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { keep } from '../../interlock/memory.ts'
import {
  errorSummary,
  workerLeasesOf,
  hostOnlyPlaneOf,
  openSwarmWorkspace,
  type WorkerLeases,
  type SwarmWorkspace,
} from './run-artifacts.ts'
import { renderRootWorkerBrief } from './coordinator-prompts.ts'
import { isActive, Landed, Life, lifeMachine, On, stopAskedOf } from './worker-life-machine.ts'
import { absorbProviderOutages, type RunOutageAccount } from './root-provider-outage.ts'
import { messagesPast } from './board-read-cursors.ts'
import { refusedWriteLeadSink, type RefusedWriteFrontier } from './refused-write-lead.ts'
import type { RootStopWorkerOutcome, RootWorkerSpec } from './root-orchestration.ts'
import { RootWorkerEvents, type LiveWorkerCounters } from './root-worker-events.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard } from './swarm-board.ts'
import { stoppedWorkerHoldsNoClaim } from './swarm-contracts.ts'
import { PEAK_CONCURRENCY_COUNTER, SWARM_COORDINATOR_CONVERSATION_ID } from './types.ts'
import { childFailureDisposition, describeFailure, failureCausesOf } from './worker-failure.ts'
import { buildProverForkHandoffText, type WorkerContext } from './worker-context-fork.ts'
import { AttemptGroupForks } from './worker-prefix-fork.ts'
import { runMinimalCodingWorker } from './worker-loop.ts'
import { startWorkerTimeline, type WorkerTimeline } from './worker-timeline.ts'
import { withWorkerIdentity } from './seam-worker-identity.ts'
import {
  requestedStopSummary,
  sessionStopCause,
  type SwarmWorkerStatus,
  workerStatusOf,
  WorkerStopRequest,
  type WorkerStopCause,
} from './worker-stop-cause.ts'
import type { MinimalSwarmRuntime, SwarmLlmPort, SwarmRunLedger } from './worker-loop.ts'

/** Board identity of the Root (its own posts and messages never wake it). */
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

/** The context a child's session opens on: a fork of a prover reads `brief`, the one it was launched with, in its handoff. */
function sessionContextOf(context: WorkerContext, brief: string): WorkerContext {
  if (context.kind !== 'forked' || context.fork.snapshot.parentKind === 'auditor') return context
  const { snapshot, handoff } = context.fork
  const text = buildProverForkHandoffText(snapshot.workerId, brief)
  return { ...context, fork: { snapshot, handoff: `${handoff}\n\n${text}` } }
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

/** One launched sub-worker and what the host counts of it. Where it stands is its `Life`, which only the pool's `lives` holds. */
interface PoolWorker {
  readonly spec: RootWorkerSpec
  readonly startedMs: number
  turns: number
  /** This child's own abort (a `WorkerStopRequest`); its session runs on `signal`. */
  readonly controller: AbortController
  /** `AbortSignal.any([runSignal, controller.signal])`. */
  readonly signal: AbortSignal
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
  private readonly lives
  /** The settled reports and wakes the Root's session reads. */
  readonly events: RootWorkerEvents
  /** Peak live agents so far (the Root is agent #1 from boot). */
  private peakAgents = 0
  /** KOVO-NEXT-P3: pass@k siblings forked over one verified KV prefix; settling a sibling's own lead cancels it. */
  private readonly forks: AttemptGroupForks

  constructor(o: SwarmWorkerPoolOptions) {
    this.o = o
    this.runtime = o.rt.hostRuntime
    this.forks = new AttemptGroupForks(o.counter)
    this.lives = keep(lifeMachine, {
      born: Life.Unknown(),
      together: (workerId, from, to) => this.onLifeChange(workerId, from, to),
      tools: { runtime: this.runtime },
      crashed: (_, error) => o.failRun(error),
    })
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
      this.events.wake()
    })
    o.board.leads.listenSeals(() => this.events.wake())
  }

  /** A stop lands by aborting the worker's own signal, in the same step. */
  private onLifeChange(workerId: string, from: Life, to: Life): void {
    if (from.kind === to.kind) return
    if (to.kind === 'StopWaits') this.o.counter('worker.stop_deferred_active_settlement')
    if (to.kind !== 'Stopping') return
    if (to.landed !== 'at_once') this.o.counter(Landed.say(to.landed))
    this.workers.get(workerId)?.controller.abort(to.request)
  }

  /** Every running sub-worker, in launch order. */
  private running(): PoolWorker[] {
    return [...this.workers.values()].filter(w => this.isRunning(w.spec.workerId))
  }

  /** Running sub-workers (the Root's `active_children`). */
  get busy(): number {
    return this.running().length
  }

  /** Container leases of the Root and the running sub-workers. */
  workerLeases(): WorkerLeases {
    return workerLeasesOf(
      this.o.rt.workspaces,
      COORDINATOR_BOARD_ID,
      this.running().map(w => w.spec.workerId),
    )
  }

  /** Settled sub-worker reports not handed to the Root yet (its `uncollected_reports`). */
  get uncollected(): number {
    return this.events.queued
  }

  isRunning(workerId: string): boolean {
    return isActive(this.lives.read(workerId))
  }

  /**
   * Start one admitted sub-worker NOW (`RootOrchestrator` already checked `max_children`, claimed any attempt slot
   * and recorded `spawned`); its slot is freed and `stopped` recorded when it settles.
   */
  launch(spec: RootWorkerSpec): void {
    const { counter } = this.o
    if (this.lives.read(spec.workerId).kind !== 'Unknown')
      throw new Error(`SwarmWorkerPool: worker id '${spec.workerId}' was already launched`)
    const group = this.o.board.attemptGroupOf(spec.workerId)
    if (group !== null)
      this.forks.join(group, spec.workerId, {
        isSettledBy: c => this.o.board.leads.isSettledBy(spec.lead, c),
        cancel: reason =>
          void this.requestStop(spec.workerId, new WorkerStopRequest('sibling_confirmed', reason)),
      })
    const controller = new AbortController()
    const signal = AbortSignal.any([this.o.signal, controller.signal])
    const sessionId = this.sessionIdOf(spec.workerId)
    const w: PoolWorker = {
      spec,
      startedMs: this.runtime.wallNow(),
      turns: 0,
      controller,
      signal,
      wireHops: 0,
      proves: 0,
      confirmed: 0,
      summary: '',
      timeline: startWorkerTimeline(this.o, spec, sessionId, signal),
      done: Promise.resolve(),
    }
    this.workers.set(spec.workerId, w)
    this.tell(spec.workerId, On.Launched())
    this.events.started(spec.workerId)
    this.notePeak(1 + this.busy)
    counter('worker.started')
    w.done = this.runWorker(w)
  }

  /**
   * `stop_worker`: abort ONE running child's own signal (siblings and the run signal untouched). The child settles
   * through `runWorker` as usual (attempt slot freed, `stopped` recorded, report queued, the Root woken). A stop landing
   * mid prove round aborts once that round settles, never past the run deadline (`worker-life-machine.ts`).
   */
  stop(workerId: string, reason: string): RootStopWorkerOutcome {
    const outcome = this.requestStop(workerId, new WorkerStopRequest('stopped_by_root', reason))
    if (outcome === 'stop_requested') this.o.counter('worker.stop_requested_by_root')
    return outcome
  }

  /** Abort one running child for `request`; the first request names the cause. */
  private requestStop(workerId: string, request: WorkerStopRequest): RootStopWorkerOutcome {
    const deadlineMs = this.o.deadlineMs()
    const patience =
      deadlineMs === null
        ? ({ kind: 'until_the_round_ends' } as const)
        : ({ kind: 'at_most', ms: deadlineMs - this.runtime.wallNow() } as const)
    const asked = this.lives.send(workerId, On.Stop({ request, patience }))
    return asked.ok ? 'stop_requested' : asked.error
  }

  /** Facts of every running sub-worker. */
  activeFacts(): LiveWorkerCounters[] {
    return this.running().map(w => this.facts(w, 'running'))
  }

  /**
   * Await every running sub-worker while the run is live; once the run signal is aborted, the rest of the unwind is
   * bounded by the registered flush grace (a child still running then is abandoned: counted, no longer running, never
   * awaited again).
   */
  async drain(): Promise<void> {
    const { signal, counter } = this.o
    while (this.busy > 0 && !signal.aborted) await settledOrAborted(this.settleRunning(), signal)
    if (this.busy === 0) return
    if (await settledWithin(this.runtime, this.settleRunning(), SWARM_DRAIN_FLUSH_GRACE_MS)) return
    // Abandoned once: a later drain (the engine's `finally`) never waits a second grace on the same wedged child.
    counter('worker.drain_grace_expired', this.busy)
    for (const w of this.running()) {
      w.timeline.stopped(this.abortCause(w), w.summary, w.timeline.heldLeads())
      this.tell(w.spec.workerId, On.Ended())
    }
  }

  /** Drop all run-scoped state (after `drain()`): an abandoned child settling later never writes to the disposed board. */
  dispose(): void {
    for (const workerId of this.lives.known()) this.tell(workerId, On.RunOver())
    this.workers.clear()
    this.events.dispose()
  }

  /** Every currently running child settled (launches made meanwhile are awaited by the caller's next loop). */
  private async settleRunning(): Promise<void> {
    await Promise.all(this.running().map(w => w.done))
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
      const brief = renderRootWorkerBrief(workerId, w.spec)
      const result = await runMinimalCodingWorker({
        // C93 M1: the worker's sends / rounds carry its own broker assignment (jar budget + quiesce bucket).
        rt: this.meteredRuntime(
          w,
          withWorkerIdentity(
            o.rt,
            workerId,
            w.signal,
            session.signal,
            refusedWriteLeadSink(o.board, o.refusedWrites, workerId, o.counter),
          ),
        ),
        llm: this.meteredLlm(w),
        board: o.board,
        ledger: o.ledger,
        workerId,
        area,
        target: o.target,
        role: {
          kind: 'subworker',
          duty: w.spec.duty,
          brief,
          context: sessionContextOf(w.spec.context, brief),
        },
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
        // A throw after the run's (or its own) abort, e.g. an aborted workspace open, is the stop itself.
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
      this.tell(workerId, On.SessionEnded())
      const asked = stopAskedOf(this.lives.read(workerId)) // a stop asked from here on no longer ends it
      try {
        await workspace?.release()
      } catch (err) {
        // A failed release never strands the child's attempt slot / report: counted, then the child settles as usual.
        o.counter('worker.workspace_release_failed')
        w.summary ||= errorSummary(err)
      }
      if (asked !== null && cause.kind === asked.kind)
        w.summary = requestedStopSummary(asked, w.summary)
      this.settle(w, cause)
    }
  }

  private sessionIdOf(workerId: string): string {
    return `${this.o.sessionPrefix}:${workerId}`
  }

  /** An aborted child: who asked for its stop when only that fired, else the run's `aborted`. */
  private abortCause(w: PoolWorker): WorkerStopCause {
    const asked = stopAskedOf(this.lives.read(w.spec.workerId))
    return asked !== null && !this.o.signal.aborted
      ? { kind: asked.kind }
      : { kind: 'run_stopped', status: 'aborted' }
  }

  /** Record a settled child: attempt slot freed, `stopped` on the board (its claims reopen), report queued, Root woken. */
  private settle(w: PoolWorker, cause: WorkerStopCause): void {
    const o = this.o
    const { workerId } = w.spec
    if (!this.lives.send(workerId, On.Ended()).ok) return // the run is over, and its board with it
    o.board.releaseAttempt(workerId)
    this.forks.leave(workerId)
    const held = w.timeline.heldLeads()
    const facts = this.facts(w, workerStatusOf(cause))
    o.board.recordWorkerLifecycle(workerId, { phase: 'stopped', cause })
    o.counter('worker.settled')
    o.counter(`worker.stop.${facts.status}`)
    this.noteUndeliveredMessages(w)
    w.timeline.stopped(cause, w.summary, held)
    this.events.settled({ ...facts, summary: w.summary })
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

  private facts(w: PoolWorker, status: SwarmWorkerStatus): LiveWorkerCounters {
    const elapsedSec = Math.round((this.runtime.wallNow() - w.startedMs) / 1000)
    const { turns, wireHops, proves, confirmed } = w
    const { workerId, area } = w.spec
    return { workerId, area, status, turns, wireHops, proves, confirmed, elapsedSec }
  }

  /** An event its life never refuses at that point: a refusal is a bug of ours. */
  private tell(workerId: string, event: On): void {
    unwrapOrThrow(this.lives.send(workerId, event), no => new Error(`${workerId}: ${no}`))
  }

  /** One proof round of the worker: a stop that waits for it lands before the worker reads its outcome. */
  private async duringRound<T>(workerId: string, round: () => Promise<T>): Promise<T> {
    this.tell(workerId, On.RoundStarted())
    try {
      return await round()
    } finally {
      this.tell(workerId, On.RoundEnded())
    }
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
          if (input.dryRun === true) return kernel.runProofScript(input) // a static preflight, not a round
          const { workerId } = w.spec
          const out = await this.duringRound(workerId, () => kernel.runProofScript(input))
          w.proves += 1
          w.wireHops += out.timeline?.length ?? 0
          this.events.progressed(workerId)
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
        const isForked = req.conversation?.forkedFrom !== undefined
        forks.observeRequest(w.spec.workerId, req.messages, isForked) // attempt siblings: byte-identical KV prefix or throw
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
