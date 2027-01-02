/**
 * Option 2 — Move 5B: Explicit Per-Run `RunActor` FSM + Structured `TaskSupervisor`.
 *
 * Replaces `Execution`'s implicit poll-loop split-brain and detached `void` async chains with:
 *  1. An explicit finite-state machine (`RunActorState`) and validated transition table
 *     (`canTransition`, `RunActor.transition`) preventing illegal phase/status splits.
 *  2. A structured per-run `TaskSupervisor` backed by `RunContext` (`trackTask` + chained
 *     `AbortController`s + timer registration) so zero untracked async jobs outlive `stop()`
 *     or `deleteRun()`, and `actor.drainAndDispose()` deterministically aborts + drains all
 *     in-flight jobs before hard-delete (`M-16` / `H-26`).
 *  3. Host-only planner control signal trust helpers (`M-47`) preventing untrusted worker
 *     `record_fact` calls from spoofing `det_lead` or `hop_checkpoint` control facts.
 *  4. Stateless per-run helpers extracted from `execution.ts`.
 *
 * fx-5 (Effect-Lite): teardown runs on the native `core/fx` `RunScope`. `RunContext` defers every
 * `registerResource()` onto its scope, so `drainAndDispose()` disposes run resources in strict LIFO
 * order (last registered — e.g. `run-state:cleanup` — first), and each supervised task's abort
 * links are owned by a per-task scope that detaches them when the task settles.
 *
 * C15 split: this file is the backward-compatible facade. The FSM + shared contracts live in
 * `orchestration/run-actor-types.ts`, the `TaskSupervisor` / rejection guard in
 * `orchestration/run-actor-state.ts` and the stateless run helpers in `orchestration/run-actor-helpers.ts`; every
 * public symbol is re-exported here unchanged. `RunActor` stays here.
 */
import { findings } from './storage/schema.ts'
import { and, eq } from 'drizzle-orm'
import { RunContext, type RunDrainReport, type RunResourceRegistration } from './run-context.ts'
import { sendAsHolder } from './assignment-claim.ts'
import { OnWorker } from './storage/assignment-machine.ts'
import type { Assignment, Run, Store } from './store.ts'
import { hiddenText, type HiddenText } from './core/redact/hidden-text.ts'
import { workerSubjectOf } from '../shared/worker-subject.ts'
import { TaskSupervisor } from './orchestration/run-actor-state.ts'
import {
  canTransition,
  InvalidRunTransitionError,
  isTerminalRunActorState,
  RUN_ACTOR_TRANSITIONS,
  type RunActorDisposeOptions,
  type RunActorOptions,
  type RunActorState,
  type RunActorTransitionRecord,
  type SpawnTaskOptions,
  type SupervisedTask,
  type TerminalRunActorState,
} from './orchestration/run-actor-types.ts'

export {
  canTransition,
  deriveRunActorState,
  InvalidRunTransitionError,
  isTerminalRunActorState,
  RUN_ACTOR_TRANSITIONS,
  TERMINAL_RUN_ACTOR_STATES,
} from './orchestration/run-actor-types.ts'
export type {
  OrphanedRejectionLogEntry,
  RunActorDisposeOptions,
  RunActorOptions,
  RunActorState,
  RunActorTransitionRecord,
  SpawnTaskOptions,
  SupervisedTask,
  TaskDrainResult,
  TerminalRunActorState,
  TrackedActiveRunChecks,
} from './orchestration/run-actor-types.ts'
export {
  installRunActorRejectionGuard,
  isOrphanedRunAbortError,
  TaskSupervisor,
} from './orchestration/run-actor-state.ts'
export {
  isExecutionRunTrackedActive,
  pauseRunsForKillSwitch,
  PHASE_A_FLOOR_MAX_WALL_CLOCK_MS,
  PHASE_A_FLOOR_MIN_WALL_CLOCK_MS,
  PHASE_A_FLOOR_WALL_CLOCK_SHARE,
  resolvePhaseAFloorWallClockMs,
  resolveRunTenantId,
} from './orchestration/run-actor-helpers.ts'

const DEFAULT_HISTORY_LIMIT = 64

export class RunActor {
  readonly runId: string
  readonly context: RunContext
  readonly supervisor: TaskSupervisor
  private currentState: RunActorState
  private readonly history: RunActorTransitionRecord[] = []
  private readonly maxHistory: number
  private draining = false
  private disposePromise: Promise<RunDrainReport> | null = null

  constructor(options: RunActorOptions) {
    this.context = options.context
    this.runId = options.context.runId
    this.supervisor = new TaskSupervisor(options.context)
    this.currentState = options.initialState ?? 'queued'
    this.maxHistory = Math.max(8, options.maxHistory ?? DEFAULT_HISTORY_LIMIT)
  }

  get state(): RunActorState {
    return this.currentState
  }

  get signal(): AbortSignal {
    return this.context.signal
  }

  get isTerminal(): boolean {
    return isTerminalRunActorState(this.currentState)
  }

  get isDraining(): boolean {
    return this.draining || this.disposePromise !== null || this.supervisor.isDraining || this.context.isDraining
  }

  /** True once the actor is draining, disposed, or its context has been aborted (R2-H-17). */
  get isDisposed(): boolean {
    return (
      this.draining
      || this.disposePromise !== null
      || this.supervisor.isDraining
      || this.context.isDisposed
      || this.context.isDraining
      || this.context.isAborted
    )
  }

  get activeTaskCount(): number {
    return this.supervisor.activeCount
  }

  get transitions(): ReadonlyArray<RunActorTransitionRecord> {
    return this.history
  }

  canTransitionTo(to: RunActorState): boolean {
    return canTransition(this.currentState, to)
  }

  /**
   * Perform a validated FSM state transition. Throws `InvalidRunTransitionError` if the edge
   * is illegal according to `RUN_ACTOR_TRANSITIONS`.
   */
  transition(to: RunActorState, reason = ''): RunActorState {
    if (!canTransition(this.currentState, to)) {
      throw new InvalidRunTransitionError(this.runId, this.currentState, to, reason)
    }
    const from = this.currentState
    this.currentState = to
    if (from !== 'paused' && to === 'paused') {
      void this.context.reconcileResourcesForState('paused')
    } else if (from === 'paused' && to !== 'paused') {
      if (!isTerminalRunActorState(to)) void this.context.reconcileResourcesForState('running')
    }
    this.history.push({ from, to, reason, at: Date.now() })
    if (this.history.length > this.maxHistory) {
      this.history.shift()
    }
    return this.currentState
  }

  /**
   * Synchronize actor state to `to`. Returns immediately if already in `to`, otherwise validates
   * via `transition(to, reason)`.
   */
  syncState(to: RunActorState, reason = ''): RunActorState {
    if (this.currentState === to) return this.currentState
    return this.transition(to, reason)
  }

  /**
   * Reconcile a non-terminal actor with a persisted SQLite state jump (e.g. `queued -> verifying`,
   * `recon -> verifying`, `investigating -> completed` after restore/skip) by walking the shortest
   * legal path in `RUN_ACTOR_TRANSITIONS`. Terminal actors are never mutated (caller must dispose
   * and mint a fresh actor on resume).
   */
  reconcileWithPersisted(to: RunActorState, reason = ''): RunActorState {
    if (this.currentState === to || this.isTerminal) return this.currentState
    if (canTransition(this.currentState, to)) {
      return this.transition(to, reason)
    }
    const queue: Array<{ state: RunActorState; path: RunActorState[] }> = [
      { state: this.currentState, path: [] },
    ]
    const visited = new Set<RunActorState>([this.currentState])
    while (queue.length > 0) {
      const current = queue.shift()!
      const nextStates = RUN_ACTOR_TRANSITIONS[current.state]
      if (!nextStates) continue
      for (const next of nextStates) {
        if (visited.has(next)) continue
        if (next === 'stopping' && to !== 'stopping') continue
        const nextPath = [...current.path, next]
        if (next === to) {
          for (let i = 0; i < nextPath.length; i += 1) {
            const hop = nextPath[i]!
            const hopReason = i === nextPath.length - 1 ? reason : `${reason || 'reconcile'}:hop`
            this.transition(hop, hopReason)
          }
          return this.currentState
        }
        visited.add(next)
        if (!isTerminalRunActorState(next)) {
          queue.push({ state: next, path: nextPath })
        }
      }
    }
    return this.currentState
  }

  /** Spawn a supervised async task bound to this run's `RunContext`. */
  spawn<T = void>(
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options?: SpawnTaskOptions,
  ): SupervisedTask<T> {
    return this.supervisor.spawn(label, fn, options)
  }

  /** Schedule a run-owned timer cleared automatically on stop/dispose. */
  scheduleTimer(label: string, delayMs: number, fn: () => void): () => void {
    return this.supervisor.scheduleTimer(label, delayMs, fn)
  }

  /** Register a disposable or pause-aware run resource on the underlying `RunContext`. */
  registerResource(name: string, disposeOrDescriptor: RunResourceRegistration): () => void {
    return this.context.registerResource(name, disposeOrDescriptor)
  }

  /** Register a raw Node timer on the underlying `RunContext`. */
  registerTimer(
    name: string,
    timer: ReturnType<typeof setTimeout> | ReturnType<typeof setInterval>,
  ): () => void {
    return this.context.registerTimer(name, timer)
  }

  /**
   * Deterministic teardown barrier:
   *  1. Transitions actor to `stopping` (if not already terminal/stopping).
   *  2. Aborts all supervised tasks & drains them via `TaskSupervisor` + `RunContext.drainAndDispose()`.
   *  3. Executes every registered disposer (vault RAM+disk eviction, OOB unsubscribe, lab stop, etc.).
   *  4. Settles actor into `terminalState` (default `'canceled'`).
   * Without `options.timeoutMs` a deadline review holding the drain window keeps its own registered budget; an explicit
   * `timeoutMs` is the caller's bound and cuts it there, also on a drain already in flight.
   */
  drainAndDispose(options: RunActorDisposeOptions = {}): Promise<RunDrainReport> {
    if (this.disposePromise) {
      if (options.timeoutMs !== undefined) void this.context.drainAndDispose(options.timeoutMs)
      return this.disposePromise.then(report => ({ ...report, alreadyDisposed: true }))
    }
    this.draining = true
    this.supervisor.markDraining()
    this.disposePromise = this.performDrainAndDispose(options)
    return this.disposePromise
  }

  private async performDrainAndDispose(options: RunActorDisposeOptions): Promise<RunDrainReport> {
    const terminalState: TerminalRunActorState = options.terminalState ?? 'canceled'
    const reason = options.reason ?? `run ${terminalState}`

    if (!this.isTerminal && this.currentState !== 'stopping') {
      if (canTransition(this.currentState, 'stopping')) {
        this.transition('stopping', reason)
      }
    }

    const abortError = this.context.abortError(`RunActor "${this.runId}" stopping (${reason}).`)
    this.supervisor.abortAll(abortError)
    this.context.abort(abortError)

    const report = await this.context.drainAndDispose(
      options.timeoutMs,
      options.timeoutMs === undefined ? 'honor_hold_budget' : 'cut_at_timeout',
    )

    if (!this.isTerminal && canTransition(this.currentState, terminalState)) {
      this.transition(terminalState, reason)
    }

    return report
  }
}

/** Bounded verification worker retry ceiling (`H-27`: 1 initial attempt + 1 retry). */
export const MAX_VERIFICATION_WORKER_ATTEMPTS = 2

/**
 * Record a verification or retest worker failure (`H-27`):
 *  - Verification workers retry up to `MAX_VERIFICATION_WORKER_ATTEMPTS` before marking `failed`.
 *  - Exhausted verification workers durably mark pending findings `inconclusive`.
 *  - Only the live claim may fail: a settled (e.g. `canceled`) or re-leased worker is left untouched, with no event.
 */
export function recordVerificationOrRetestFailure(
  storage: Store,
  run: Run,
  claimed: Assignment,
  eventPrefix: 'worker' | 'retest',
  failureLabel: HiddenText,
  msg: HiddenText,
): void {
  const isVerification = eventPrefix === 'worker' && claimed.phase === 'verification'
  const nextAttempt = (claimed.attempt ?? 0) + 1
  storage.transaction(() => {
    if (isVerification && nextAttempt < MAX_VERIFICATION_WORKER_ATTEMPTS) {
      const retried = sendAsHolder(storage, claimed, OnWorker.PutBack(), {
        attempt: nextAttempt,
        outcome: hiddenText`Attempt ${nextAttempt}/${MAX_VERIFICATION_WORKER_ATTEMPTS} failed (retrying): ${msg}`,
      })
      if (!retried.ok) return
      storage.event(
        run.id,
        'worker.retrying',
        hiddenText`${failureLabel} (attempt ${nextAttempt}/${MAX_VERIFICATION_WORKER_ATTEMPTS}); requeuing: ${msg}`,
        { assignmentId: claimed.id, attempt: nextAttempt, maxAttempts: MAX_VERIFICATION_WORKER_ATTEMPTS },
      )
      return
    }
    const failed = sendAsHolder(storage, claimed, OnWorker.Fail(), { attempt: nextAttempt, outcome: msg })
    if (!failed.ok) return
    storage.event(run.id, `${eventPrefix}.failed`, hiddenText`${failureLabel}: ${msg}`, {
      assignmentId: claimed.id,
      attempt: nextAttempt,
    })
    const subject = workerSubjectOf(claimed)
    if (isVerification && subject.kind === 'stored_proof') {
      const latestRun = storage.run(run.id)
      const rows = storage.db.select().from(findings).where(and(
        eq(findings.runId, run.id),
        eq(findings.goalRevision, claimed.goalRevision),
        eq(findings.replaySpecId, subject.replaySpecId),
      )).all()
      for (const row of rows) {
        if (row.finding.status !== 'pending') continue
        storage.updateProposedFinding(latestRun, row.id, {
          replaySpecId: subject.replaySpecId,
          verificationTier: null,
          finding: {
            status: 'inconclusive',
            reason: hiddenText`Verification failed after ${nextAttempt} attempts: ${msg}`,
            confidence: 'low',
          },
        })
      }
    }
  }, { behavior: 'immediate' })
}

export async function drainTimedOutRunActor(
  runId: string,
  timedOutActors: Map<string, RunActor>,
  timeoutMs = 2_500,
): Promise<RunDrainReport | null> {
  const lingering = timedOutActors.get(runId)
  if (!lingering) return null
  const drain = await lingering.supervisor.drain(timeoutMs)
  if (lingering.activeTaskCount === 0) timedOutActors.delete(runId)
  return {
    runId,
    aborted: true,
    alreadyDisposed: true,
    tasksTotal: drain.total,
    tasksDrained: drain.drained,
    tasksTimedOut: lingering.activeTaskCount,
    resourcesTotal: 0,
    resourcesDisposed: 0,
    resourceErrors: [],
    durationMs: drain.durationMs,
  }
}
