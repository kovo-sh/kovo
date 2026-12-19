/**
 * `Execution` run-lifecycle layer: run actors and supervised tasks, liveness emission, run
 * disposal/deletion, scheduler start/stop, checkpoints and lifecycle/planner tracing.
 */
import { ExecutionContract } from './execution-contract.ts'
import type { Run } from '../store.ts'
import { settleTerminalBoardMembers } from './run-wallclock-helper.ts'
import { emitRunLivenessViolations } from './execution-liveness.ts'
import {
  RunActor,
  deriveRunActorState,
  drainTimedOutRunActor,
  installRunActorRejectionGuard,
  isExecutionRunTrackedActive,
  resolveRunTenantId,
  teardownRunStaging,
  trackDetLeadFactForRun,
  type RunActorDisposeOptions,
  type SpawnTaskOptions,
  type SupervisedTask,
  type TerminalRunActorState,
} from '../run-actor.ts'
import type { RunDrainReport } from '../run-context.ts'
import { recordRunCompletedTelemetry } from './telemetry/telemetry-hooks.ts'
import { deferRunCleanup, settleOrReportAsync } from '../run-disposers.ts'
import { closeOwnedScopedBrowser, releaseScopedBrowserForRun } from './browser-lifecycle.ts'
import { disposePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { LinuxWorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { isLocalLabAllowed, readCanaryRelayConfig } from '../core/config/index.ts'
import { probeAndCleanupStaleUnixSocket } from '../runtime/lab/lab-socket-dir.ts'
import type { LabTargetHandle } from '../lab-runner.ts'
import type { Execution, ExecutionCheckpoint } from '../execution.ts'
import { resolve } from 'node:path'

const EXECUTION_SINGLETON_SYMBOL = Symbol.for('kovo.execution')
export function getExecutionRegistry(): Map<string, Execution> {
  const g = globalThis as Record<symbol, Map<string, Execution> | undefined>
  return (g[EXECUTION_SINGLETON_SYMBOL] ??= new Map<string, Execution>())
}
function unregisterExecutionInstance(directory: string, exec: ExecutionRunLifecycle): void {
  const key = resolve(directory)
  const reg = getExecutionRegistry()
  if (reg.get(key) === exec) reg.delete(key)
}

export abstract class ExecutionRunLifecycle extends ExecutionContract {
  /** Wake-loop liveness: settle terminal-assignment roster members, then run the emit-only checker on the same live set. */
  protected emitRunLiveness(run: Run): void {
    const live = new Set(this.active.keys()),
      emit = (id: string, k: string, m: string, d?: Record<string, unknown>) =>
        this.safeEvent(id, k, m, d)
    settleTerminalBoardMembers(this.board, run, live, emit)
    emitRunLivenessViolations(this.storage, run, live, this.livenessEmittedByRun, emit)
  }

  protected safeEvent(
    runId: string,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ): void {
    try {
      this.storage.event(runId, kind, message, detail)
    } catch {
      /* telemetry is best-effort */
    }
  }

  /** Return the active `RunActor` for `runId`, if initialized. */
  getRunActor(runId: string): RunActor | undefined {
    return this.actors.get(runId)
  }

  protected runTenantId(run: Pick<Run, 'id' | 'projectId'>): string | null {
    return resolveRunTenantId(this.storage, run)
  }

  protected trackDetLeadConsumed(factId: string): void {
    trackDetLeadFactForRun(this.storage, this.detLeadConsumedByRun, this.activeDetLeadRunId, factId)
  }

  protected trackMaintenance(task: Promise<unknown>): void {
    const tracked = task
      .catch(() => undefined)
      .finally(() => {
        this.maintenanceTasks.delete(tracked)
      })
    this.maintenanceTasks.add(tracked)
  }

  protected hasActiveRetest(runId: string): boolean {
    for (const job of this.active.values()) {
      if (job.assignment.runId === runId && job.assignment.phase === 'retest') return true
    }
    return false
  }

  protected scheduleRunDisposal(
    runId: string,
    terminalState: TerminalRunActorState,
    reason: string,
  ): Promise<RunDrainReport | null> {
    recordRunCompletedTelemetry(this.storage, runId)
    const p = this.disposeRun(runId, { terminalState, reason })
    this.trackMaintenance(p)
    return p
  }

  /**
   * Ensure a per-run `RunActor` + `RunContext` exists and owns structured resource disposal
   * (staging cleanup, capability vault RAM+disk eviction, OOB unsubscribe, persona refreshers,
   * lab target teardown, warm pool eviction, trace close, and timer cancellation).
   */
  protected ensureRunActor(runOrId: Run | string): RunActor {
    const runId = typeof runOrId === 'string' ? runOrId : runOrId.id
    const existing = this.actors.get(runId)
    if (existing) {
      if (
        !existing.isDisposed &&
        !existing.isTerminal &&
        existing.state !== 'stopping' &&
        !existing.signal.aborted
      ) {
        return existing
      }
      if (existing.context.isDisposed) {
        this.actors.delete(runId)
      } else {
        if (!this.disposingRuns.has(runId) && !existing.isDraining) {
          this.trackMaintenance(
            this.scheduleRunDisposal(runId, 'canceled', 'dispose stale actor').finally(() =>
              this.scheduleWake(),
            ),
          )
        }
        return existing
      }
    }

    let run: Run | undefined = typeof runOrId === 'string' ? undefined : runOrId
    if (!run) {
      try {
        run = this.storage.run(runId)
      } catch {
        run = undefined
      }
    }
    const tenantId = run ? this.runTenantId(run) : null
    const initialState = run ? deriveRunActorState(run) : 'queued'
    const existingCtx = this.runtime.getRunContext(runId)
    if (
      existingCtx &&
      (existingCtx.isAborted || existingCtx.isDraining) &&
      !existingCtx.isDisposed
    ) {
      if (!this.disposingRuns.has(runId)) {
        this.trackMaintenance(
          this.scheduleRunDisposal(runId, 'canceled', 'dispose aborted context').finally(() =>
            this.scheduleWake(),
          ),
        )
      }
      return new RunActor({ context: existingCtx, initialState })
    }
    const context =
      existingCtx && !existingCtx.isDisposed
        ? existingCtx
        : this.runtime.createRunContext(runId, { tenantId })
    const actor = new RunActor({ context, initialState })
    deferRunCleanup(
      runId,
      'scoped-browser:release',
      () => releaseScopedBrowserForRun(this.browser, runId),
      { parentSignal: actor.signal },
    ) // fx-2/fx-4: actor abort aborts the run scope's signal; ScopedBrowser contexts sit at the base of its LIFO stack
    actor.registerResource('staging:teardown', () =>
      teardownRunStaging({
        runId,
        storage: this.storage,
        broker: this.broker,
        stagingGrants: this.stagingGrants,
        stagingTaggedMutations: this.stagingTaggedMutations,
        stagingUntaggedSkipped: this.stagingUntaggedSkipped,
        stagingCleaned: this.stagingCleaned,
        stagingCreatedEntities: this.stagingCreatedEntities,
      }),
    )
    actor.registerResource('capability-vault:evict', () => {
      this.evictCapabilityVault(runId)
    })
    actor.registerResource('persona-auth:stop', () => {
      this.personaAuth.stopRunRefreshers(runId, 'run')
      this.runAuthStarted.delete(runId)
      const inflight = this.runAuthInFlight.get(runId)
      if (inflight) {
        try {
          inflight.abort()
        } catch {
          /* ignore */
        }
        this.runAuthInFlight.delete(runId)
      }
    })
    actor.registerResource('lab:stop', {
      holdIn: ['running', 'paused', 'budget_paused', 'waiting'],
      dispose: () => this.stopRunLabTarget(runId),
    })
    const evictWarmPool = async (kind: string) => {
      await settleOrReportAsync(
        runId,
        kind,
        async () => {
          await this.backend.evictRunWarmPool?.(runId)
        },
        (id, k, m, d) => this.safeEvent(id, k, m, d),
      )
    }
    actor.registerResource('warm-pool:evict', {
      holdIn: ['running'],
      suspend: () => evictWarmPool('warm_pool.suspend'),
      dispose: () => evictWarmPool('warm_pool.evict'),
    })
    actor.registerResource('oob:canary-unsubscribe', {
      holdIn: ['running', 'paused', 'budget_paused', 'waiting'],
      dispose: () => {
        try {
          this.canaryBroker.unsubscribeRun(runId)
        } catch {
          /* ignore */
        }
      },
    })
    // `cleanupRunState` also purges broker jars + derived custody budgets (one teardown, never a second resource).
    actor.registerResource('run-state:cleanup', async () => {
      await this.cleanupRunState(runId, actor)
    })

    this.actors.set(runId, actor)
    return actor
  }

  /** Spawn a structured async job bound to the run's `RunActor` + `TaskSupervisor`. */
  protected spawnRunTask<T = void>(
    runId: string,
    label: string,
    fn: (signal: AbortSignal) => Promise<T> | T,
    options?: SpawnTaskOptions,
  ): SupervisedTask<T> {
    return this.ensureRunActor(runId).spawn(label, fn, options)
  }

  /** Run a background action (e.g. subdomain discovery) supervised by `RunActor` + `TaskSupervisor`. */
  runSupervisedBackgroundTask(
    runId: string,
    label: string,
    fn: (signal: AbortSignal) => Promise<void>,
  ): Promise<void> {
    return this.spawnRunTask(runId, label, fn).promise.then(() => undefined)
  }

  /** True when `runId` has any tracked in-flight actor task, worker, planner, lane, or drain. */
  isRunTrackedActive(runId: string): boolean {
    return isExecutionRunTrackedActive(
      runId,
      this as unknown as Parameters<typeof isExecutionRunTrackedActive>[1],
    )
  }

  protected evictCapabilityVault(runId: string): void {
    this.capabilityVaults.delete(runId)
    disposePrincipalCustodyStore(runId, this.storage.directory)
  }

  /**
   * Deterministically abort + drain all supervised jobs and dispose the run's `RunContext`
   * (evicting `capabilityVaults` RAM + disk, unsubscribing OOB, and releasing lab/auth resources).
   */
  disposeRun(runId: string, options: RunActorDisposeOptions = {}): Promise<RunDrainReport | null> {
    const inflight = this.disposingRuns.get(runId)
    if (inflight) return inflight
    const work = (async () => {
      const actor = this.actors.get(runId)
      let report: RunDrainReport | null = null
      if (actor) {
        report = await actor.drainAndDispose(options)
        if (this.actors.get(runId) === actor) this.actors.delete(runId)
        if (report.tasksTimedOut > 0 && actor.activeTaskCount > 0)
          this.timedOutActors.set(runId, actor)
        else this.timedOutActors.delete(runId)
      } else if (this.timedOutActors.has(runId)) {
        report = await drainTimedOutRunActor(runId, this.timedOutActors, options.timeoutMs)
      } else if (this.runtime.getRunContext(runId)) {
        report = await this.runtime.disposeRunContext(runId, options.timeoutMs)
      }
      // A fresh actor drain already ran warm-pool / vault / run-state / OOB teardown in its LIFO scope (even on task
      // timeout); only a no-actor run or an already-disposed actor's residual state needs the direct teardown below.
      if (actor && report && !report.alreadyDisposed) return report
      if (!actor) {
        await settleOrReportAsync(
          runId,
          'warm_pool.evict',
          async () => {
            await this.backend.evictRunWarmPool?.(runId)
          },
          (id, k, m, d) => this.safeEvent(id, k, m, d),
        )
      }
      this.evictCapabilityVault(runId)
      await this.stopRunLabTarget(runId)
      await this.cleanupRunState(runId)
      try {
        this.canaryBroker.unsubscribeRun(runId)
      } catch {
        /* ignore */
      }
      return report
    })().finally(() => {
      if (this.disposingRuns.get(runId) === work) this.disposingRuns.delete(runId)
    })
    this.disposingRuns.set(runId, work)
    return work
  }

  /**
   * R7 run-delete disposal (`DeleteExecutionControl.forgetDeletedRun`): drops the per-run state deliberately retained
   * past `disposeRun` — the OOB drain summary and the verifier's OOB carriers, custody boundaries and promotion outbox.
   * Called by the guarded run/project delete paths once the run's rows are gone; never on a live run.
   */
  forgetDeletedRun(runId: string): void {
    this.lastOobDrain.delete(runId)
    this.verifier.clearOobCarriers(runId)
  }

  /** The in-flight / settled `start()` (null when stopped): `start()` is idempotent and shares it. */
  private startup: Promise<void> | null = null

  /**
   * Start the scheduler. Resolves once the OOB canary collector is bound: a `local-lab`-enabled process (operator
   * opt-in) or an explicitly configured listener binds BEFORE the first wake, so no dispatched run ever mints an
   * unreachable canary. The broker binds `KOVO_CANARY_HOST` / `KOVO_CANARY_PORT` / `KOVO_CANARY_PUBLIC_URL` when set,
   * else strict loopback `127.0.0.1:0`. A local-lab bind failure rejects and never starts the scheduler (fail closed).
   * `KOVO_CANARY_RELAY_SOCKET` also binds the attested AF_UNIX relay listener (`af_unix_relay`); an invalid value
   * rejects before anything starts, and a live foreign holder of the path is a bind failure.
   */
  start(): Promise<void> {
    if (this.startup) return this.startup
    this.stopped = false
    this.releaseRejectionGuard ??= installRunActorRejectionGuard()
    try {
      this.storage.session.ensureHighConcurrencyPragmas()
    } catch {
      /* pragmas are best-effort */
    }
    let relaySocketPath: string | null
    try {
      relaySocketPath = readCanaryRelayConfig().relaySocketPath
    } catch (err) {
      this.startup = Promise.reject(err instanceof Error ? err : new Error(String(err)))
      return this.startup
    }
    const localLab = isLocalLabAllowed()
    if (!localLab && !this.isCanaryListenerConfigured() && relaySocketPath === null) {
      this.startScheduler()
      this.startup = Promise.resolve()
      return this.startup
    }
    this.startup = this.bindCanaryListeners(relaySocketPath).then(
      () => this.startScheduler(),
      (err: unknown) => {
        const reason = err instanceof Error ? err.message : String(err)
        if (localLab)
          throw new Error(`local-lab OOB canary listener failed to bind: ${reason}`, {
            cause: err,
          })
        console.error(`[kovo] configured OOB canary listener failed to bind: ${reason}`)
        this.startScheduler()
      },
    )
    return this.startup
  }

  /** Bind the canary listeners, first reclaiming a dead holder's stale relay socket (a live holder fails the bind). */
  private async bindCanaryListeners(relaySocketPath: string | null): Promise<void> {
    const enableDns = this.isCanaryDnsConfigured()
    if (relaySocketPath === null) {
      await this.canaryBroker.startListener({ enableDns })
      return
    }
    const probe = await probeAndCleanupStaleUnixSocket(relaySocketPath)
    if (probe.kind === 'live')
      throw new Error(`OOB relay socket ${relaySocketPath} is held by another live listener`)
    const { internalSentinel } = await this.canaryBroker.startListener({
      enableDns,
      relaySocketPath,
    })
    // The broker co-binds its internal sentinel beside the relay only on a verified private OS address (surfaced).
    if (internalSentinel.kind === 'bound')
      console.info(
        `[kovo] canary_broker.internal_sentinel.co_bound_with_relay source=${internalSentinel.source} ` +
          `address=${internalSentinel.address} tls=${internalSentinel.tls}`,
      )
    else
      console.warn(
        `[kovo] canary_broker.internal_sentinel.unavailable_with_relay reason=${internalSentinel.reason}`,
      )
  }

  /** Wake subscription, safety / reclaim timers and the first wake (a stop that raced the bind starts nothing). */
  private startScheduler(): void {
    if (this.stopped || this.safetyTimer) return
    this.unsubWake = this.storage.onWake(() => this.scheduleWake())
    this.safetyTimer = setInterval(() => this.wake(), 2_000)
    this.safetyTimer.unref()
    const reclaim = () => {
      void this.runtime
        .reapStartupLabContainers({ labRunner: this.labRunner })
        .catch(() => undefined)
      if (this.backend instanceof LinuxWorkerBackend) {
        void this.backend.reclaimInactive().catch(() => {
          /* retry on next cycle */
        })
      }
    }
    reclaim()
    this.reclaimTimer = setInterval(reclaim, 30_000)
    this.reclaimTimer.unref()
    this.scheduleWake()
  }

  /** Dispose and forget one assignment's persona session clones (cancel, re-grant, Gate-6 retest, stop). */
  protected disposeWorkerSessionClones(assignmentId: string): void {
    const tracked = this.workerSessionClones.get(assignmentId)
    if (!tracked) return
    this.workerSessionClones.delete(assignmentId)
    for (const entry of tracked) entry.clone.dispose()
  }

  /** R7: dispose every persona session clone still tracked for `runId` (failed/aborted/reaped jobs). */
  protected disposeRunWorkerSessionClones(runId: string): void {
    for (const [assignmentId, tracked] of [...this.workerSessionClones]) {
      if (tracked.some(entry => entry.runId === runId))
        this.disposeWorkerSessionClones(assignmentId)
    }
  }

  stop(): Promise<void> {
    if (this.stopPromise) return this.stopPromise
    this.stopPromise = this.performStop()
    return this.stopPromise
  }

  private async performStop() {
    this.stopped = true
    this.startup = null
    unregisterExecutionInstance(this.storage.directory, this)
    this.unregisterRuntimeDisposer?.()
    this.unregisterRuntimeDisposer = null
    this.unsubKillSwitch?.()
    this.unsubKillSwitch = null
    try {
      const runIds = new Set<string>([
        ...[...this.active.values()].map(job => job.assignment.runId),
        ...this.actors.keys(),
        ...this.laneStartedAt.keys(),
        ...this.laneWallByRun.keys(),
        ...this.agenticFloorDispatchedAt.keys(),
      ])
      for (const runId of runIds) {
        try {
          this.recordFloorMetrics(runId, 'finalize')
        } catch {
          /* metrics are best-effort */
        }
        try {
          this.recordAssignmentMetrics(runId, 'finalize')
        } catch {
          /* metrics are best-effort */
        }
      }
    } catch {
      /* store may be unavailable during teardown */
    }

    this.wakeScheduled = false
    this.unsubWake?.()
    this.unsubWake = undefined
    if (this.safetyTimer) {
      clearInterval(this.safetyTimer)
      this.safetyTimer = undefined
    }
    if (this.reclaimTimer) {
      clearInterval(this.reclaimTimer)
      this.reclaimTimer = undefined
    }

    // Abort & drain every active RunActor + RunContext deterministically before clearing residual state.
    const activeActors = [...this.actors.values()]
    this.actors.clear()
    await Promise.allSettled([
      ...activeActors.map(actor =>
        actor.drainAndDispose({ terminalState: 'canceled', reason: 'execution stopped' }),
      ),
      ...this.disposingRuns.values(),
      ...this.maintenanceTasks,
    ])
    this.disposingRuns.clear()

    // Tear down any remaining staging grants not covered by an actor.
    for (const runId of [...this.stagingGrants.keys()]) {
      await teardownRunStaging({
        runId,
        storage: this.storage,
        broker: this.broker,
        stagingGrants: this.stagingGrants,
        stagingTaggedMutations: this.stagingTaggedMutations,
        stagingUntaggedSkipped: this.stagingUntaggedSkipped,
        stagingCleaned: this.stagingCleaned,
        stagingCreatedEntities: this.stagingCreatedEntities,
      })
    }

    for (const job of this.active.values()) job.controller.abort()
    for (const task of this.coordinator.values()) task.controller.abort()
    for (const task of this.threatModeling.values()) task.controller.abort()
    for (const task of this.plannerTasks.values()) task.controller.abort()
    try {
      await this.backend.closeWarmPool?.()
    } catch {
      /* teardown is best-effort */
    }
    await closeOwnedScopedBrowser(this.browser, this.ownsBrowser) // terminate pooled Chromium + EgressLoopbackProxy so the process can exit
    for (const assignmentId of [...this.workerSessionClones.keys()])
      this.disposeWorkerSessionClones(assignmentId)
    for (const runId of [...this.capabilityVaults.keys()]) {
      this.evictCapabilityVault(runId)
      try {
        this.canaryBroker.unsubscribeRun(runId)
      } catch {
        /* ignore */
      }
    }
    const labRunIds = this.runState.runIds()
    this.runState.clear({
      onDetLeadConsumedIds: ids => {
        for (const factId of ids) this.detLeadConsumed.delete(factId)
      },
    })
    this.detLeadConsumed.clear()
    this.warm.clear()
    this.personaAuth.stopAll()
    if (this.ownsLabRunner) {
      await this.labRunner.stopAll().catch(() => undefined)
    } else {
      await Promise.allSettled(labRunIds.map(runId => this.stopRunLabTarget(runId)))
    }
    await this.canaryBroker.stopListener().catch(() => undefined)
    const releaseGuard = this.releaseRejectionGuard
    this.releaseRejectionGuard = null
    try {
      releaseGuard?.()
    } catch {
      /* ignore */
    }
  }

  /** The run's live lab target; LabRunner's per-run record is the single source of truth (no shadow copy). */
  getLabTargetHandle(runId: string): LabTargetHandle | undefined {
    return this.labRunner.getTarget(runId)
  }

  /**
   * Idempotent run-end lab teardown over LabRunner's per-run record. A boot in flight is left alone: its
   * launcher re-checks run liveness after boot and stops the stack itself, so we never drop a launch profile mid-boot.
   */
  private async stopRunLabTarget(runId: string): Promise<void> {
    if (this.labRunner.supervisor.isBooting(runId) || !this.labRunner.getTarget(runId)) return
    await settleOrReportAsync(
      runId,
      'lab.stop',
      () => this.labRunner.stopLabTarget(runId),
      (id, k, m, d) => this.safeEvent(id, k, m, d),
    )
  }

  /**
   * Best-effort checkpoint notification. Checkpoints are boundary-only and must never run inside
   * an open SQLite transaction (VACUUM INTO), so callers invoke this after their transaction.
   */
  private notifyCheckpoint(runId: string, checkpoint: ExecutionCheckpoint) {
    // When Phase A deterministic floor is still in flight (e.g. overlapped with code_audit), defer
    // `post-floor` until `startDeterministicLane` settles so snapshots capture completed floor.
    if (checkpoint === 'post-floor' && this.agenticLaneJobs.has(runId)) return
    if (!this.onCheckpoint) return
    try {
      this.onCheckpoint({ runId, checkpoint })
    } catch {
      /* snapshot capture is best-effort; never disturb the engine */
    }
  }

  protected scheduleWake() {
    if (this.stopped || this.wakeScheduled) return
    this.wakeScheduled = true
    queueMicrotask(() => {
      this.wakeScheduled = false
      if (this.stopped) return
      this.wake()
    })
  }
}
