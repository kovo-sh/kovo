/**
 * `Execution` run-lifecycle helpers: run actors and supervised tasks, liveness emission, run
 * disposal/deletion, scheduler start/stop, canary listener configuration and floor/assignment metrics.
 */
import type { ExecutionContext } from './execution-contract.ts'
import type { Run } from '../store.ts'
import { redact } from '../redact.ts'
import { emitRunLivenessViolations } from './execution-liveness.ts'
import {
  RunActor,
  deriveRunActorState,
  drainTimedOutRunActor,
  installRunActorRejectionGuard,
  recordRunAssignmentMetrics,
  recordRunFloorMetrics,
  resolveRunTenantId,
  teardownRunStaging,
  trackDetLeadFactForRun,
  type RunActorDisposeOptions,
  type TerminalRunActorState,
} from '../run-actor.ts'
import type { RunDrainReport } from '../run-context.ts'
import { TIER2_JUDGED_DRAIN_HOLD_MS } from '../run-safety-budgets.ts'
import { recordRunCompletedTelemetry } from './telemetry/telemetry-hooks.ts'
import { deferRunCleanup, settleOrReportAsync } from '../run-disposers.ts'
import { closeOwnedScopedBrowser, releaseScopedBrowserForRun } from './browser-lifecycle.ts'
import { disposePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { LinuxWorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import { isLocalLabAllowed, readCanaryRelayConfig } from '../core/config/index.ts'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { probeAndCleanupStaleUnixSocket } from '../runtime/lab/lab-socket-dir.ts'
import type { AssignmentThroughputMetrics } from './assignments/exec-dispatch.ts'
import type { Execution } from '../execution.ts'
import { resolve } from 'node:path'

const EXECUTION_SINGLETON_SYMBOL = Symbol.for('kovo.execution')
export function getExecutionRegistry(): Map<string, Execution> {
  const g = globalThis as Record<symbol, Map<string, Execution> | undefined>
  return (g[EXECUTION_SINGLETON_SYMBOL] ??= new Map<string, Execution>())
}
function unregisterExecutionInstance(directory: string, exec: ExecutionContext): void {
  const key = resolve(directory)
  const reg = getExecutionRegistry()
  if (reg.get(key) === exec) reg.delete(key)
}

export function isCanaryDnsConfigured(): boolean {
  return Boolean(
    defaultRuntimeEnv().env.KOVO_CANARY_DNS_HOST ||
    defaultRuntimeEnv().env.KOVO_CANARY_DNS_PORT ||
    defaultRuntimeEnv().env.KOVO_CANARY_DNS_DOMAIN,
  )
}

export function isCanaryListenerConfigured(): boolean {
  return Boolean(
    defaultRuntimeEnv().env.KOVO_CANARY_PUBLIC_URL ||
    defaultRuntimeEnv().env.KOVO_CANARY_BASE_URL ||
    defaultRuntimeEnv().env.KOVO_CANARY_PORT ||
    defaultRuntimeEnv().env.KOVO_CANARY_ENABLE === '1' ||
    isCanaryDnsConfigured(),
  )
}

/** Wake-loop liveness: run the emit-only checker on the live assignment set. */
export function emitRunLiveness(ctx: ExecutionContext, run: Run): void {
  const live = new Set(ctx.active.keys()),
    emit = (id: string, k: string, m: string, d?: Record<string, unknown>) =>
      ctx.safeEvent(id, k, m, d)
  emitRunLivenessViolations(ctx.storage, run, live, ctx.livenessEmittedByRun, emit)
}

export function safeExecutionEvent(
  ctx: Pick<ExecutionContext, 'storage'>,
  runId: string,
  kind: string,
  message: string,
  detail?: Record<string, unknown>,
): void {
  try {
    ctx.storage.event(runId, kind, message, detail)
  } catch {
    /* telemetry is best-effort */
  }
}

export function runTenantId(
  ctx: ExecutionContext,
  run: Pick<Run, 'id' | 'projectId'>,
): string | null {
  return resolveRunTenantId(ctx.storage, run)
}

export function trackDetLeadConsumed(ctx: ExecutionContext, factId: string): void {
  trackDetLeadFactForRun(ctx.storage, ctx.detLeadConsumedByRun, ctx.activeDetLeadRunId, factId)
}

export function trackMaintenance(ctx: ExecutionContext, task: Promise<unknown>): void {
  const tracked = task
    .catch(() => undefined)
    .finally(() => {
      ctx.maintenanceTasks.delete(tracked)
    })
  ctx.maintenanceTasks.add(tracked)
}

export function hasActiveRetest(ctx: ExecutionContext, runId: string): boolean {
  for (const job of ctx.active.values()) {
    if (job.assignment.runId === runId && job.assignment.phase === 'retest') return true
  }
  return false
}

export function scheduleRunDisposal(
  ctx: ExecutionContext,
  runId: string,
  terminalState: TerminalRunActorState,
  reason: string,
): Promise<RunDrainReport | null> {
  recordRunCompletedTelemetry(ctx.storage, runId)
  const p = ctx.disposeRun(runId, { terminalState, reason })
  trackMaintenance(ctx, p)
  return p
}

/**
 * True when `actor` can host new work for `run` as it is persisted now. A live actor (not disposed, draining, aborted
 * or stopping) hosts any non-terminal run; a terminal actor hosts work only when it is the settled `completed` actor
 * of a completed run, which is where Zero-LLM Verify Fix retests run. Every other terminal actor is stale and must be
 * reset; resetting a settled host instead would abort the retests already running on it.
 */
export function actorHostsRun(actor: RunActor, run: Pick<Run, 'status' | 'phase'>): boolean {
  if (!actorIsLive(actor)) return false
  if (!actor.isTerminal) return true
  return actor.state === 'completed' && deriveRunActorState(run) === 'completed'
}

function actorIsLive(actor: RunActor): boolean {
  return !actor.isDisposed && actor.state !== 'stopping' && !actor.signal.aborted
}

/**
 * `actorHostsRun` for an actor already registered in `ensureRunActor`. Only a terminal actor needs the persisted run;
 * when that read faults the actor is treated as stale, exactly as a terminal actor always was before.
 */
function existingActorHostsRun(
  ctx: ExecutionContext,
  actor: RunActor,
  runOrId: Run | string,
): boolean {
  if (!actorIsLive(actor)) return false
  if (!actor.isTerminal) return true
  if (typeof runOrId !== 'string') return actorHostsRun(actor, runOrId)
  let run: Run
  try {
    run = ctx.storage.run(runOrId)
  } catch (error) {
    ctx.safeEvent(
      runOrId,
      'run.actor_host_lookup_failed',
      'Run lookup failed; actor treated as stale.',
      {
        error: redact(error instanceof Error ? error.message : String(error)),
      },
    )
    return false
  }
  return actorHostsRun(actor, run)
}

/**
 * Ensure a per-run `RunActor` + `RunContext` exists and owns structured resource disposal
 * (staging cleanup, capability vault RAM+disk eviction, OOB unsubscribe, persona refreshers,
 * lab target teardown, warm pool eviction, trace close, and timer cancellation).
 */
export function ensureRunActor(ctx: ExecutionContext, runOrId: Run | string): RunActor {
  const runId = typeof runOrId === 'string' ? runOrId : runOrId.id
  const existing = ctx.actors.get(runId)
  if (existing) {
    if (existingActorHostsRun(ctx, existing, runOrId)) return existing
    if (existing.context.isDisposed) {
      ctx.actors.delete(runId)
    } else {
      if (!ctx.disposingRuns.has(runId) && !existing.isDraining) {
        trackMaintenance(
          ctx,
          ctx
            .scheduleRunDisposal(runId, 'canceled', 'dispose stale actor')
            .finally(() => ctx.scheduleWake()),
        )
      }
      return existing
    }
  }

  let run: Run | undefined = typeof runOrId === 'string' ? undefined : runOrId
  if (!run) {
    try {
      run = ctx.storage.run(runId)
    } catch {
      run = undefined
    }
  }
  const tenantId = run ? runTenantId(ctx, run) : null
  const initialState = run ? deriveRunActorState(run) : 'queued'
  const existingCtx = ctx.runtime.getRunContext(runId)
  if (existingCtx && (existingCtx.isAborted || existingCtx.isDraining) && !existingCtx.isDisposed) {
    if (!ctx.disposingRuns.has(runId)) {
      trackMaintenance(
        ctx,
        ctx
          .scheduleRunDisposal(runId, 'canceled', 'dispose aborted context')
          .finally(() => ctx.scheduleWake()),
      )
    }
    return new RunActor({ context: existingCtx, initialState })
  }
  const context =
    existingCtx && !existingCtx.isDisposed
      ? existingCtx
      : ctx.runtime.createRunContext(runId, { tenantId })
  const actor = new RunActor({ context, initialState })
  deferRunCleanup(
    runId,
    'scoped-browser:release',
    () => releaseScopedBrowserForRun(ctx.browser, runId),
    { parentSignal: actor.signal },
  ) // fx-2/fx-4: actor abort aborts the run scope's signal; ScopedBrowser contexts sit at the base of its LIFO stack
  actor.registerResource('staging:teardown', () =>
    teardownRunStaging(stagingTeardownInput(ctx, runId)),
  )
  actor.registerResource('capability-vault:evict', () => {
    evictCapabilityVault(ctx, runId)
  })
  actor.registerResource('persona-auth:stop', () => {
    ctx.personaAuth.stopRunRefreshers(runId, 'run')
    ctx.runAuthStarted.delete(runId)
    const inflight = ctx.runAuthInFlight.get(runId)
    if (inflight) {
      try {
        inflight.abort()
      } catch {
        /* ignore */
      }
      ctx.runAuthInFlight.delete(runId)
    }
  })
  actor.registerResource('lab:stop', {
    holdIn: ['running', 'paused', 'budget_paused', 'waiting'],
    dispose: () => stopRunLabTarget(ctx, runId),
  })
  const evictWarmPool = async (kind: string) => {
    await settleOrReportAsync(
      runId,
      kind,
      async () => {
        await ctx.backend.evictRunWarmPool?.(runId)
      },
      (id, k, m, d) => ctx.safeEvent(id, k, m, d),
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
        ctx.canaryBroker.unsubscribeRun(runId)
      } catch {
        /* ignore */
      }
    },
  })
  // `cleanupRunState` also purges broker jars + derived custody budgets (one teardown, never a second resource).
  actor.registerResource('run-state:cleanup', async () => {
    await ctx.cleanupRunState(runId, actor)
  })

  ctx.actors.set(runId, actor)
  return actor
}

function stagingTeardownInput(
  ctx: ExecutionContext,
  runId: string,
): Parameters<typeof teardownRunStaging>[0] {
  return {
    runId,
    storage: ctx.storage,
    broker: ctx.broker,
    stagingGrants: ctx.stagingGrants,
    stagingTaggedMutations: ctx.stagingTaggedMutations,
    stagingUntaggedSkipped: ctx.stagingUntaggedSkipped,
    stagingCleaned: ctx.stagingCleaned,
    stagingCreatedEntities: ctx.stagingCreatedEntities,
  }
}

export function evictCapabilityVault(ctx: ExecutionContext, runId: string): void {
  ctx.capabilityVaults.delete(runId)
  disposePrincipalCustodyStore(runId, ctx.storage.directory)
}

/**
 * Deterministically abort + drain all supervised jobs and dispose the run's `RunContext`
 * (evicting `capabilityVaults` RAM + disk, unsubscribing OOB, and releasing lab/auth resources).
 */
export function disposeRun(
  ctx: ExecutionContext,
  runId: string,
  options: RunActorDisposeOptions = {},
): Promise<RunDrainReport | null> {
  const inflight = ctx.disposingRuns.get(runId)
  if (inflight) {
    // A bounded caller (run delete) also bounds a disposal still waiting for a deadline review.
    if (options.timeoutMs !== undefined) void ctx.actors.get(runId)?.drainAndDispose(options)
    return inflight
  }
  const work = (async () => {
    const actor = ctx.actors.get(runId)
    let report: RunDrainReport | null = null
    if (actor) {
      report = await actor.drainAndDispose(options)
      if (ctx.actors.get(runId) === actor) ctx.actors.delete(runId)
      if (report.tasksTimedOut > 0 && actor.activeTaskCount > 0)
        ctx.timedOutActors.set(runId, actor)
      else ctx.timedOutActors.delete(runId)
    } else if (ctx.timedOutActors.has(runId)) {
      report = await drainTimedOutRunActor(runId, ctx.timedOutActors, options.timeoutMs)
    } else if (ctx.runtime.getRunContext(runId)) {
      report = await ctx.runtime.disposeRunContext(runId, options.timeoutMs)
    }
    // A fresh actor drain already ran warm-pool / vault / run-state / OOB teardown in its LIFO scope (even on task
    // timeout); only a no-actor run or an already-disposed actor's residual state needs the direct teardown below.
    if (actor && report && !report.alreadyDisposed) return report
    if (!actor) {
      await settleOrReportAsync(
        runId,
        'warm_pool.evict',
        async () => {
          await ctx.backend.evictRunWarmPool?.(runId)
        },
        (id, k, m, d) => ctx.safeEvent(id, k, m, d),
      )
    }
    evictCapabilityVault(ctx, runId)
    await stopRunLabTarget(ctx, runId)
    await ctx.cleanupRunState(runId)
    try {
      ctx.canaryBroker.unsubscribeRun(runId)
    } catch {
      /* ignore */
    }
    return report
  })().finally(() => {
    if (ctx.disposingRuns.get(runId) === work) ctx.disposingRuns.delete(runId)
  })
  ctx.disposingRuns.set(runId, work)
  return work
}

/**
 * Start the scheduler. Resolves once the OOB canary collector is bound: a `local-lab`-enabled process (operator
 * opt-in) or an explicitly configured listener binds BEFORE the first wake, so no dispatched run ever mints an
 * unreachable canary. The broker binds `KOVO_CANARY_HOST` / `KOVO_CANARY_PORT` / `KOVO_CANARY_PUBLIC_URL` when set,
 * else strict loopback `127.0.0.1:0`. A local-lab bind failure rejects and never starts the scheduler (fail closed).
 * `KOVO_CANARY_RELAY_SOCKET` also binds the attested AF_UNIX relay listener (`af_unix_relay`); an invalid value
 * rejects before anything starts, and a live foreign holder of the path is a bind failure.
 */
export function startExecution(ctx: ExecutionContext): Promise<void> {
  if (ctx.startup) return ctx.startup
  ctx.stopped = false
  ctx.releaseRejectionGuard ??= installRunActorRejectionGuard()
  try {
    ctx.storage.session.ensureHighConcurrencyPragmas()
  } catch {
    /* pragmas are best-effort */
  }
  let relaySocketPath: string | null
  try {
    relaySocketPath = readCanaryRelayConfig().relaySocketPath
  } catch (err) {
    ctx.startup = Promise.reject(err instanceof Error ? err : new Error(String(err)))
    return ctx.startup
  }
  const localLab = isLocalLabAllowed()
  if (!localLab && !isCanaryListenerConfigured() && relaySocketPath === null) {
    startScheduler(ctx)
    ctx.startup = Promise.resolve()
    return ctx.startup
  }
  ctx.startup = bindCanaryListeners(ctx, relaySocketPath).then(
    () => startScheduler(ctx),
    (err: unknown) => {
      const reason = err instanceof Error ? err.message : String(err)
      if (localLab)
        throw new Error(`local-lab OOB canary listener failed to bind: ${reason}`, {
          cause: err,
        })
      console.error(`[kovo] configured OOB canary listener failed to bind: ${reason}`)
      startScheduler(ctx)
    },
  )
  return ctx.startup
}

/** Bind the canary listeners, first reclaiming a dead holder's stale relay socket (a live holder fails the bind). */
async function bindCanaryListeners(
  ctx: ExecutionContext,
  relaySocketPath: string | null,
): Promise<void> {
  const enableDns = isCanaryDnsConfigured()
  if (relaySocketPath === null) {
    await ctx.canaryBroker.startListener({ enableDns })
    return
  }
  const probe = await probeAndCleanupStaleUnixSocket(relaySocketPath)
  if (probe.kind === 'live')
    throw new Error(`OOB relay socket ${relaySocketPath} is held by another live listener`)
  const { internalSentinel } = await ctx.canaryBroker.startListener({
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
function startScheduler(ctx: ExecutionContext): void {
  if (ctx.stopped || ctx.safetyTimer) return
  ctx.unsubWake = ctx.storage.onWake(() => ctx.scheduleWake())
  ctx.safetyTimer = setInterval(() => ctx.wake(), 2_000)
  ctx.safetyTimer.unref()
  const reclaim = () => {
    void ctx.runtime.reapStartupLabContainers({ labRunner: ctx.labRunner }).catch(() => undefined)
    if (ctx.backend instanceof LinuxWorkerBackend) {
      void ctx.backend.reclaimInactive().catch(() => {
        /* retry on next cycle */
      })
    }
  }
  reclaim()
  ctx.reclaimTimer = setInterval(reclaim, 30_000)
  ctx.reclaimTimer.unref()
  ctx.scheduleWake()
}

/** Dispose and forget one assignment's persona session clones (cancel, re-grant, Gate-6 retest, stop). */
export function disposeWorkerSessionClones(
  ctx: Pick<ExecutionContext, 'workerSessionClones'>,
  assignmentId: string,
): void {
  const tracked = ctx.workerSessionClones.get(assignmentId)
  if (!tracked) return
  ctx.workerSessionClones.delete(assignmentId)
  for (const entry of tracked) entry.clone.dispose()
}

/** R7: dispose every persona session clone still tracked for `runId` (failed/aborted/reaped jobs). */
export function disposeRunWorkerSessionClones(
  ctx: Pick<ExecutionContext, 'workerSessionClones'>,
  runId: string,
): void {
  for (const [assignmentId, tracked] of [...ctx.workerSessionClones]) {
    if (tracked.some(entry => entry.runId === runId)) disposeWorkerSessionClones(ctx, assignmentId)
  }
}

export function stopExecution(ctx: ExecutionContext): Promise<void> {
  if (ctx.stopPromise) return ctx.stopPromise
  ctx.stopPromise = performStop(ctx)
  return ctx.stopPromise
}

async function performStop(ctx: ExecutionContext) {
  ctx.stopped = true
  ctx.startup = null
  unregisterExecutionInstance(ctx.storage.directory, ctx)
  ctx.unregisterRuntimeDisposer?.()
  ctx.unregisterRuntimeDisposer = null
  ctx.unsubKillSwitch?.()
  ctx.unsubKillSwitch = null
  try {
    const runIds = new Set<string>([
      ...[...ctx.active.values()].map(job => job.assignment.runId),
      ...ctx.actors.keys(),
      ...ctx.laneStartedAt.keys(),
      ...ctx.laneWallByRun.keys(),
      ...ctx.agenticFloorDispatchedAt.keys(),
    ])
    for (const runId of runIds) {
      try {
        recordFloorMetrics(ctx, runId, 'finalize')
      } catch {
        /* metrics are best-effort */
      }
      try {
        recordAssignmentMetrics(ctx, runId, 'finalize')
      } catch {
        /* metrics are best-effort */
      }
    }
  } catch {
    /* store may be unavailable during teardown */
  }

  ctx.wakeScheduled = false
  ctx.unsubWake?.()
  ctx.unsubWake = undefined
  if (ctx.safetyTimer) {
    clearInterval(ctx.safetyTimer)
    ctx.safetyTimer = undefined
  }
  if (ctx.reclaimTimer) {
    clearInterval(ctx.reclaimTimer)
    ctx.reclaimTimer = undefined
  }

  // Abort & drain every active RunActor + RunContext deterministically before clearing residual state.
  const activeActors = [...ctx.actors.values()]
  ctx.actors.clear()
  await Promise.allSettled([
    ...activeActors.map(actor =>
      actor.drainAndDispose({ terminalState: 'canceled', reason: 'execution stopped' }),
    ),
    ...ctx.disposingRuns.values(),
    ...ctx.maintenanceTasks,
  ])
  ctx.disposingRuns.clear()

  for (const job of ctx.active.values()) job.controller.abort()
  for (const task of ctx.coordinator.values()) task.controller.abort()
  for (const task of ctx.threatModeling.values()) task.controller.abort()
  for (const task of ctx.plannerTasks.values()) task.controller.abort()
  await settleUnwindingRunTasks(ctx, new Set([...activeActors, ...ctx.timedOutActors.values()]))

  // Tear down any remaining staging grants not covered by an actor.
  for (const runId of [...ctx.stagingGrants.keys()]) {
    await teardownRunStaging(stagingTeardownInput(ctx, runId))
  }

  try {
    await ctx.backend.closeWarmPool?.()
  } catch {
    /* teardown is best-effort */
  }
  await closeOwnedScopedBrowser(ctx.browser, ctx.ownsBrowser) // terminate pooled Chromium + EgressLoopbackProxy so the process can exit
  for (const assignmentId of [...ctx.workerSessionClones.keys()])
    disposeWorkerSessionClones(ctx, assignmentId)
  for (const runId of [...ctx.capabilityVaults.keys()]) {
    evictCapabilityVault(ctx, runId)
    try {
      ctx.canaryBroker.unsubscribeRun(runId)
    } catch {
      /* ignore */
    }
  }
  const labRunIds = ctx.runState.runIds()
  ctx.runState.clear({
    onDetLeadConsumedIds: ids => {
      for (const factId of ids) ctx.detLeadConsumed.delete(factId)
    },
  })
  ctx.detLeadConsumed.clear()
  ctx.personaAuth.stopAll()
  if (ctx.ownsLabRunner) {
    await ctx.labRunner.stopAll().catch(() => undefined)
  } else {
    await Promise.allSettled(labRunIds.map(runId => stopRunLabTarget(ctx, runId)))
  }
  await ctx.canaryBroker.stopListener().catch(() => undefined)
  const releaseGuard = ctx.releaseRejectionGuard
  ctx.releaseRejectionGuard = null
  try {
    releaseGuard?.()
  } catch {
    /* ignore */
  }
}

/**
 * Wait for every aborted run task that outlived its drain (a run session still in its close tail): the caller closes the
 * store as soon as `stop()` resolves, so none may still be writing to it. Bounded by the registered review hold; a task
 * wedged past it is reported, never silently abandoned.
 */
async function settleUnwindingRunTasks(
  ctx: ExecutionContext,
  actors: ReadonlySet<RunActor>,
): Promise<void> {
  await Promise.all(
    [...actors].map(async ({ runId, supervisor }) => {
      if (supervisor.activeCount === 0) return
      ctx.safeEvent(runId, 'run.stop.awaiting_unwind', 'Stop waits for run tasks to unwind.', {
        tasks: supervisor.activeLabels(),
      })
      const { timedOut } = await supervisor.drain(TIER2_JUDGED_DRAIN_HOLD_MS)
      if (timedOut > 0)
        ctx.safeEvent(runId, 'run.stop.unwind_timed_out', 'Run tasks never unwound after stop.', {
          tasks: supervisor.activeLabels(),
        })
    }),
  )
}

/**
 * Idempotent run-end lab teardown over LabRunner's per-run record. A boot in flight is left alone: its
 * launcher re-checks run liveness after boot and stops the stack itself, so we never drop a launch profile mid-boot.
 */
async function stopRunLabTarget(ctx: ExecutionContext, runId: string): Promise<void> {
  if (ctx.labRunner.supervisor.isBooting(runId) || !ctx.labRunner.getTarget(runId)) return
  await settleOrReportAsync(
    runId,
    'lab.stop',
    () => ctx.labRunner.stopLabTarget(runId),
    (id, k, m, d) => ctx.safeEvent(id, k, m, d),
  )
}

export function scheduleWake(ctx: ExecutionContext): void {
  if (ctx.stopped || ctx.wakeScheduled) return
  ctx.wakeScheduled = true
  queueMicrotask(() => {
    ctx.wakeScheduled = false
    if (ctx.stopped) return
    ctx.wake()
  })
}

export function recordFloorMetrics(ctx: ExecutionContext, runId: string, reason: string): void {
  recordRunFloorMetrics(
    {
      storage: ctx.storage,
      safeEvent: (id, kind, msg, detail) => ctx.safeEvent(id, kind, msg, detail),
      laneStartedAt: ctx.laneStartedAt,
      laneWallByRun: ctx.laneWallByRun,
      agenticFloorStartedAt: ctx.agenticFloorStartedAt,
      agenticFloorFinishedAt: ctx.agenticFloorFinishedAt,
      agenticFloorDispatchedAt: ctx.agenticFloorDispatchedAt,
      detLeadConsumed: ctx.detLeadConsumed,
      detLeadConsumedByRun: ctx.detLeadConsumedByRun,
      requestBudgetSnapshot: (id, floorReqs) => ctx.budgetTracker.snapshot(id, floorReqs),
    },
    runId,
    reason,
  )
}

export function recordAssignmentMetrics(
  ctx: ExecutionContext,
  runId: string,
  reason: string,
): AssignmentThroughputMetrics | null {
  return recordRunAssignmentMetrics(
    {
      storage: ctx.storage,
      backend: ctx.backend,
      safeEvent: (id, kind, msg, detail) => ctx.safeEvent(id, kind, msg, detail),
      assignmentWallByRun: ctx.assignmentWallByRun,
      completedAssignmentWallByRun: ctx.completedAssignmentWallByRun,
      turnLatencyByRun: ctx.turnLatencyByRun,
      earlyExitTurnsSavedByRun: ctx.earlyExitTurnsSavedByRun,
      providerStallTurnsByRun: ctx.providerStallTurnsByRun,
      providerStallRetriesByRun: ctx.providerStallRetriesByRun,
      providerStallTimeoutsByRun: ctx.providerStallTimeoutsByRun,
      providerStallWallSavedByRun: ctx.providerStallWallSavedByRun,
      warmPoolPolicyRotationsByRun: ctx.warmPoolPolicyRotationsByRun,
      wallClockRotationsByRun: ctx.wallClockRotationsByRun,
      proofObligationByRun: ctx.proofObligationByRun,
      gapValidationByRun: ctx.gapValidationByRun,
    },
    runId,
    reason,
  )
}
