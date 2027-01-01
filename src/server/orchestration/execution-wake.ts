/**
 * Event-driven scheduler helpers of the `Execution` facade: one `wakeExecution(ctx)` pass revokes unauthorized jobs,
 * reconciles tracked runs, dispatches pending retests and drives every runnable run into its current phase.
 */
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { scanTargetRefusal } from '../../domain/project-inputs.ts'
import { WAKE_STEP_FAILED_EVENT_KIND } from '../../shared/run-events.ts'
import { redact } from '../redact.ts'
import { deriveRunActorState, type TerminalRunActorState } from '../run-actor.ts'
import type { RunAbortError } from '../run-context.ts'
import { settleOrReport } from '../run-disposers.ts'
import type { Assignment, Run } from '../store.ts'
import { sendAsHolder } from '../assignment-claim.ts'
import { RunNotFoundError } from '../core/ports/oob-drain.ts'
import { OnWorker } from '../storage/assignment-machine.ts'
import type { ExecActiveJob } from './exec-exchange.ts'
import type { ExecutionContext } from './execution-contract.ts'
import {
  actorHostsRun,
  disposeWorkerSessionClones,
  emitRunLiveness,
  evictCapabilityVault,
  hasActiveFixTrial,
  runTenantId,
  trackMaintenance,
} from './execution-run-lifecycle.ts'
import {
  approvedOriginsSet,
  authorize,
  currentCoordinator,
  requireRunIntake,
  requireRunTargets,
  RunIntakeRefusedError,
} from './execution-grants.ts'
import {
  ensureEffectiveConfigRecorded,
  ensureRunPersonasAuthenticated,
  needsLoginPersonaAuth,
  recordPersonasWithoutSignIn,
} from './execution-lanes.ts'
import { reapOrphanedAssignments, startRetestWorker } from './execution-scheduling.ts'
import {
  resolveRuntimeModelProfiles,
  RuntimeModelProfileError,
} from './resolve-runtime-profiles.ts'

/** Per-run wake steps whose failure is reported instead of treated as a deleted run. */
type WakeStep =
  | 'job_revoke'
  | 'coordinator_revoke'
  | 'persona_auth_reconcile'
  | 'run_lookup'
  | 'run_unavailable_disposal'
  | 'terminal_disposal'
  | 'actor_reconcile'
  | 'liveness'
  | 'runtime_profiles'
  | 'retest_dispatch'
  | 'runnable_drive'
  | 'stored_answers_look'
  | 'end_settle'

/** Run-agnostic wake phases: a throw is surfaced as a process warning and the remaining pass still runs. */
type WakePassStep = 'retest_scan' | 'runnable_scan' | 'unsettled_end_scan'

type WakeProfileLoad =
  | { ok: true; resolution: ReturnType<typeof resolveRuntimeModelProfiles> }
  | { ok: false; error: unknown }

/** Phases launched through `startThreatModel`, which cannot run without a resolved model profile set. */
function describeWakeError(error: unknown): { errorClass: string; message: string } {
  return {
    errorClass: error instanceof Error ? error.name : typeof error,
    message: redact(error instanceof Error ? error.message : String(error)),
  }
}

function phaseRequiresLlmProfiles(run: Run): boolean {
  return run.phase === 'threat_model' || run.phase === 'investigation'
}

/** One event-driven scheduler pass over every tracked and runnable run. */
export function wakeExecution(ctx: ExecutionContext): void {
  if (ctx.stopped) return
  // `wake()` runs from a microtask and the safety interval, so a throw escaping it is an uncaught process fault:
  // every per-run step goes through `wakeStep` and every run-agnostic phase through `wakePassStep`.
  // 1. Revoke/abort any active job that lost authorization
  for (const job of [...ctx.active.values()]) {
    wakeStep(ctx, job.assignment.runId, 'job_revoke', () =>
      revokeIfUnauthorized(ctx, job.assignment.id, job),
    )
  }

  for (const [runId, task] of ctx.coordinator) {
    wakeStep(ctx, runId, 'coordinator_revoke', () => {
      if (!currentCoordinator(ctx, runId, task)) task.controller.abort()
    })
  }
  for (const [runId, task] of ctx.threatModeling) {
    wakeStep(ctx, runId, 'coordinator_revoke', () => {
      if (!currentCoordinator(ctx, runId, task))
        task.controller.abort(runTaskAbortReason(ctx, runId))
    })
  }

  // Stop background login-persona session refreshers for any run that paused, stopped, failed, or completed.
  // As with tracked runs below, only a typed missing-run lookup means the run is gone; any other read fault is
  // reported and leaves the run's refreshers and in-flight login untouched until a later wake reads it cleanly.
  for (const runId of [...ctx.runAuthStarted.keys()]) {
    wakeStep(ctx, runId, 'persona_auth_reconcile', () => {
      const current = readRunOrGone(ctx, runId)
      if (current === 'gone' || current.status !== 'running' || current.phase === 'complete') {
        ctx.personaAuth.stopRunRefreshers(runId, 'run')
        ctx.runAuthStarted.delete(runId)
      }
    })
  }
  for (const [runId, ctrl] of [...ctx.runAuthInFlight.entries()]) {
    wakeStep(ctx, runId, 'persona_auth_reconcile', () => {
      const current = readRunOrGone(ctx, runId)
      if (current === 'gone' || current.status !== 'running') ctrl.abort()
    })
  }

  // Tear down LabRunner containers and dispose RunActors/RunContexts for runs no longer active
  const trackedRunIds = new Set<string>([...ctx.actors.keys(), ...ctx.capabilityVaults.keys()])
  for (const runId of trackedRunIds) {
    let current: Run
    try {
      current = ctx.storage.run(runId)
    } catch (error) {
      // Only a typed missing-run lookup means the run is gone; any other read fault leaves the live run untouched.
      if (error instanceof RunNotFoundError) {
        wakeStep(ctx, runId, 'run_unavailable_disposal', () => {
          evictCapabilityVault(ctx, runId)
          ctx.scheduleRunDisposal(runId, 'canceled', 'run unavailable')
        })
      } else reportWakeStepFailure(ctx, runId, 'run_lookup', error)
      continue
    }
    if (
      current.status === 'complete' ||
      current.status === 'failed' ||
      current.status === 'stopped' ||
      current.phase === 'complete'
    ) {
      const settled = wakeStep(ctx, runId, 'terminal_disposal', () => {
        // Stopping or failing a run cancels its fix trials, and step 1 above dropped those jobs: one that is still
        // listed was started on the ended run and owns the run's lab until it settles.
        if (hasActiveFixTrial(ctx, runId)) return 'fix_trial_active'
        const terminalState: TerminalRunActorState =
          current.status === 'failed'
            ? 'failed'
            : current.status === 'stopped'
              ? 'canceled'
              : 'completed'
        evictCapabilityVault(ctx, runId)
        ctx.scheduleRunDisposal(runId, terminalState, `run ${current.status}`)
        return 'disposing'
      })
      if (settled === 'fix_trial_active') continue
    } else {
      const actor = ctx.actors.get(runId)
      if (actor && !actor.isTerminal && actor.state !== 'stopping') {
        wakeStep(ctx, runId, 'actor_reconcile', () => {
          const targetState = deriveRunActorState(current)
          actor.reconcileWithPersisted(targetState, `wake:${current.status}:${current.phase}`)
          if (current.status === 'paused' || current.status === 'budget_paused')
            trackMaintenance(ctx, actor.context.reconcileResourcesForState(current.status))
        })
      }
    }
    wakeStep(ctx, runId, 'liveness', () => emitRunLiveness(ctx, current))
  }

  // 2. Dispatch pending one-click Verify Fix retests (works even on completed runs, Zero-LLM!)
  const retestRuns = wakePassStep('retest_scan', () => ctx.storage.runsWithPendingRetests())
  for (const run of retestRuns ?? []) {
    wakeStep(ctx, run.id, 'retest_dispatch', () => dispatchPendingRetests(ctx, run))
  }

  // 3. Process runnable runs: each run is isolated, so one run's fault never starves its siblings this tick.
  let profileLoad: WakeProfileLoad | undefined
  const loadProfiles = (): WakeProfileLoad => (profileLoad ??= loadWakeProfiles(ctx))
  const runnableRuns = wakePassStep('runnable_scan', () => ctx.storage.runnable())
  for (const run of runnableRuns ?? []) {
    wakeStep(ctx, run.id, 'runnable_drive', () => driveRunnableRun(ctx, run, loadProfiles))
  }

  // 4. A run that is over sends nothing more: now its stored answers are forced, and what a power cut took of them is said.
  const unsettled = wakePassStep('unsettled_end_scan', () =>
    ctx.storage.lostAnswers.unsettledEnds(),
  )
  for (const runId of unsettled ?? [])
    trackMaintenance(
      ctx,
      ctx.storage.lostAnswers.settleEnd(runId).catch((error: unknown) => {
        reportWakeStepFailure(ctx, runId, 'end_settle', error)
      }),
    )
}

/**
 * A stopped run's task aborts with its actor's typed reason, so a deadline review it still starts ends with the run's
 * drain window (this wake disposes the run next). A superseded or unreadable run has no such window: a plain abort.
 */
function runTaskAbortReason(ctx: ExecutionContext, runId: string): RunAbortError | undefined {
  try {
    if (ctx.storage.run(runId).status !== 'stopped') return undefined
  } catch {
    return undefined // the tracked-run pass of this same wake reports the read fault
  }
  return ctx.actors.get(runId)?.context.abortError(`Run "${runId}" stopped.`)
}

/** Cancel one active job that lost authorization; called only through `wakeStep` so a fault stays per job. */
function revokeIfUnauthorized(ctx: ExecutionContext, id: string, job: ExecActiveJob): void {
  if (authorize(ctx, job)) return
  job.controller.abort()
  settleOrReport(
    job.assignment.runId,
    'worker.cancel_unauthorized',
    () => {
      ctx.storage.transaction(() => {
        const canceled = sendAsHolder(ctx.storage, job.assignment, OnWorker.Cancel(), {
          outcome: 'Assignment authorization changed.',
        })
        if (!canceled.ok) return
        ctx.storage.event(
          canceled.value.runId,
          'worker.canceled',
          'Assignment canceled after scope or status change.',
          { assignmentId: id },
        )
      })
    },
    (rid, k, m, d) => ctx.safeEvent(rid, k, m, d),
    { assignmentId: id },
  )
  ctx.claimRegistry.unregister(id, job.assignment.lease ?? undefined)
  ctx.active.remove(id)
  disposeWorkerSessionClones(ctx, id)
}

/** Read a run, mapping only a typed missing-run lookup to `'gone'`; every other read fault propagates. */
function readRunOrGone(ctx: ExecutionContext, runId: string): Run | 'gone' {
  try {
    return ctx.storage.run(runId)
  } catch (error) {
    if (error instanceof RunNotFoundError) return 'gone'
    throw error
  }
}

/**
 * Dispatch one run's queued retest workers; called only through `wakeStep` so a fault stays per run. A completed run's
 * settled `completed` actor hosts its retests, so a queued retest never resets the actor its siblings are running on.
 */
function dispatchPendingRetests(ctx: ExecutionContext, run: Run): void {
  const tenantId = runTenantId(ctx, run)
  if (ctx.runtime.killSwitch.isActive(tenantId)) return
  const draining = ctx.disposingRuns.get(run.id)
  if (draining) {
    trackMaintenance(
      ctx,
      draining.finally(() => ctx.scheduleWake()),
    )
    return
  }
  const existingActor = ctx.actors.get(run.id)
  if (existingActor && !actorHostsRun(existingActor, run)) {
    if (!existingActor.context.isDisposed) {
      trackMaintenance(
        ctx,
        ctx
          .scheduleRunDisposal(run.id, 'canceled', 'reset actor before retest')
          .finally(() => ctx.scheduleWake()),
      )
      return
    }
    ctx.actors.delete(run.id)
  }
  const existingCtx = ctx.runtime.getRunContext(run.id)
  if (existingCtx && (existingCtx.isAborted || existingCtx.isDraining) && !existingCtx.isDisposed) {
    trackMaintenance(
      ctx,
      ctx
        .scheduleRunDisposal(run.id, 'canceled', 'reset aborted context before retest')
        .finally(() => ctx.scheduleWake()),
    )
    return
  }
  const retests = ctx.storage
    .workerList(run.id)
    .filter(w => w.phase === 'retest' && w.status === 'queued')
  // A retest asks only approved origins, and needs no source. Its run has ended: a refusal fails the retest alone.
  const refusal = scanTargetRefusal(approvedOriginsSet(run))
  for (const worker of retests) {
    if (ctx.active.has(worker.id)) continue
    if (refusal === null) startRetestWorker(ctx, run, worker)
    else refuseRetest(ctx, run, worker, refusal)
  }
}

function refuseRetest(ctx: ExecutionContext, run: Run, worker: Assignment, refusal: string): void {
  ctx.storage.transaction(() => {
    const failed = ctx.storage.sendWorker(worker.id, OnWorker.Fail(), { outcome: refusal })
    if (!failed.ok) return
    ctx.storage.event(run.id, 'retest.failed', `Verify Fix retest failed: ${refusal}`, {
      assignmentId: worker.id,
      code: 'target_not_local_lab',
    })
  })
}

/**
 * Drive one runnable run into its current phase. Called only through `wakeStep`, so a throw (e.g. a transient
 * SQLite lock in `checkBudgetExceeded` or a synchronous `startThreatModel` fault) is reported per run and the run
 * stays runnable, retried on the next wake.
 */
function driveRunnableRun(
  ctx: ExecutionContext,
  run: Run,
  loadProfiles: () => WakeProfileLoad,
): void {
  const tenantId = runTenantId(ctx, run)
  if (ctx.runtime.killSwitch.isActive(tenantId)) {
    settleOrReport(
      run.id,
      'run.kill_switch_pause',
      () => {
        if (run.status === 'running') {
          ctx.storage.setStatus(run, 'paused')
          ctx.safeEvent(
            run.id,
            'run.kill_switch_paused',
            'Run paused because emergency kill switch is active.',
            { tenantId },
          )
        }
      },
      (rid, k, m, d) => ctx.safeEvent(rid, k, m, d),
      { tenantId },
    )
    ctx.scheduleRunDisposal(run.id, 'canceled', 'kill switch tripped')
    return
  }
  const draining = ctx.disposingRuns.get(run.id)
  if (draining) {
    trackMaintenance(
      ctx,
      draining.finally(() => ctx.scheduleWake()),
    )
    return
  }
  const existingActor = ctx.actors.get(run.id)
  if (existingActor && !actorHostsRun(existingActor, run)) {
    if (!existingActor.context.isDisposed) {
      trackMaintenance(
        ctx,
        ctx
          .scheduleRunDisposal(run.id, 'canceled', 'reset actor on resume')
          .finally(() => ctx.scheduleWake()),
      )
      return
    }
    ctx.actors.delete(run.id)
  }
  const existingCtx = ctx.runtime.getRunContext(run.id)
  if (existingCtx && (existingCtx.isAborted || existingCtx.isDraining) && !existingCtx.isDisposed) {
    trackMaintenance(
      ctx,
      ctx
        .scheduleRunDisposal(run.id, 'canceled', 'reset aborted context on resume')
        .finally(() => ctx.scheduleWake()),
    )
    return
  }
  let profiles: readonly ResolvedModelProfile[] = []
  let profilesResolved = ctx.deterministicOnly
  if (!ctx.deterministicOnly) {
    const profileLoad = loadProfiles()
    if (profileLoad.ok) {
      profiles = profileLoad.resolution.profiles
      profilesResolved = true
    } else if (phaseRequiresLlmProfiles(run)) {
      // Only a run whose current phase cannot proceed without a model profile is failed by the load error.
      failRuntimeProfileLoad(ctx, run, profileLoad.error)
      return
    } else {
      // Non-LLM phases keep driving; the load fault is surfaced per run, never escalated to a run failure.
      reportWakeStepFailure(ctx, run.id, 'runtime_profiles', profileLoad.error)
    }
  }

  // Before the sign-in below or a verification sends a request. A live session keeps the source it opened with.
  if (!ctx.threatModeling.has(run.id) && !admitRunIntake(ctx, run)) return

  const actor = ctx.ensureRunActor(run)
  const desiredState = deriveRunActorState(run)
  actor.reconcileWithPersisted(desiredState, `runnable:${run.status}:${run.phase}`)
  // An unresolved profile set must not be pinned as the run's one-shot effective config.
  if (profilesResolved) ensureEffectiveConfigRecorded(ctx, run, profiles)
  // A live session ends at its own limits, and still judges what it found: only a run without one is paused here.
  if (!ctx.threatModeling.has(run.id) && ctx.storage.checkBudgetExceeded(run.id)) return
  reapOrphanedAssignments(ctx, run)
  wakeStep(ctx, run.id, 'liveness', () => emitRunLiveness(ctx, run))

  if (profiles.length) {
    ctx.reconPlanner.startCoordinator(run, profiles)
  }

  if (
    run.capabilityTier >= 2 &&
    run.approvedPersonaIds.length > 0 &&
    (run.phase === 'threat_model' ||
      run.phase === 'investigation' ||
      run.phase === 'verification') &&
    needsLoginPersonaAuth(ctx, run)
  ) {
    ensureRunPersonasAuthenticated(ctx, run)
    return
  }

  if (phaseRequiresLlmProfiles(run)) {
    // pure v9 owns live runs; the Recall v10 matrix sweep is the sole `--no-llm` path
    // Successor handoff (pause -> resume while the aborted task still unwinds): the old task keeps its slot, so no
    // second task starts here. Its session cannot settle the run (the pause bumped `sessionEpoch`), and the task's
    // `finally` frees the slot and schedules the wake that starts the successor. That successor owns the run.
    if (!ctx.threatModeling.has(run.id)) {
      const loaded = ctx.deterministicOnly ? undefined : loadProfiles()
      if (loaded?.ok) {
        ctx.safeEvent(
          run.id,
          'llm.runtime_profile.resolved',
          'Resolved runtime model profiles.',
          loaded.resolution.provenance,
        )
      }
      recordPersonasWithoutSignIn(ctx, run)
      ctx.startThreatModel(run, profiles)
    }
    return
  }

  if (run.phase === 'verification') {
    // As `startThreatModel` does: what a power cut took is known before anything is judged by the record.
    const looking = ctx.storage.lostAnswers.lookBeforeGoingOn(run.id)
    if (looking) {
      const goOn = looking.then(
        () => ctx.scheduleWake(),
        (error: unknown) => reportWakeStepFailure(ctx, run.id, 'stored_answers_look', error),
      )
      trackMaintenance(ctx, goOn)
      return
    }
    ctx.driveVerification(run)
    return
  }
}

function loadWakeProfiles(ctx: ExecutionContext): WakeProfileLoad {
  try {
    return { ok: true, resolution: resolveRuntimeModelProfiles(ctx.storage) }
  } catch (error) {
    return { ok: false, error }
  }
}

/** Whether the run may start or go on; one that may not is failed with the refusal. Any other fault is the wake step's to report. */
function admitRunIntake(ctx: ExecutionContext, run: Run): boolean {
  try {
    if (phaseRequiresLlmProfiles(run)) requireRunIntake(ctx.storage, run)
    else requireRunTargets(run) // a verification replays requests and reads no source
    return true
  } catch (error) {
    if (!(error instanceof RunIntakeRefusedError)) throw error
    const { code, message } = error
    const fail = () => {
      ctx.storage.setStatus(run, 'failed')
      ctx.storage.event(run.id, 'threat_model.failed', message, { code })
      ctx.storage.writeReport(ctx.storage.run(run.id), true)
    }
    ctx.storage.lostAnswers.endBeforeForcing(run.id, () => ctx.storage.transaction(fail))
    return false
  }
}

function failRuntimeProfileLoad(ctx: ExecutionContext, run: Run, error: unknown): void {
  if (!(error instanceof RuntimeModelProfileError)) {
    reportWakeStepFailure(ctx, run.id, 'runtime_profiles', error)
    return
  }
  wakeStep(ctx, run.id, 'runtime_profiles', () => {
    const message = redact(error.message)
    const fail = () => {
      ctx.storage.setStatus(run, 'failed')
      ctx.storage.event(run.id, 'v9.option7.unconfigured', message, {
        code: error.code,
        role: 'tactical',
        enabledProfiles: 0,
      })
      ctx.storage.event(run.id, 'threat_model.failed', `Threat modeling failed: ${message}`)
      ctx.storage.writeReport(ctx.storage.run(run.id), true)
    }
    ctx.storage.lostAnswers.endBeforeForcing(run.id, () => ctx.storage.transaction(fail))
  })
}

/**
 * Run one per-run wake step; a throw is reported as a structured `run.wake_step_failed` event and never disposes
 * the run, evicts its vault, or aborts the remaining wake pass. Returns `undefined` when the step failed.
 */
function wakeStep<T>(
  ctx: ExecutionContext,
  runId: string,
  step: WakeStep,
  fn: () => T,
): T | undefined {
  try {
    return fn()
  } catch (error) {
    reportWakeStepFailure(ctx, runId, step, error)
    return undefined
  }
}

/**
 * Run one run-agnostic wake phase; a throw has no run to attribute an event to, so it is surfaced as one redacted
 * `KOVO_WAKE_PASS` process warning and the rest of the pass still runs. Returns `undefined` when the phase failed.
 */
function wakePassStep<T>(step: WakePassStep, fn: () => T): T | undefined {
  try {
    return fn()
  } catch (error) {
    const { errorClass, message } = describeWakeError(error)
    process.emitWarning(`Wake phase ${step} failed (${errorClass}): ${message}`, {
      code: 'KOVO_WAKE_PASS',
    })
    return undefined
  }
}

/** Record one failed step. The event does not wake the scheduler: the next real event or safety tick retries it. */
function reportWakeStepFailure(
  ctx: ExecutionContext,
  runId: string,
  step: WakeStep,
  error: unknown,
): void {
  const { errorClass, message } = describeWakeError(error)
  ctx.safeEvent(
    runId,
    WAKE_STEP_FAILED_EVENT_KIND,
    `Wake step ${step} failed (${errorClass}); run left untouched.`,
    {
      runId,
      step,
      errorClass,
      error: message,
    },
  )
}
