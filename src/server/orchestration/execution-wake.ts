/**
 * Event-driven scheduler layer of the `Execution` class chain (contract -> run lifecycle -> grants -> lanes ->
 * scheduling -> wake -> `Execution`): one `wake()` pass revokes unauthorized jobs, reconciles tracked runs,
 * dispatches pending retests and drives every runnable run into its current phase.
 */
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { redact } from '../redact.ts'
import { deriveRunActorState, type TerminalRunActorState } from '../run-actor.ts'
import { settleOrReport } from '../run-disposers.ts'
import type { Run } from '../store.ts'
import { RunNotFoundError } from '../core/ports/oob-drain.ts'
import type { ExecActiveJob } from './exec-exchange.ts'
import { ExecutionScheduling } from './execution-scheduling.ts'
import {
  resolveRuntimeModelProfiles,
  RuntimeModelProfileError,
} from './resolve-runtime-profiles.ts'

/** Per-run wake steps whose failure is reported instead of treated as a deleted run. */
type WakeStep =
  | 'job_revoke'
  | 'persona_auth_reconcile'
  | 'run_lookup'
  | 'run_unavailable_disposal'
  | 'terminal_disposal'
  | 'actor_reconcile'
  | 'liveness'
  | 'runtime_profiles'
  | 'retest_dispatch'
  | 'runnable_drive'

/** Run-agnostic wake phases: a throw is surfaced as a process warning and the remaining pass still runs. */
type WakePassStep = 'roster_sync' | 'retest_scan' | 'runnable_scan'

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

export abstract class ExecutionWake extends ExecutionScheduling {
  /** Phase-1 threat-model / run-session launcher (owned by the `Execution` facade's composition wiring). */
  protected abstract startThreatModel(run: Run, profiles: readonly ResolvedModelProfile[]): void

  // --- Event-Driven Scheduler ---

  wake(): void {
    if (this.stopped) return
    // `wake()` runs from a microtask and the safety interval, so a throw escaping it is an uncaught process fault:
    // every per-run step goes through `wakeStep` and every run-agnostic phase through `wakePassStep`.
    // 0. Mirror roster state and retire warm members on stop/scope revocation.
    this.wakePassStep('roster_sync', () => this.board.syncTrackedRuns())

    // 1. Revoke/abort any active job that lost authorization
    for (const [id, job] of [...this.active.entries()]) {
      this.wakeStep(job.assignment.runId, 'job_revoke', () => this.revokeIfUnauthorized(id, job))
    }

    for (const [runId, task] of this.coordinator) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }
    for (const [runId, task] of this.threatModeling) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }
    for (const [runId, task] of this.plannerTasks) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }

    // Stop background login-persona session refreshers for any run that paused, stopped, failed, or completed.
    // As with tracked runs below, only a typed missing-run lookup means the run is gone; any other read fault is
    // reported and leaves the run's refreshers and in-flight login untouched until a later wake reads it cleanly.
    for (const runId of [...this.runAuthStarted.keys()]) {
      this.wakeStep(runId, 'persona_auth_reconcile', () => {
        const current = this.readRunOrGone(runId)
        if (current === 'gone' || current.status !== 'running' || current.phase === 'complete') {
          this.personaAuth.stopRunRefreshers(runId, 'run')
          this.runAuthStarted.delete(runId)
        }
      })
    }
    for (const [runId, ctrl] of [...this.runAuthInFlight.entries()]) {
      this.wakeStep(runId, 'persona_auth_reconcile', () => {
        const current = this.readRunOrGone(runId)
        if (current === 'gone' || current.status !== 'running') ctrl.abort()
      })
    }

    // Tear down LabRunner containers and dispose RunActors/RunContexts for runs no longer active
    const trackedRunIds = new Set<string>([...this.actors.keys(), ...this.capabilityVaults.keys()])
    for (const runId of trackedRunIds) {
      let current: Run
      try {
        current = this.storage.run(runId)
      } catch (error) {
        // Only a typed missing-run lookup means the run is gone; any other read fault leaves the live run untouched.
        if (error instanceof RunNotFoundError) {
          this.wakeStep(runId, 'run_unavailable_disposal', () => {
            this.evictCapabilityVault(runId)
            this.scheduleRunDisposal(runId, 'canceled', 'run unavailable')
          })
        } else this.reportWakeStepFailure(runId, 'run_lookup', error)
        continue
      }
      if (
        current.status === 'complete' ||
        current.status === 'failed' ||
        current.status === 'stopped' ||
        current.phase === 'complete'
      ) {
        const settled = this.wakeStep(runId, 'terminal_disposal', () => {
          if (
            (current.status === 'complete' || current.phase === 'complete') &&
            this.hasActiveRetest(runId)
          ) {
            return 'retest_active'
          }
          const terminalState: TerminalRunActorState =
            current.status === 'failed'
              ? 'failed'
              : current.status === 'stopped'
                ? 'canceled'
                : 'completed'
          this.evictCapabilityVault(runId)
          this.scheduleRunDisposal(runId, terminalState, `run ${current.status}`)
          return 'disposing'
        })
        if (settled === 'retest_active') continue
      } else {
        const actor = this.actors.get(runId)
        if (actor && !actor.isTerminal && actor.state !== 'stopping') {
          this.wakeStep(runId, 'actor_reconcile', () => {
            const targetState = deriveRunActorState(current)
            actor.reconcileWithPersisted(targetState, `wake:${current.status}:${current.phase}`)
            if (current.status === 'paused' || current.status === 'budget_paused')
              this.trackMaintenance(actor.context.reconcileResourcesForState(current.status))
          })
        }
      }
      this.wakeStep(runId, 'liveness', () => this.emitRunLiveness(current))
    }

    // 2. Dispatch pending one-click Verify Fix retests (works even on completed runs, Zero-LLM!)
    const retestRuns = this.wakePassStep('retest_scan', () => this.storage.runsWithPendingRetests())
    for (const run of retestRuns ?? []) {
      this.wakeStep(run.id, 'retest_dispatch', () => this.dispatchPendingRetests(run))
    }

    // 3. Process runnable runs: each run is isolated, so one run's fault never starves its siblings this tick.
    let profileLoad: WakeProfileLoad | undefined
    const loadProfiles = (): WakeProfileLoad => (profileLoad ??= this.loadWakeProfiles())
    const runnableRuns = this.wakePassStep('runnable_scan', () => this.storage.runnable())
    for (const run of runnableRuns ?? []) {
      this.wakeStep(run.id, 'runnable_drive', () => this.driveRunnableRun(run, loadProfiles))
    }
  }

  /** Cancel one active job that lost authorization; called only through `wakeStep` so a fault stays per job. */
  private revokeIfUnauthorized(id: string, job: ExecActiveJob): void {
    if (this.authorize(job)) return
    job.controller.abort()
    settleOrReport(
      job.assignment.runId,
      'worker.cancel_unauthorized',
      () => {
        const current = this.storage.worker(id)
        if (
          (current.status === 'running' || current.status === 'waiting_approval') &&
          current.lease === job.assignment.lease
        ) {
          this.storage.transaction(() => {
            this.storage.updateWorker(id, {
              status: 'canceled',
              lease: null,
              leaseExpiresAt: null,
              outcome: 'Assignment authorization changed.',
            })
            this.storage.event(
              current.runId,
              'worker.canceled',
              'Assignment canceled after scope or status change.',
              { assignmentId: id },
            )
          })
        }
      },
      (rid, k, m, d) => this.safeEvent(rid, k, m, d),
      { assignmentId: id },
    )
    this.claimRegistry.unregister(id, job.assignment.lease ?? undefined)
    this.active.delete(id)
    this.disposeWorkerSessionClones(id)
  }

  /** Read a run, mapping only a typed missing-run lookup to `'gone'`; every other read fault propagates. */
  private readRunOrGone(runId: string): Run | 'gone' {
    try {
      return this.storage.run(runId)
    } catch (error) {
      if (error instanceof RunNotFoundError) return 'gone'
      throw error
    }
  }

  /** Dispatch one run's queued retest workers; called only through `wakeStep` so a fault stays per run. */
  private dispatchPendingRetests(run: Run): void {
    const tenantId = this.runTenantId(run)
    if (this.runtime.killSwitch.isActive(tenantId)) return
    const draining = this.disposingRuns.get(run.id)
    if (draining) {
      this.trackMaintenance(draining.finally(() => this.scheduleWake()))
      return
    }
    const existingActor = this.actors.get(run.id)
    if (
      existingActor &&
      (existingActor.isDisposed ||
        existingActor.isTerminal ||
        existingActor.state === 'stopping' ||
        existingActor.signal.aborted)
    ) {
      if (!existingActor.context.isDisposed) {
        this.trackMaintenance(
          this.scheduleRunDisposal(run.id, 'canceled', 'reset actor before retest').finally(() =>
            this.scheduleWake(),
          ),
        )
        return
      }
      this.actors.delete(run.id)
    }
    const existingCtx = this.runtime.getRunContext(run.id)
    if (
      existingCtx &&
      (existingCtx.isAborted || existingCtx.isDraining) &&
      !existingCtx.isDisposed
    ) {
      this.trackMaintenance(
        this.scheduleRunDisposal(run.id, 'canceled', 'reset aborted context before retest').finally(
          () => this.scheduleWake(),
        ),
      )
      return
    }
    const retests = this.storage
      .workerList(run.id)
      .filter(w => w.phase === 'retest' && w.status === 'queued')
    for (const worker of retests) {
      if (this.active.has(worker.id)) continue
      this.startRetestWorker(run, worker)
    }
  }

  /**
   * Drive one runnable run into its current phase. Called only through `wakeStep`, so a throw (e.g. a transient
   * SQLite lock in `checkBudgetExceeded` or a synchronous `startThreatModel` fault) is reported per run and the run
   * stays runnable, retried on the next wake.
   */
  private driveRunnableRun(run: Run, loadProfiles: () => WakeProfileLoad): void {
    const tenantId = this.runTenantId(run)
    if (this.runtime.killSwitch.isActive(tenantId)) {
      settleOrReport(
        run.id,
        'run.kill_switch_pause',
        () => {
          if (run.status === 'running') {
            this.storage.updateRun(run.id, { status: 'paused' })
            this.safeEvent(
              run.id,
              'run.kill_switch_paused',
              'Run paused because emergency kill switch is active.',
              { tenantId },
            )
          }
        },
        (rid, k, m, d) => this.safeEvent(rid, k, m, d),
        { tenantId },
      )
      this.scheduleRunDisposal(run.id, 'canceled', 'kill switch tripped')
      return
    }
    const draining = this.disposingRuns.get(run.id)
    if (draining) {
      this.trackMaintenance(draining.finally(() => this.scheduleWake()))
      return
    }
    const existingActor = this.actors.get(run.id)
    if (
      existingActor &&
      (existingActor.isDisposed ||
        existingActor.isTerminal ||
        existingActor.state === 'stopping' ||
        existingActor.signal.aborted)
    ) {
      if (!existingActor.context.isDisposed) {
        this.trackMaintenance(
          this.scheduleRunDisposal(run.id, 'canceled', 'reset actor on resume').finally(() =>
            this.scheduleWake(),
          ),
        )
        return
      }
      this.actors.delete(run.id)
    }
    const existingCtx = this.runtime.getRunContext(run.id)
    if (
      existingCtx &&
      (existingCtx.isAborted || existingCtx.isDraining) &&
      !existingCtx.isDisposed
    ) {
      this.trackMaintenance(
        this.scheduleRunDisposal(run.id, 'canceled', 'reset aborted context on resume').finally(
          () => this.scheduleWake(),
        ),
      )
      return
    }
    let profiles: readonly ResolvedModelProfile[] = []
    let profilesResolved = this.deterministicOnly
    if (!this.deterministicOnly) {
      const profileLoad = loadProfiles()
      if (profileLoad.ok) {
        profiles = profileLoad.resolution.profiles
        profilesResolved = true
      } else if (phaseRequiresLlmProfiles(run)) {
        // Only a run whose current phase cannot proceed without a model profile is failed by the load error.
        this.failRuntimeProfileLoad(run, profileLoad.error)
        return
      } else {
        // Non-LLM phases keep driving; the load fault is surfaced per run, never escalated to a run failure.
        this.reportWakeStepFailure(run.id, 'runtime_profiles', profileLoad.error)
      }
    }

    const actor = this.ensureRunActor(run)
    const desiredState = deriveRunActorState(run)
    actor.reconcileWithPersisted(desiredState, `runnable:${run.status}:${run.phase}`)
    // An unresolved profile set must not be pinned as the run's one-shot effective config.
    if (profilesResolved) this.ensureEffectiveConfigRecorded(run, profiles)
    if (this.storage.checkBudgetExceeded(run.id)) return
    this.routeOperatorBoardMessages(run)
    this.reapOrphanedAssignments(run)
    this.wakeStep(run.id, 'liveness', () => this.emitRunLiveness(run))

    if (profiles.length) {
      this.reconPlanner.startCoordinator(run, profiles)
    }

    if (
      run.capabilityTier >= 2 &&
      run.approvedPersonaIds.length > 0 &&
      (run.phase === 'threat_model' ||
        run.phase === 'investigation' ||
        run.phase === 'verification') &&
      this.needsLoginPersonaAuth(run)
    ) {
      this.ensureRunPersonasAuthenticated(run)
      return
    }

    if (phaseRequiresLlmProfiles(run)) {
      // pure v9 owns live runs; the Recall v10 matrix sweep is the sole `--no-llm` path
      // Successor handoff (pause -> resume while the aborted task still unwinds): the old task keeps its slot, so no
      // second task starts here. Its session cannot settle the run (the pause bumped `sessionEpoch`), and the task's
      // `finally` frees the slot and schedules the wake that starts the successor. That successor owns the run.
      if (!this.threatModeling.has(run.id)) {
        const loaded = this.deterministicOnly ? undefined : loadProfiles()
        if (loaded?.ok) {
          this.safeEvent(
            run.id,
            'llm.runtime_profile.resolved',
            'Resolved runtime model profiles.',
            loaded.resolution.provenance,
          )
        }
        this.startThreatModel(run, profiles)
      }
      return
    }

    if (run.phase === 'verification') {
      this.driveVerification(run)
      return
    }
  }

  private loadWakeProfiles(): WakeProfileLoad {
    try {
      return { ok: true, resolution: resolveRuntimeModelProfiles(this.storage) }
    } catch (error) {
      return { ok: false, error }
    }
  }

  private failRuntimeProfileLoad(run: Run, error: unknown): void {
    if (!(error instanceof RuntimeModelProfileError)) {
      this.reportWakeStepFailure(run.id, 'runtime_profiles', error)
      return
    }
    this.wakeStep(run.id, 'runtime_profiles', () => {
      const message = redact(error.message)
      this.storage.transaction(() => {
        this.storage.setStatus(run, 'failed')
        this.storage.event(run.id, 'v9.option7.unconfigured', message, {
          code: error.code,
          role: 'tactical',
          enabledProfiles: 0,
        })
        this.storage.event(run.id, 'threat_model.failed', `Threat modeling failed: ${message}`)
        this.storage.writeReport(this.storage.run(run.id), true)
      })
    })
  }

  /**
   * Run one per-run wake step; a throw is reported as a structured `run.wake_step_failed` event and never disposes
   * the run, evicts its vault, or aborts the remaining wake pass. Returns `undefined` when the step failed.
   */
  private wakeStep<T>(runId: string, step: WakeStep, fn: () => T): T | undefined {
    try {
      return fn()
    } catch (error) {
      this.reportWakeStepFailure(runId, step, error)
      return undefined
    }
  }

  /**
   * Run one run-agnostic wake phase; a throw has no run to attribute an event to, so it is surfaced as one redacted
   * `KOVO_WAKE_PASS` process warning and the rest of the pass still runs. Returns `undefined` when the phase failed.
   */
  private wakePassStep<T>(step: WakePassStep, fn: () => T): T | undefined {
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

  private reportWakeStepFailure(runId: string, step: WakeStep, error: unknown): void {
    const { errorClass, message } = describeWakeError(error)
    this.safeEvent(
      runId,
      'run.wake_step_failed',
      `Wake step ${step} failed (${errorClass}); run left untouched.`,
      {
        runId,
        step,
        errorClass,
        error: message,
      },
    )
  }
}
