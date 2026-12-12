/**
 * Event-driven scheduler layer of the `Execution` class chain (contract -> run lifecycle -> grants -> lanes ->
 * scheduling -> wake -> `Execution`): one `wake()` pass revokes unauthorized jobs, reconciles tracked runs,
 * dispatches pending retests and drives every runnable run into its current phase.
 */
import { privateModelProfiles, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { deriveRunActorState, type TerminalRunActorState } from '../run-actor.ts'
import { settleOrReport } from '../run-disposers.ts'
import type { Run } from '../store.ts'
import { RunNotFoundError } from '../core/ports/oob-drain.ts'
import { ExecutionScheduling } from './execution-scheduling.ts'

/** Per-run wake steps whose failure is reported instead of treated as a deleted run. */
type WakeStep = 'run_lookup' | 'terminal_disposal' | 'actor_reconcile' | 'liveness'

export abstract class ExecutionWake extends ExecutionScheduling {
  /** Phase-1 threat-model / run-session launcher (owned by the `Execution` facade's composition wiring). */
  protected abstract startThreatModel(run: Run, profiles: readonly ResolvedModelProfile[]): void

  // --- Event-Driven Scheduler ---

  wake(): void {
    if (this.stopped) return
    // 0. Mirror roster state and retire warm members on stop/scope revocation.
    this.board.syncTrackedRuns()

    // 1. Revoke/abort any active job that lost authorization
    for (const [id, job] of [...this.active.entries()]) {
      if (this.authorize(job)) continue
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

    for (const [runId, task] of this.coordinator) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }
    for (const [runId, task] of this.threatModeling) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }
    for (const [runId, task] of this.plannerTasks) {
      if (!this.currentCoordinator(runId, task)) task.controller.abort()
    }

    // Stop background login-persona session refreshers for any run that paused, stopped, failed, or completed
    for (const runId of [...this.runAuthStarted.keys()]) {
      try {
        const current = this.storage.run(runId)
        if (current.status !== 'running' || current.phase === 'complete') {
          this.personaAuth.stopRunRefreshers(runId, 'run')
          this.runAuthStarted.delete(runId)
        }
      } catch {
        this.personaAuth.stopRunRefreshers(runId, 'run')
        this.runAuthStarted.delete(runId)
      }
    }
    for (const [runId, ctrl] of [...this.runAuthInFlight.entries()]) {
      try {
        const current = this.storage.run(runId)
        if (current.status !== 'running') {
          ctrl.abort()
        }
      } catch {
        ctrl.abort()
      }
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
          this.evictCapabilityVault(runId)
          this.scheduleRunDisposal(runId, 'canceled', 'run unavailable')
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
    for (const run of this.storage.runsWithPendingRetests()) {
      const tenantId = this.runTenantId(run)
      if (this.runtime.killSwitch.isActive(tenantId)) continue
      const draining = this.disposingRuns.get(run.id)
      if (draining) {
        this.trackMaintenance(draining.finally(() => this.scheduleWake()))
        continue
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
          continue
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
          this.scheduleRunDisposal(
            run.id,
            'canceled',
            'reset aborted context before retest',
          ).finally(() => this.scheduleWake()),
        )
        continue
      }
      const retests = this.storage
        .workerList(run.id)
        .filter(w => w.phase === 'retest' && w.status === 'queued')
      for (const worker of retests) {
        if (this.active.has(worker.id)) continue
        this.startRetestWorker(run, worker)
      }
    }

    // 3. Process runnable runs
    const profiles = this.deterministicOnly ? [] : privateModelProfiles(this.storage) // `--no-llm` never loads a model profile
    for (const run of this.storage.runnable()) {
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
        continue
      }
      const draining = this.disposingRuns.get(run.id)
      if (draining) {
        this.trackMaintenance(draining.finally(() => this.scheduleWake()))
        continue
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
          continue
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
        continue
      }
      const actor = this.ensureRunActor(run)
      const desiredState = deriveRunActorState(run)
      actor.reconcileWithPersisted(desiredState, `runnable:${run.status}:${run.phase}`)
      this.ensureEffectiveConfigRecorded(run, profiles)
      if (this.storage.checkBudgetExceeded(run.id)) continue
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
        continue
      }

      if (run.phase === 'threat_model' || run.phase === 'investigation') {
        // pure v9 owns live runs; the Recall v10 matrix sweep is the sole `--no-llm` path
        // Successor handoff (pause -> resume while the aborted task still unwinds): the old task keeps its slot, so no
        // second task starts here. Its session cannot settle the run (the pause bumped `sessionEpoch`), and the task's
        // `finally` frees the slot and schedules the wake that starts the successor. That successor owns the run.
        if (!this.threatModeling.has(run.id)) this.startThreatModel(run, profiles)
        continue
      }

      if (run.phase === 'verification') {
        this.driveVerification(run)
        continue
      }
    }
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

  private reportWakeStepFailure(runId: string, step: WakeStep, error: unknown): void {
    const errorClass = error instanceof Error ? error.name : typeof error
    const message = error instanceof Error ? error.message : String(error)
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
