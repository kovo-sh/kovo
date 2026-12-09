/**
 * Event-driven scheduler layer of the `Execution` class chain (contract -> run lifecycle -> grants -> lanes ->
 * scheduling -> wake -> `Execution`): one `wake()` pass revokes unauthorized jobs, reconciles tracked runs,
 * dispatches pending retests and drives every runnable run into its current phase.
 */
import { privateModelProfiles, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { deriveRunActorState, type TerminalRunActorState } from '../run-actor.ts'
import { settleOrReport } from '../run-disposers.ts'
import type { Run } from '../store.ts'
import { ExecutionScheduling } from './execution-scheduling.ts'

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

    // Slice 3: stop the concurrent deterministic lane as soon as its run leaves investigation or
    // is no longer authorized. Tracked via maintenanceTasks; Phase-3 gates on the settle promise.
    for (const [runId, lane] of this.agenticLaneJobs) {
      try {
        const current = this.storage.run(runId)
        const active =
          current.status === 'running' &&
          (current.phase === 'investigation' ||
            (Boolean(lane.allowThreatModelPhase) && current.phase === 'threat_model'))
        if (!active) this.trackMaintenance(this.abortAgenticLane(current, 'run left investigation'))
      } catch {
        try {
          lane.controller.abort(new Error('run unavailable'))
        } catch {
          /* already aborted */
        }
        this.agenticLaneJobs.delete(runId)
      }
    }

    // Stop background login-persona session refreshers for any run that paused, stopped, failed, or completed
    for (const runId of [...this.runAuthStarted.keys()]) {
      try {
        const current = this.storage.run(runId)
        if (current.status !== 'running' || current.phase === 'complete') {
          this.personaAuth.stopRunRefreshers(runId)
          this.runAuthStarted.delete(runId)
        }
      } catch {
        this.personaAuth.stopRunRefreshers(runId)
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
    const trackedRunIds = new Set<string>([
      ...this.actors.keys(),
      ...this.startedLabRuns,
      ...this.capabilityVaults.keys(),
    ])
    for (const runId of trackedRunIds) {
      try {
        const current = this.storage.run(runId)
        if (
          current.status === 'complete' ||
          current.status === 'failed' ||
          current.status === 'stopped' ||
          current.phase === 'complete'
        ) {
          if (
            (current.status === 'complete' || current.phase === 'complete') &&
            this.hasActiveRetest(runId)
          ) {
            continue
          }
          const terminalState: TerminalRunActorState =
            current.status === 'failed'
              ? 'failed'
              : current.status === 'stopped'
                ? 'canceled'
                : 'completed'
          this.evictCapabilityVault(runId)
          this.scheduleRunDisposal(runId, terminalState, `run ${current.status}`)
        } else {
          const actor = this.actors.get(runId)
          if (actor && !actor.isTerminal && actor.state !== 'stopping') {
            const targetState = deriveRunActorState(current)
            actor.reconcileWithPersisted(targetState, `wake:${current.status}:${current.phase}`)
            if (current.status === 'paused' || current.status === 'budget_paused')
              this.trackMaintenance(actor.context.reconcileResourcesForState(current.status))
          }
        }
        this.emitRunLiveness(current)
      } catch {
        this.evictCapabilityVault(runId)
        this.scheduleRunDisposal(runId, 'canceled', 'run unavailable')
      }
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
      this.ensureVariantSweepsForConfirmedFindings(run)
      this.routeOperatorBoardMessages(run)
      this.reapOrphanedAssignments(run)
      this.emitRunLiveness(run)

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
        if (!this.threatModeling.has(run.id)) this.startThreatModel(run, profiles)
        continue
      }

      if (run.phase === 'verification') {
        this.driveVerification(run)
        continue
      }
    }
  }
}
