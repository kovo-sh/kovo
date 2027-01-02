/**
 * `Execution` scheduling helpers: OOB drain + final report, orphan reaping and worker dispatch.
 */
import type { ExecutionContext } from './execution-contract.ts'
import { evictCapabilityVault, trackMaintenance } from './execution-run-lifecycle.ts'
import { authorize } from './execution-grants.ts'
import { assessmentAssignments, type Assignment, type Run } from '../store.ts'
import { recordVerificationOrRetestFailure } from '../run-actor.ts'
import {
  drainPendingOob as drainRelayOob,
  scheduleFinalReport as scheduleOobFinalReport,
  type OobDrainOptions,
  type OobDrainResult,
} from './assignments/report-finalizer.ts'
import { claimAssignment, reapOrphanedRunningAssignments } from '../assignment-claim.ts'
import { settleOrReport } from '../run-disposers.ts'
import { defaultWorkerConcurrency, maxWorkerConcurrency } from '../../domain.ts'
import { workerSubjectOf } from '../../shared/worker-subject.ts'
import { findings } from '../storage/schema.ts'
import { and, eq } from 'drizzle-orm'
import { demoteFindingAndRestoreDependents } from '../verify/inline/exec-verify-finding-store.ts'
import { RETIRED_LEGACY_SPEC_REASON } from '../verify/replay/replay-verifier.ts'
import { OnWorker } from '../storage/assignment-machine.ts'
import { hiddenText, type HiddenText } from '../core/redact/hidden-text.ts'
import type { ExecAdmittedJob } from './exec-exchange.ts'
import { AddressRefusedError, requireOwnAddresses } from './run-own-addresses.ts'
import { shownRunError } from './run-secrets.ts'

type Active = ExecAdmittedJob

export async function drainPendingOob(
  ctx: ExecutionContext,
  runOrId: Pick<Run, 'id'> | string,
  options: OobDrainOptions = {},
  signal?: AbortSignal,
): Promise<OobDrainResult> {
  const runId = typeof runOrId === 'string' ? runOrId : runOrId.id
  using lease = ctx.oobDrain.begin(runId)
  const bound = signal ? AbortSignal.any([signal, lease.signal]) : lease.signal
  const result = await drainRelayOob(ctx.canaryBroker, runId, bound, options)
  ctx.lastOobDrain.set(runId, result)
  ctx.safeEvent(
    runId,
    'oob.drain_complete',
    `OOB drain ${result.kind === 'drained' ? 'finished' : 'timed out'} in ${result.oobDrainMs} ms ` +
      `(${result.promotedLate} late callback(s) promoted, ${result.remaining} still pending).`,
    { ...result },
  )
  return result
}

export function scheduleFinalReport(ctx: ExecutionContext, run: Run): void {
  scheduleOobFinalReport(
    {
      storage: ctx.storage,
      relay: ctx.canaryBroker,
      coordinator: ctx.oobDrain,
      lastDrain: ctx.lastOobDrain,
      drain: (runId, signal) => ctx.drainPendingOob(runId, {}, signal),
      spawn: (label, fn) => ctx.spawnRunTask(run.id, label, fn),
      onFinalized: finalizedRunId => {
        // A failed read is thrown and reported: the run may go on, and the next wake disposes of one that is over.
        const current = ctx.storage.findRun(finalizedRunId)
        if (current.ok && current.value.status !== 'complete' && current.value.phase !== 'complete')
          return
        evictCapabilityVault(ctx, finalizedRunId)
        queueMicrotask(() => {
          ctx.scheduleRunDisposal(finalizedRunId, 'completed', 'final report written')
        })
      },
    },
    run,
  )
}

export function reapOrphanedAssignments(ctx: ExecutionContext, run: Run): number {
  const activeLeases = new Set<string>(ctx.claimRegistry.activeLeases())
  for (const j of ctx.active.values()) if (j.assignment.lease) activeLeases.add(j.assignment.lease)
  return reapOrphanedRunningAssignments(ctx.storage, run, {
    activeAssignmentIds: new Set(ctx.active.keys()),
    activeLeases,
    claimRegistry: ctx.claimRegistry,
    reportError: (id, k, m, d) => ctx.safeEvent(id, k, m, d),
    onVerificationOrRetestExpired: (w, reason) => {
      recordVerificationOrRetestFailure(
        ctx.storage,
        run,
        w,
        w.phase === 'retest' ? 'retest' : 'worker',
        w.phase === 'retest'
          ? hiddenText`Retest lease expired`
          : hiddenText`Verification lease expired`,
        reason,
      )
    },
  }).reapedIds.length
}

/**
 * An older Kovo left findings that waited for the replay of a stored spec, and workers queued for it. Every such spec is
 * retired, so the findings are dismissed and the workers canceled; nothing is sent. Returns whether a worker was canceled.
 */
function retireStoredReplays(
  ctx: ExecutionContext,
  run: Run,
  workers: readonly Assignment[],
): boolean {
  const waiting = ctx.storage.db
    .select()
    .from(findings)
    .where(
      and(
        eq(findings.runId, run.id),
        eq(findings.goalRevision, run.goalRevision),
        eq(findings.findingKind, 'multi_step_chain'),
      ),
    )
    .all()
    .filter(f => f.finding.status === 'pending' && f.replaySpecId !== null)
  const replays = workers.filter(
    w => w.status === 'queued' && workerSubjectOf(w).kind === 'stored_proof',
  )
  if (waiting.length === 0 && replays.length === 0) return false
  ctx.storage.transaction(
    () => {
      for (const { id, finding } of waiting)
        demoteFindingAndRestoreDependents(ctx.storage, run, id, {
          verificationTier: null,
          finding: {
            ...{ ...finding, status: 'dismissed', confidence: 'medium' },
            reason: RETIRED_LEGACY_SPEC_REASON,
          },
        })
      for (const w of replays)
        ctx.storage.sendWorker(w.id, OnWorker.Cancel(), {
          outcome: 'Canceled: Kovo no longer replays stored specs.',
        })
    },
    { behavior: 'immediate' },
  )
  return replays.length > 0
}

/** `approvedOrigins`: what `runTargetsOf` answered. No worker is started at any other address. */
export function driveVerification(
  ctx: ExecutionContext,
  run: Run,
  approvedOrigins: ReadonlySet<string>,
): void {
  const workers = ctx.storage.workerList(run.id)
  const maxConc = Math.max(
    1,
    Math.min(maxWorkerConcurrency, run.workerConcurrency || defaultWorkerConcurrency),
  )

  // Ensure baseline verification workers exist for every approved asset
  for (const asset of run.candidates.filter(c => run.approved.includes(c.id))) {
    const existing = workers.find(
      w =>
        w.phase === 'verification' &&
        w.assetId === asset.id &&
        workerSubjectOf(w).kind === 'none' &&
        w.goalRevision === run.goalRevision &&
        w.status !== 'canceled',
    )
    if (!existing) {
      const { analysis } = assessmentAssignments(workers, asset.id, run.goalRevision)
      ctx.storage.makeWorker(
        run,
        'verification',
        asset,
        `Baseline verify · ${new URL(asset.origin).hostname}`,
        'Verify recorded baseline response and access policy evidence inside an air-gapped container.',
        {
          ...(analysis?.status === 'complete' ? { input: analysis } : {}),
          sourceOrigins: [asset.origin],
        },
      )
    }
  }

  const verificationWorkers = () =>
    ctx.storage
      .workerList(run.id)
      .filter(
        w =>
          w.phase === 'verification' &&
          w.goalRevision === run.goalRevision &&
          w.sourceOrigins.every(o => approvedOrigins.has(o)),
      )
  let updatedWorkers = verificationWorkers()
  // R3-07 phase-agnostic reaper (replaces H-27 verification-only loop).
  if (reapOrphanedAssignments(ctx, run) > 0) updatedWorkers = verificationWorkers()
  if (retireStoredReplays(ctx, run, updatedWorkers)) updatedWorkers = verificationWorkers()

  const queued = updatedWorkers.filter(w => w.status === 'queued')
  const activeCount = [...ctx.active.values()].filter(
    j => j.holdsWorkerSlot && j.assignment.runId === run.id,
  ).length

  if (
    !queued.length &&
    updatedWorkers.every(
      w => w.status === 'complete' || w.status === 'canceled' || w.status === 'failed',
    )
  ) {
    // v6: never finalize while async OOB callbacks can still land. A bounded drain promotes late
    // callbacks (Fixture #2 delivers 15–30 s after the response) before the report is written.
    ctx.scheduleFinalReport(run)
    return
  }

  let slots = Math.max(0, maxConc - activeCount)
  for (const worker of queued) {
    if (slots <= 0) break
    if (ctx.active.has(worker.id)) continue
    if (startVerificationWorker(ctx, run, worker)) slots -= 1
  }
}

function claimAndDispatchWorker(
  ctx: ExecutionContext,
  run: Run,
  worker: Assignment,
  eventPrefix: 'worker' | 'retest',
  failureLabel: HiddenText,
  work: (job: Active) => Promise<void>,
  skipIfUnauthorized: boolean,
): boolean {
  const claim = claimAssignment(ctx.storage, {
    runId: run.id,
    assignmentId: worker.id,
    leaseKind: eventPrefix === 'retest' ? 'retest' : 'verification',
    outcome: null,
    registry: ctx.claimRegistry,
    reportError: (id, k, m, d) => ctx.safeEvent(id, k, m, d),
    releaseStatus: 'queued',
    afterClaimInTx: () => {
      ctx.storage.event(run.id, `${eventPrefix}.started`, worker.title + ' started.', {
        assignmentId: worker.id,
      })
    },
  })
  if (!claim) return false
  const claimed = claim.assignment
  const scope = new DisposableStack()
  const job = ctx.active.admit(scope, claim, claimed.sourceOrigins, {
    controller: new AbortController(),
    holdsWorkerSlot: true,
  })
  const runWork = async () => {
    try {
      await requireOwnAddresses(ctx, run.id, job.controller.signal)
      await work(job)
    } catch (error) {
      if (job.controller.signal.aborted) {
        // An abort (revoke, run disposal, shutdown) is a cancellation, never a retest verdict. `settle` leaves a row
        // the revoke already canceled untouched. An aborted verification is requeued by `claim.release()` below.
        if (eventPrefix === 'retest')
          claim.settle({
            status: 'canceled',
            outcome: 'Verify Fix retest aborted before a verdict.',
            eventKind: 'worker.canceled',
            eventMessage: 'Verify Fix retest canceled after its run was aborted.',
          })
        return
      }
      const refused = error instanceof AddressRefusedError
      // The run is paused, and nothing was tried: `claim.release()` below queues the verification again.
      if (refused && eventPrefix === 'worker') return
      const msg = refused ? error.refusal : shownRunError(ctx.storage, run, error, 400)
      if (skipIfUnauthorized) {
        // A storage fault here is no answer, so the failure is still recorded: the write below is the lease holder's only.
        const allowed = settleOrReport(
          run.id,
          'worker.failure_authorize',
          () => authorize(ctx, job),
          (id, k, m, d) => ctx.safeEvent(id, k, m, d),
          { assignmentId: claimed.id, failure: msg },
        )
        if (allowed.ok && !allowed.value) return
      }
      recordVerificationOrRetestFailure(ctx.storage, run, claimed, eventPrefix, failureLabel, msg)
    } finally {
      scope.dispose()
      claim.release()
      ctx.scheduleWake()
    }
  }
  const abandon = () => {
    scope.dispose()
    claim.release()
  }
  let task: ReturnType<typeof ctx.spawnRunTask>
  try {
    task = ctx.spawnRunTask(
      run.id,
      `${eventPrefix === 'worker' ? 'verification' : 'retest'}:${claimed.id}`,
      runWork,
      { controller: job.controller },
    )
  } catch (error) {
    abandon()
    throw error
  }
  if (!task.started) {
    abandon()
    const draining = ctx.disposingRuns.get(run.id)
    if (draining)
      trackMaintenance(
        ctx,
        draining.finally(() => ctx.scheduleWake()),
      )
    return false
  }
  return true
}

function startVerificationWorker(ctx: ExecutionContext, run: Run, worker: Assignment): boolean {
  return claimAndDispatchWorker(
    ctx,
    run,
    worker,
    'worker',
    hiddenText`Verification failed`,
    job => ctx.verifier.verifyBaselineJob(job),
    true,
  )
}

export function startRetestWorker(ctx: ExecutionContext, run: Run, worker: Assignment): boolean {
  return claimAndDispatchWorker(
    ctx,
    run,
    worker,
    'retest',
    hiddenText`Verify Fix retest failed`,
    job => ctx.verifier.runRetestJob(job),
    false,
  )
}
