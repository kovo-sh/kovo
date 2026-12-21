/**
 * `Execution` scheduling helpers: OOB drain + final report, orphan reaping and worker dispatch.
 */
import type { ExecutionContext } from './execution-contract.ts'
import { evictCapabilityVault, trackMaintenance } from './execution-run-lifecycle.ts'
import { approvedOriginsSet, authorize } from './execution-grants.ts'
import { assessmentAssignments, type Assignment, type Run } from '../store.ts'
import { recordVerificationOrRetestFailure, rollbackRejectedWorkerSpawn } from '../run-actor.ts'
import {
  drainPendingOob as drainRelayOob,
  scheduleFinalReport as scheduleOobFinalReport,
  withUnackedPromotionGap,
  type OobDrainOptions,
  type OobDrainResult,
} from './assignments/oob-drain.ts'
import { claimAssignment, reapOrphanedRunningAssignments } from '../assignment-claim.ts'
import { settleOrReport } from '../run-disposers.ts'
import { defaultWorkerConcurrency, maxWorkerConcurrency } from '../../domain.ts'
import { findings } from '../storage/schema.ts'
import { and, eq } from 'drizzle-orm'
import { redact } from '../redact.ts'
import type { ExecActiveJob } from './exec-exchange.ts'

type Active = ExecActiveJob


export async function drainPendingOob(
  ctx: ExecutionContext,
  runOrId: Pick<Run, 'id'> | string,
  options: OobDrainOptions = {},
): Promise<OobDrainResult> {
  const runId = typeof runOrId === 'string' ? runOrId : runOrId.id
  // Convert already-delivered callbacks first: they may have landed while verification workers
  // were finishing, before this drain started. Callbacks that arrive during the bounded wait are
  // converted by the proxy as the shared drain promotes them (a promotion is claim-once, so a
  // post-drain call would never see them again). DA2-L08 P0-1: a claimed promotion whose write
  // fails is parked in the verifier's outbox and retried on every later pass, never swallowed.
  let promotedReceipts = ctx.verifier.promoteReceiptOob(runId)
  const convertingRelay = new Proxy(ctx.canaryBroker, {
    get: (target, prop, receiver) => {
      if (prop === 'promoteLate') {
        return (opts: { runId?: string; now?: number } = {}) => {
          const promotions = target.promoteLate(opts)
          promotedReceipts += ctx.verifier.convertOobPromotions(runId, promotions)
          return promotions
        }
      }
      const value = Reflect.get(target, prop, receiver)
      return typeof value === 'function' ? value.bind(target) : value
    },
  })
  const drained = await drainRelayOob(convertingRelay, runId, options)
  // Final outbox retry: anything still unacked after it is a claimed callback with no confirmed finding.
  promotedReceipts += ctx.verifier.convertOobPromotions(runId, [])
  const result = withUnackedPromotionGap(drained, ctx.verifier.unackedOobPromotions(runId))
  ctx.lastOobDrain.set(runId, result)
  ctx.safeEvent(
    runId,
    'oob.drain_complete',
    `OOB drain ${result.kind === 'drained' ? 'finished' : 'timed out'} in ${result.oobDrainMs} ms ` +
      `(${result.promotedLate} late callback(s) promoted, ${promotedReceipts} confirmed by ProofReceipt, ` +
      `${result.remaining} still pending).`,
    { ...result, promotedReceipts },
  )
  return result
}

export function scheduleFinalReport(ctx: ExecutionContext, run: Run): void {
  scheduleOobFinalReport(
    {
      storage: ctx.storage,
      relay: ctx.canaryBroker,
      draining: ctx.verificationDraining,
      lastDrain: ctx.lastOobDrain,
      drain: (runId, signal) => ctx.drainPendingOob(runId, signal ? { signal } : {}),
      spawn: (label, fn) => ctx.spawnRunTask(run.id, label, fn),
      onFinalized: finalizedRunId => {
        try {
          const current = ctx.storage.run(finalizedRunId)
          if (current.status === 'complete' || current.phase === 'complete') {
            evictCapabilityVault(ctx, finalizedRunId)
            queueMicrotask(() => {
              ctx.scheduleRunDisposal(finalizedRunId, 'completed', 'final report written')
            })
          }
        } catch {
          evictCapabilityVault(ctx, finalizedRunId)
          queueMicrotask(() => {
            ctx.scheduleRunDisposal(finalizedRunId, 'completed', 'final report written')
          })
        }
      },
    },
    run,
  )
}

export function reapOrphanedAssignments(ctx: ExecutionContext, run: Run): number {
  const activeLeases = new Set<string>(ctx.claimRegistry.activeLeases())
  for (const j of ctx.active.values())
    if (j.assignment.lease) activeLeases.add(j.assignment.lease)
  const hasActiveDet = ctx.agenticLaneJobs.has(run.id)
  return reapOrphanedRunningAssignments(ctx.storage, run, {
    activeAssignmentIds: new Set(ctx.active.keys()),
    activeLeases,
    claimRegistry: ctx.claimRegistry,
    hasActiveDeterministicPass: hasActiveDet,
    reportError: (id, k, m, d) => ctx.safeEvent(id, k, m, d),
    onVerificationOrRetestExpired: (w, reason) => {
      recordVerificationOrRetestFailure(
        ctx.storage,
        run,
        w,
        w.phase === 'retest' ? 'retest' : 'worker',
        w.phase === 'retest' ? 'Retest lease expired' : 'Verification lease expired',
        reason,
      )
    },
  }).reapedIds.length
}

export function driveVerification(ctx: ExecutionContext, run: Run): void {
  settleOrReport(
    run.id,
    'approval.reconcile',
    () => ctx.tier3Approvals.reconcileSettledApprovalWorkers(run),
    (id, k, m, d) => ctx.safeEvent(id, k, m, d),
  )
  const approvedOrigins = approvedOriginsSet(run)
  const workers = ctx.storage.workerList(run.id)
  const maxConc = Math.max(
    1,
    Math.min(maxWorkerConcurrency, run.workerConcurrency || defaultWorkerConcurrency),
  )

  // 1. Ensure verification workers exist for every pending replay spec in current goalRevision
  const pendingFindings = ctx.storage.db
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
    .filter(
      f =>
        f.finding.status === 'pending' &&
        f.replaySpecId &&
        run.approved.includes(f.assetId) &&
        f.sourceOrigins.every(o => approvedOrigins.has(o)),
    )

  for (const row of pendingFindings) {
    const existing = workers.find(
      w => w.phase === 'verification' && w.stepId === row.replaySpecId && w.status !== 'canceled',
    )
    if (!existing) {
      const asset = run.candidates.find(c => c.id === row.assetId)
      ctx.storage.makeWorker(
        run,
        'verification',
        asset,
        // kovo-cap: render:worker-title-excerpt
        `Replay verify · ${row.finding.title.slice(0, 80)}`,
        `Zero-LLM deterministic replay verification of spec ${row.replaySpecId}.`,
        {
          stepId: row.replaySpecId,
          sourceOrigins: row.sourceOrigins,
        },
      )
    }
  }

  // 2. Ensure baseline verification workers exist for every approved asset
  for (const asset of run.candidates.filter(c => run.approved.includes(c.id))) {
    const existing = workers.find(
      w =>
        w.phase === 'verification' &&
        w.assetId === asset.id &&
        w.stepId === null &&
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
          input: analysis?.status === 'complete' ? analysis : undefined,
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

  const queued = updatedWorkers.filter(w => w.status === 'queued')
  const activeCount = [...ctx.active.values()].filter(j => j.assignment.runId === run.id).length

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
  failureLabel: string,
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
  const job: Active = {
    assignment: claimed,
    origins: new Set(claimed.sourceOrigins),
    controller: new AbortController(),
  }
  ctx.active.set(claimed.id, job)
  const runWork = async () => {
    try {
      await work(job)
    } catch (error) {
      if (skipIfUnauthorized && (!authorize(ctx, job) || job.controller.signal.aborted)) return
      const msg = redact(error instanceof Error ? error.message : String(error)).slice(0, 400)
      recordVerificationOrRetestFailure(
        ctx.storage,
        run,
        claimed,
        eventPrefix,
        failureLabel,
        msg,
      )
    } finally {
      ctx.active.delete(claimed.id)
      claim.release()
      ctx.scheduleWake()
    }
  }
  const task = ctx.spawnRunTask(
    run.id,
    `${eventPrefix === 'worker' ? 'verification' : 'retest'}:${claimed.id}`,
    runWork,
    { controller: job.controller },
  )
  if (!task.started) {
    ctx.active.delete(claimed.id)
    ctx.claimRegistry.unregister(claimed.id, claimed.lease ?? undefined)
    rollbackRejectedWorkerSpawn(ctx.storage, claimed)
    const draining = ctx.disposingRuns.get(run.id)
    if (draining) trackMaintenance(ctx, draining.finally(() => ctx.scheduleWake()))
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
    'Verification failed',
    job =>
      job.assignment.stepId
        ? ctx.verifier.verifyReplaySpecJob(job, job.assignment.stepId)
        : ctx.verifier.verifyBaselineJob(job),
    true,
  )
}

export function startRetestWorker(ctx: ExecutionContext, run: Run, worker: Assignment): boolean {
  return claimAndDispatchWorker(
    ctx,
    run,
    worker,
    'retest',
    'Verify Fix retest failed',
    job => ctx.verifier.runRetestJob(job),
    false,
  )
}
