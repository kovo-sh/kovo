/**
 * Persisted lifecycle co-transitions and the exhaustive startup crash-recovery contract (`R3-20`).
 *
 *  1. Atomic co-transitions when a run changes status (`paused`, `budget_paused`,
 *     `running`, `stopped`, `failed`, `complete`) — preserving in-flight investigation
 *     steps on pause->resume and enforcing full terminal closure on terminal states.
 *  2. Exhaustive startup crash-recovery contract across ALL 7 `RunStatus` values.
 *
 * What happens to the workers is decided by their owner (`assignment-machine.ts`), in the same transaction.
 * Store-owned (raw SQL writes) and storage-layer: the transition tables/validator it enforces live
 * in `core/ports/lifecycle.ts`; `src/server/lifecycle.ts` re-exports this module for app callers.
 */
import type { DatabaseSync } from 'node:sqlite'
import type { RunStatus } from '../../../domain.ts'
import { assertNever, isCanonicalRunStatus, isTerminalRunStatus } from '../../run-status.ts'
import { validateLifecycleTransition } from '../../core/ports/lifecycle.ts'
import { OnWorker } from '../assignment-machine.ts'
import type { Run } from '../store-session.ts'

// ============================================================================
// Co-Transitions on Persisted Run Status Changes
// ============================================================================

/** How many workers of a run now wait for a start, and how many ended without a result. */
export interface WorkerChanges {
  readonly queued: number
  readonly canceled: number
}

/** What a worker says when its run ended before it did. */
function terminalAssignmentOutcome(status: RunStatus): string {
  if (status === 'complete') return 'Stopped when run completed.'
  if (status === 'stopped') return 'Stopped when run ended.'
  return 'Interrupted before run finished.'
}

export interface RunCoTransitionContext {
  client: DatabaseSync
  /** Tells every worker of the run that is not over; one that ends by it gets `outcome`. */
  sendWorkers: (runId: string, event: OnWorker, outcome: string) => WorkerChanges
  event: (runId: string | null, kind: string, message: string, detail?: Record<string, unknown>) => void
  refreshReadyChainSteps: (runId: string, goalRevision: number) => void
}

/**
 * Explicit `approval_leases` presence probe: legacy schemas may predate the table, but once present every
 * lease UPDATE fault (lock, constraint, trigger, corruption) must propagate instead of reporting `0` rows.
 */
function approvalLeasesTablePresent(client: DatabaseSync): boolean {
  const row = client.prepare(
    `SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'approval_leases'`,
  ).get() as { present?: number } | undefined
  return row?.present === 1
}

/**
 * End-of-run closure, shared by the run's owner and crash recovery: ends its workers, `running` steps, pending approvals and
 * active leases, and retires its board members. Returns how many rows changed.
 */
function settleTerminalRunEntities(
  { client, sendWorkers }: Pick<RunCoTransitionContext, 'client' | 'sendWorkers'>,
  runId: string,
  terminalStatus: 'stopped' | 'failed' | 'complete',
  now: number,
): { total: number; boardMembers: number } {
  const ended = terminalStatus === 'complete' ? OnWorker.RunComplete() : OnWorker.RunStopped()
  const workers = sendWorkers(runId, ended, terminalAssignmentOutcome(terminalStatus))

  const stepChanges = client.prepare(
    `UPDATE chain_steps
     SET status = 'canceled', assigned_worker_id = NULL, updated_at = ?
     WHERE run_id = ? AND status = 'running'`,
  ).run(now, runId)

  const boardChanges = client.prepare(
    `UPDATE board_members
     SET state = 'retired', active_assignment_id = NULL, updated_at = ?
     WHERE run_id = ? AND state != 'retired'`,
  ).run(now, runId)

  const approvalChanges = client.prepare(
    `UPDATE approval_requests
     SET status = 'canceled', decided_at = ?
     WHERE run_id = ? AND status = 'pending'`,
  ).run(now, runId)

  let total = workers.canceled
  for (const { changes } of [stepChanges, boardChanges, approvalChanges]) total += Number(changes)
  if (approvalLeasesTablePresent(client)) {
    total += Number(client.prepare(
      `UPDATE approval_leases
       SET status = 'revoked', updated_at = ?
       WHERE run_id = ? AND status = 'active'`,
    ).run(now, runId).changes)
  }
  return { total, boardMembers: Number(boardChanges.changes) }
}

/**
 * Apply authoritative co-transitions across `assignments`, `chain_steps`, `board_members`,
 * `approval_requests`, and `approval_leases` when `run` transitions to `nextStatus`.
 */
export function applyRunStatusCoTransitions(
  ctx: RunCoTransitionContext,
  run: Pick<Run, 'id' | 'status' | 'goalRevision'>,
  nextStatus: RunStatus,
  now = Date.now(),
): void {
  validateLifecycleTransition('run', run.status, nextStatus, {
    context: 'setStatus',
    runId: run.id,
    entityId: run.id,
    onWarning: w => {
      ctx.event(run.id, 'lifecycle.transition_warning', `Illegal run transition ${w.from} -> ${w.to}.`, {
        entity: w.entity,
        from: w.from,
        to: w.to,
        context: w.context ?? null,
      })
    },
  })

  switch (nextStatus) {
    case 'paused':
    case 'budget_paused': {
      ctx.sendWorkers(run.id, OnWorker.RunPaused(), 'Cut off when the run was paused.')

      // Requeue non-parked in-flight investigation steps back to `ready` so pause->resume never drops work.
      ctx.client.prepare(
        `UPDATE chain_steps
         SET status = 'ready', assigned_worker_id = NULL, updated_at = ?
         WHERE run_id = ? AND goal_revision = ? AND status = 'running'
           AND NOT EXISTS (
             SELECT 1 FROM assignments a
             WHERE a.id = chain_steps.assigned_worker_id
               AND a.status = 'waiting_approval'
               AND a.approval_parked_at IS NOT NULL
           )`,
      ).run(now, run.id, run.goalRevision)

      ctx.client.prepare(
        `UPDATE board_members
         SET state = 'waiting', active_assignment_id = NULL, updated_at = ?
         WHERE run_id = ? AND state = 'working'`,
      ).run(now, run.id)
      return
    }
    case 'running': {
      ctx.sendWorkers(run.id, OnWorker.RunResumed(), 'Cut off by a pause: the resumed scan works with new workers.')

      // Preserve any stranded running investigation step on resume by requeuing it to ready.
      const stepChanges = ctx.client.prepare(
        `UPDATE chain_steps
         SET status = 'ready', assigned_worker_id = NULL, updated_at = ?
         WHERE run_id = ? AND goal_revision = ? AND status = 'running'
           AND (
             assigned_worker_id IS NULL
             OR NOT EXISTS (
               SELECT 1 FROM assignments a
               WHERE a.id = chain_steps.assigned_worker_id
                 AND a.status IN ('running', 'waiting_approval')
             )
           )`,
      ).run(now, run.id, run.goalRevision)

      if (Number(stepChanges.changes) > 0) ctx.refreshReadyChainSteps(run.id, run.goalRevision)
      return
    }
    case 'waiting':
      return
    case 'stopped':
    case 'failed':
    case 'complete':
      settleTerminalRunEntities(ctx, run.id, nextStatus, now)
      return
    default:
      return assertNever(nextStatus, 'Unhandled RunStatus in applyRunStatusCoTransitions')
  }
}

// ============================================================================
// Exhaustive Startup Crash-Recovery Contract (All 7 RunStatus Values)
// ============================================================================

export interface CrashRecoveryReport {
  pausedRuns: number
  requeuedAssignments: number
  canceledAssignments: number
  requeuedSteps: number
  closedTerminalRuns: number
  resetBoardMembers: number
  expiredApprovals: number
  expiredLeases: number
  reclaimedContainers: Array<{ runId: string; containerName: string }>
  changed: boolean
}

export interface CrashRecoveryContext {
  client: DatabaseSync
  sendWorkers: RunCoTransitionContext['sendWorkers']
  pause: (runId: string) => void
  workspaceId: string
  event: RunCoTransitionContext['event']
}

const tellRestarted = (ctx: CrashRecoveryContext, runId: string, report: CrashRecoveryReport): void => {
  const { queued, canceled } = ctx.sendWorkers(runId, OnWorker.KovoRestarted(), 'Cut off when Kovo restarted.')
  report.requeuedAssignments += queued
  report.canceledAssignments += canceled
}

const closeEndedRun = (
  ctx: CrashRecoveryContext,
  runId: string,
  status: 'stopped' | 'failed' | 'complete',
  now: number,
  report: CrashRecoveryReport,
): void => {
  const closed = settleTerminalRunEntities(ctx, runId, status, now)
  if (closed.total === 0) return
  report.closedTerminalRuns += 1
  report.resetBoardMembers += closed.boardMembers
}

function recoverSingleRunRow(
  ctx: CrashRecoveryContext,
  row: { id: string; status: string; goalRevision: number },
  now: number,
  report: CrashRecoveryReport,
  interruptedRunIds: string[],
): void {
  if (!isCanonicalRunStatus(row.status)) {
    if (isTerminalRunStatus(row.status)) closeEndedRun(ctx, row.id, 'stopped', now, report)
    return
  }

  const status: RunStatus = row.status
  switch (status) {
    case 'running':
      report.pausedRuns += 1
      interruptedRunIds.push(row.id)
      // falls through: the same repair, then `reconcilePersistedCrashRecovery` pauses it
    case 'paused':
    case 'budget_paused':
    case 'waiting': {
      tellRestarted(ctx, row.id, report)
      const steps = ctx.client.prepare(
        `UPDATE chain_steps
         SET status = 'ready', assigned_worker_id = NULL, updated_at = ?
         WHERE run_id = ? AND status = 'running'
           AND NOT EXISTS (
             SELECT 1 FROM assignments a
             WHERE a.id = chain_steps.assigned_worker_id
               AND a.status = 'waiting_approval'
               AND a.approval_parked_at IS NOT NULL
           )`,
      ).run(now, row.id)
      report.requeuedSteps += Number(steps.changes)
      const members = ctx.client.prepare(
        `UPDATE board_members
         SET state = 'waiting', active_assignment_id = NULL, updated_at = ?
         WHERE run_id = ? AND state = 'working'`,
      ).run(now, row.id)
      report.resetBoardMembers += Number(members.changes)
      break
    }
    case 'stopped':
    case 'failed':
    case 'complete':
      closeEndedRun(ctx, row.id, status, now, report)
      tellRestarted(ctx, row.id, report)
      break
    default:
      assertNever(status, 'Unhandled RunStatus in reconcilePersistedCrashRecovery')
  }
}

/**
 * Idempotent crash-recovery contract covering EVERY `RunStatus`:
 *  - `running`, `paused`, `budget_paused`, `waiting`: tells the workers that Kovo restarted, requeues their `running` chain
 *    steps to `ready` and resets `working` board members. A `running` run is then paused, with an `interrupted` event.
 *  - `stopped` / `failed` / `complete`: closes what the end of the run should have closed. A fix trial of a `complete` run
 *    outlives that end, so it hears of the restart too.
 *  - Workspace-wide: expires past-due `approval_requests` and `approval_leases`, and reclaims this
 *    workspace's `running` and `orphaned` `lab_containers` rows (returning them for `LabRunner.ensureStartupRecovery`).
 */
export function reconcilePersistedCrashRecovery(
  ctx: CrashRecoveryContext,
  now = Date.now(),
): CrashRecoveryReport {
  const report: CrashRecoveryReport = {
    pausedRuns: 0,
    requeuedAssignments: 0,
    canceledAssignments: 0,
    requeuedSteps: 0,
    closedTerminalRuns: 0,
    resetBoardMembers: 0,
    expiredApprovals: 0,
    expiredLeases: 0,
    reclaimedContainers: [],
    changed: false,
  }

  const allRuns = ctx.client.prepare(
    'SELECT id, status, goal_revision AS goalRevision FROM runs WHERE workspace_id = ?',
  ).all(ctx.workspaceId) as Array<{ id: string; status: string; goalRevision: number }>

  const interruptedRunIds: string[] = []
  for (const row of allRuns) recoverSingleRunRow(ctx, row, now, report, interruptedRunIds)

  // Last, so the report counts the crash repair: the pause itself puts only the queued workers on hold, and they go on waiting here.
  for (const runId of interruptedRunIds) {
    ctx.pause(runId)
    ctx.sendWorkers(runId, OnWorker.KovoRestarted(), 'Cut off when Kovo restarted.')
  }

  const expiredApprovals = ctx.client.prepare(
    `UPDATE approval_requests
     SET status = 'expired', decided_at = ?,
         policy_note = coalesce(policy_note, 'Expired approval lease cleared during crash recovery.')
     WHERE status = 'pending' AND expires_at < ?
       AND run_id IN (SELECT id FROM runs WHERE workspace_id = ?)`,
  ).run(now, now, ctx.workspaceId) as { changes?: number }
  report.expiredApprovals = Number(expiredApprovals.changes ?? 0)

  if (approvalLeasesTablePresent(ctx.client)) {
    const expiredLeases = ctx.client.prepare(
      `UPDATE approval_leases
       SET status = 'expired', updated_at = ?
       WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at < ?
         AND run_id IN (SELECT id FROM runs WHERE workspace_id = ?)`,
    ).run(now, now, ctx.workspaceId) as { changes?: number }
    report.expiredLeases = Number(expiredLeases.changes ?? 0)
  }

  // Reclaim running/orphaned lab_containers strictly for runs in THIS workspace (any RunStatus); other
  // workspaces' rows (including `orphaned` ones) stay untouched for their own recovery pass.
  const workspaceContainers = `FROM lab_containers
     WHERE status IN ('orphaned', 'running') AND run_id IN (SELECT id FROM runs WHERE workspace_id = ?)`
  report.reclaimedContainers = (ctx.client.prepare(
    `SELECT run_id AS runId, container_name AS containerName ${workspaceContainers}`,
  ).all(ctx.workspaceId) as Array<{ runId: string; containerName: string }>)
    .map(({ runId, containerName }) => ({ runId, containerName }))
  if (report.reclaimedContainers.length > 0) {
    ctx.client.prepare(`DELETE ${workspaceContainers}`).run(ctx.workspaceId)
  }

  for (const runId of interruptedRunIds) {
    ctx.event(runId, 'interrupted', 'The application restarted. Resume to continue from saved evidence.')
  }

  report.changed = (
    report.pausedRuns > 0
    || report.requeuedAssignments > 0
    || report.canceledAssignments > 0
    || report.requeuedSteps > 0
    || report.closedTerminalRuns > 0
    || report.resetBoardMembers > 0
    || report.expiredApprovals > 0
    || report.expiredLeases > 0
    || report.reclaimedContainers.length > 0
  )

  if (report.reclaimedContainers.length > 0 || report.expiredApprovals > 0 || report.closedTerminalRuns > 0) {
    ctx.event(null, 'recovery.completed', 'Crash recovery reclaimed runtime state.', {
      pausedRuns: report.pausedRuns,
      requeuedAssignments: report.requeuedAssignments,
      canceledAssignments: report.canceledAssignments,
      requeuedSteps: report.requeuedSteps,
      closedTerminalRuns: report.closedTerminalRuns,
      resetBoardMembers: report.resetBoardMembers,
      expiredApprovals: report.expiredApprovals,
      expiredLeases: report.expiredLeases,
      reclaimedContainers: report.reclaimedContainers.map(row => row.containerName).slice(0, 50), // kovo-cap: render:event-detail preview (full list stays in the returned report)
    })
  }

  return report
}
