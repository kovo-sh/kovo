import { randomUUID } from 'node:crypto'
import { isDeletedRunRaceError, type OobDrainCoordinator } from '../core/ports/oob-drain.ts'
import {
  deriveRunActivity,
  isActivelyExecutingRunStatus,
  isRunDeleteBlocked,
  isTerminalRunStatus,
  type RunActivity,
} from '../run-status.ts'
import type { Store } from '../store.ts'
import type { ProjectDeleteLiveRun } from './store-projects.ts'

// Active-run delete guards moved verbatim from `src/server/store.ts` (re-exported by the facade).

export class RunDeleteBusyError extends Error {
  readonly code = 'RUN_DELETE_BUSY'
  readonly status = 409
  readonly activeRunIds: string[]

  constructor(activeRunIds: readonly string[], message?: string) {
    super(
      message ??
        `Cannot delete while in-flight tasks are still draining for run(s): ${activeRunIds.join(', ')}. Retry after active work settles.`,
    )
    this.name = 'RunDeleteBusyError'
    this.activeRunIds = [...activeRunIds]
  }
}

export interface DeleteExecutionControl {
  wake: () => void
  getLabTargetHandle: (runId: string) => unknown
  disposeRun: (
    runId: string,
    options?: {
      terminalState?: 'completed' | 'failed' | 'canceled'
      reason?: string
      timeoutMs?: number
    },
  ) => Promise<{ tasksTimedOut?: number } | null>
  isRunTrackedActive: (runId: string) => boolean
  /** Which runs' reports still wait on late callbacks, and the abort a stop / delete sends them. */
  oobDrain: Pick<OobDrainCoordinator, 'isFinalizing' | 'cancel'>
  /** R7: drop per-run state retained past `disposeRun` (OOB carriers/custody/drain summary) once the rows are deleted. */
  forgetDeletedRun: (runId: string) => void
}

export interface DeleteLabControl {
  getTarget: (runId: string) => unknown
  stopLabTarget: (runId: string) => Promise<unknown>
}

function getRunDeleteActivity(
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  runId: string,
): RunActivity {
  const base = db.runActivity(runId)
  const countOf = (code: string) => base.blockingReasons.find(r => r.code === code)?.count ?? 0
  return deriveRunActivity({
    status: base.lifecycle,
    runningAssignments: countOf('live_workers'),
    parkedApprovalAssignments: base.hasParkedApprovals
      ? Math.max(1, countOf('parked_approvals'))
      : 0,
    runningLabContainers: Math.max(
      countOf('running_lab_container'),
      exec.getLabTargetHandle(runId) || labRunner.getTarget(runId) ? 1 : 0,
    ),
    oobDrainActive: exec.oobDrain.isFinalizing(runId),
    trackedActiveTasks: exec.isRunTrackedActive(runId),
  })
}

const isRunActiveForDelete = (
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  runId: string,
) => getRunDeleteActivity(db, exec, labRunner, runId).hasLiveWork

/**
 * Re-reads the run after a failed stop command: true when it reached a terminal status (or vanished) concurrently,
 * so the stop race is benign. Decided from stored run state, never from the error message text.
 */
function runEndedOrDeletedConcurrently(db: Store, runId: string): boolean {
  try {
    return isTerminalRunStatus(db.run(runId).status)
  } catch (reread) {
    if (isDeletedRunRaceError(reread)) return true
    throw reread
  }
}

async function stopRunsBeforeDelete(
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  runIds: readonly string[],
  waitTimeoutMs = 2_500,
): Promise<void> {
  const timedOutRuns = new Set<string>()
  for (const runId of runIds) {
    exec.oobDrain.cancel(runId)
    try {
      const current = db.run(runId)
      if (!isTerminalRunStatus(current.status)) {
        db.lostAnswers.endBeforeForcing(runId, () =>
          db.command({ requestId: randomUUID(), runId, action: 'stop' }),
        )
      }
    } catch (error) {
      // Run may already be stopped, ended, or concurrently deleted; never swallow unexpected storage bugs.
      if (!isDeletedRunRaceError(error) && !runEndedOrDeletedConcurrently(db, runId)) throw error
    }
    const report = await exec.disposeRun(runId, {
      terminalState: 'canceled',
      reason: 'run deleted',
      timeoutMs: waitTimeoutMs,
    })
    if (report && (report.tasksTimedOut ?? 0) > 0) {
      timedOutRuns.add(runId)
    }
    await labRunner.stopLabTarget(runId).catch(() => undefined)
  }
  exec.wake()

  const deadline = Date.now() + Math.max(0, waitTimeoutMs)
  while (Date.now() < deadline) {
    const stillActive = runIds.some(runId => isRunActiveForDelete(db, exec, labRunner, runId))
    if (!stillActive) break
    await new Promise(resolve => setTimeout(resolve, 100))
    exec.wake()
  }

  for (const runId of runIds) {
    if (isRunActiveForDelete(db, exec, labRunner, runId)) {
      timedOutRuns.add(runId)
    }
  }
  if (timedOutRuns.size > 0) {
    // They stay, so what they stored has to last. The files of a run that goes now need no disk.
    for (const runId of runIds) await db.lostAnswers.settleEnd(runId)
    throw new RunDeleteBusyError([...timedOutRuns])
  }
}

export async function deleteRunWithActiveGuard(
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  input: { runId: string; stopActive?: boolean; waitTimeoutMs?: number },
): Promise<ReturnType<Store['deleteRun']>> {
  const activity = getRunDeleteActivity(db, exec, labRunner, input.runId)
  const needsStop = isRunDeleteBlocked(activity)
  if (needsStop && !input.stopActive) {
    throw new Error(
      activity.hasLiveWork
        ? 'This run is currently active. Stop the run first (or choose Stop & Delete) before deleting it.'
        : 'This run has parked approval requests awaiting decision. Confirm Stop & Delete before deleting it.',
    )
  }
  if (needsStop && input.stopActive) {
    await stopRunsBeforeDelete(db, exec, labRunner, [input.runId], input.waitTimeoutMs)
  } else {
    exec.oobDrain.cancel(input.runId)
    const report = await exec.disposeRun(input.runId, {
      terminalState: 'canceled',
      reason: 'run deleted',
      timeoutMs: input.waitTimeoutMs ?? 2_500,
    })
    if (report && (report.tasksTimedOut ?? 0) > 0) throw new RunDeleteBusyError([input.runId])
    await labRunner.stopLabTarget(input.runId).catch(() => undefined)
  }
  const result = db.deleteRun(input.runId, live => assertRunStillQuiescent(input.runId, live))
  // The in-tx quiescence check passed (a reactivated run throws above), so the run is gone or never existed.
  exec.forgetDeletedRun(input.runId)
  if (result.deleted) exec.wake()
  return result
}

const isLiveForDelete = (live: Pick<ProjectDeleteLiveRun, 'status' | 'runningAssignments'>) =>
  isActivelyExecutingRunStatus(live.status) || live.runningAssignments > 0

/**
 * In-tx re-check for `deleteRun`: a concurrent `resume` during the dispose wait may have
 * reactivated the run or claimed a worker; abort the delete instead of wiping live rows.
 */
function assertRunStillQuiescent(
  runId: string,
  live: { status: ProjectDeleteLiveRun['status']; runningAssignments: number },
): void {
  if (isLiveForDelete(live)) {
    throw new RunDeleteBusyError(
      [runId],
      `Cannot delete: run was reactivated (status ${live.status}, ${live.runningAssignments} running workers) while stopping. Retry after it settles.`,
    )
  }
}

export async function deleteProjectWithActiveGuard(
  db: Store,
  exec: DeleteExecutionControl,
  labRunner: DeleteLabControl,
  input: { projectId: string; stopActive?: boolean; waitTimeoutMs?: number },
): Promise<ReturnType<Store['deleteProject']>> {
  // `null` only when the project row is already gone; tenant/storage errors propagate (no blanket catch).
  const allRunIds = db.projectsRepo.projectRunIdsForDelete(input.projectId)
  if (!allRunIds)
    return { deleted: false, projectId: input.projectId, deletedRuns: 0, leftOnDisk: [] }
  const blockedRunIds = allRunIds.filter(runId =>
    isRunDeleteBlocked(getRunDeleteActivity(db, exec, labRunner, runId)),
  )
  if (blockedRunIds.length > 0 && !input.stopActive) {
    throw new Error(
      `This project has ${blockedRunIds.length} active ${blockedRunIds.length === 1 ? 'run' : 'runs'} or parked approvals. Stop active runs first (or choose Stop & Delete) before deleting the project.`,
    )
  }
  if (blockedRunIds.length > 0 && input.stopActive)
    await stopRunsBeforeDelete(db, exec, labRunner, blockedRunIds, input.waitTimeoutMs)
  const remainingRunIds =
    blockedRunIds.length > 0 && input.stopActive
      ? allRunIds.filter(id => !blockedRunIds.includes(id))
      : allRunIds
  for (const runId of remainingRunIds) {
    exec.oobDrain.cancel(runId)
    const report = await exec.disposeRun(runId, {
      terminalState: 'canceled',
      reason: 'project deleted',
      timeoutMs: input.waitTimeoutMs ?? 2_500,
    })
    if (report && (report.tasksTimedOut ?? 0) > 0) throw new RunDeleteBusyError([runId])
    await labRunner.stopLabTarget(runId).catch(() => undefined)
  }
  const result = db.deleteProject(input.projectId, assertProjectStillQuiescent)
  for (const runId of allRunIds) exec.forgetDeletedRun(runId)
  if (result.deleted) exec.wake()
  return result
}

/**
 * In-tx re-check for `deleteProject`: a concurrent `resume` (or a run started on the project) during
 * the stop/dispose wait aborts the delete instead of cascading rows out from under live workers.
 */
function assertProjectStillQuiescent(liveRuns: readonly ProjectDeleteLiveRun[]): void {
  const busy = liveRuns.filter(run => isLiveForDelete(run))
  if (busy.length === 0) return
  throw new RunDeleteBusyError(
    busy.map(run => run.id),
    `Cannot delete project: ${busy.length === 1 ? 'a run was' : `${busy.length} runs were`} reactivated while stopping (${busy
      .map(run => `${run.id}: status ${run.status}, ${run.runningAssignments} running workers`)
      .join('; ')}). Retry after active work settles.`,
  )
}
