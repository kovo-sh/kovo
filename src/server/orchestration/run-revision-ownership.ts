/**
 * Run ownership. A v9 run task owns its run only while the run row is still at the goal/scope revisions the task was
 * started at: an operator revise (`goalRevision` + 1) or scope edit (`scopeRevision` + 1) supersedes it, and the
 * successor task the wake loop starts owns the run from then on. The run SESSION a task opens owns the run through ONE
 * token, the run row's `sessionEpoch` (`storage/store-run-session-epoch.ts`): every ownership-revoking transition (pause,
 * budget pause, stop, revise, scope edit, terminal settle) bumps it, so a superseded or aborted session never settles.
 */
import type { Run } from '../store.ts'
import type { ExecCoordinatorTask } from './exec-exchange.ts'

type RunRevisions = Pick<Run, 'goalRevision' | 'scopeRevision'>

/**
 * The ONE run-settlement fence: `true` while `fresh` is still `running` at the `sessionEpoch` the session opened at
 * (`pinned` is its opening run row). Pause then resume, revise, and scope edit all leave a different epoch behind.
 */
export function sessionOwnsRun(
  pinned: Pick<Run, 'sessionEpoch'>,
  fresh: Pick<Run, 'status' | 'sessionEpoch'>,
): boolean {
  return fresh.status === 'running' && fresh.sessionEpoch === pinned.sessionEpoch
}

/**
 * `true` while the run row is `stopped` straight from the session opened at `pinned` (the epoch trigger bumps it exactly
 * once) and that session's deadline has passed: its deadline stop, never an earlier operator stop or a successor.
 */
export function stoppedAtSessionDeadline(
  pinned: Pick<Run, 'sessionEpoch'>,
  fresh: Pick<Run, 'status' | 'sessionEpoch'>,
  deadlineMs: number,
  nowMs: number,
): boolean {
  return (
    nowMs >= deadlineMs &&
    fresh.status === 'stopped' &&
    fresh.sessionEpoch === pinned.sessionEpoch + 1
  )
}

/** `true` while `fresh` is still at the task's revisions (a task without a scope pin tracks the goal only). */
export function taskHoldsRun(task: ExecCoordinatorTask, fresh: RunRevisions): boolean {
  return (
    task.goalRevision === fresh.goalRevision &&
    (task.scopeRevision === undefined || task.scopeRevision === fresh.scopeRevision)
  )
}

/**
 * Adopt the scope revisions minted by the task's OWN Phase-0 auto-admissions (each `admitDynamicOrigin` bumps
 * `scopeRevision` by exactly 1), so the wake loop never aborts a task for its own admit. When an operator scope edit
 * interleaved, the row is not at `task.scopeRevision + admittedCount` and the task stays superseded.
 */
export function adoptOwnScopeAdmissions(
  task: ExecCoordinatorTask,
  admittedCount: number,
  fresh: RunRevisions,
): void {
  if (task.scopeRevision === undefined || admittedCount === 0) return
  if (fresh.scopeRevision === task.scopeRevision + admittedCount)
    task.scopeRevision = fresh.scopeRevision
}

/** Structured, secret-free detail of a superseded task/session (the `run.session.superseded` run event). */
export function supersededRevisionDetail(
  pinned: { readonly goalRevision: number; readonly scopeRevision?: number | undefined },
  fresh: RunRevisions,
): Record<string, number | null> {
  return {
    pinnedGoalRevision: pinned.goalRevision,
    pinnedScopeRevision: pinned.scopeRevision ?? null,
    runGoalRevision: fresh.goalRevision,
    runScopeRevision: fresh.scopeRevision,
  }
}

/**
 * Release a run's single-owner task slot (a `RunOrchestrationStateStore.mapView` projection, the one source of truth
 * for which task holds the run) only while `owner` still holds it. A task settling after its run was disposed (drain
 * timeout) or resumed must never evict the successor that now owns the slot, or the next wake starts a duplicate.
 */
export function releaseOwnedTaskSlot<V>(slots: Map<string, V>, runId: string, owner: V): boolean {
  if (slots.get(runId) !== owner) return false
  return slots.delete(runId)
}
