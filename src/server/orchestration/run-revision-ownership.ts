/**
 * Run ownership by revision. A v9 run task (and the run session it opens) owns its run only while the run row is still at
 * the goal/scope revisions the task was started at: an operator revise (`goalRevision` + 1) or scope edit
 * (`scopeRevision` + 1) supersedes it, and the successor task the wake loop starts owns the run from then on. A
 * superseded task or session must never settle the run.
 */
import type { Run } from '../store.ts'
import type { ExecCoordinatorTask } from './exec-exchange.ts'

type RunRevisions = Pick<Run, 'goalRevision' | 'scopeRevision'>

/** `true` while `fresh` is still at the revisions `pinned` was taken at (a session's opening run row). */
export function holdsRunRevisions(pinned: RunRevisions, fresh: RunRevisions): boolean {
  return pinned.goalRevision === fresh.goalRevision && pinned.scopeRevision === fresh.scopeRevision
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
