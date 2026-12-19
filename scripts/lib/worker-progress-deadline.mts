/**
 * Progress-aware sliding wall-clock job deadline (KILL-RETRIES-AND-TRAIN-CHURN c). run-batch's explicit
 * `--job-timeout-sec` deadline (`lease-hang-policy.mts` `armJobDeadline`) routes here. One heartbeat before the
 * worker's own pre-deadline WIP checkpoint would fire, the job log's `[dispatch-worker] PROGRESS` heartbeats decide:
 *  - 0 commits, no heartbeat evidence, a HEAD that has not moved within the progress window, or a silent log: the job
 *    is killed at the operator deadline, exactly as before;
 *  - otherwise the deadline slides by `extendStepMs` (never past `absoluteCapMs`) and run-batch logs
 *    `WORKER_TIMEOUT_EXTENDED job=<name> commits=<n> new_cap_sec=<sec>`. A later extension also needs a commit count
 *    above the one the previous extension saw.
 * Ceilings are registered in `src/server/core/budgets/run-safety-budgets-worker-progress.ts`.
 */
import { WORKER_PROGRESS_DEADLINE_BUDGETS } from '../../src/server/core/budgets/run-safety-budgets-worker-progress.ts'

/**
 * Decide this long before the deadline: dispatch-worker's pre-deadline checkpoint (`DEADLINE_CHECKPOINT_LEAD_MS`,
 * 90s) plus one 60s heartbeat, so a 0-commit worker's own WIP checkpoint commit is never read as progress.
 */
export const PROGRESS_DECISION_LEAD_MS = 150_000

/** One parsed `[dispatch-worker] PROGRESS` heartbeat (`kovo-dispatch-timeout-rescue.mjs` parseProgressHeartbeats). */
export interface ProgressHeartbeat {
  readonly elapsedMs: number
  readonly head: string
  readonly commits: number | null
}

export type ProgressBudgets = typeof WORKER_PROGRESS_DEADLINE_BUDGETS

export type ExtensionVerdict =
  | { readonly extend: true; readonly capMs: number; readonly commits: number }
  | {
      readonly extend: false
      readonly reason:
        | 'at_absolute_cap'
        | 'no_progress_evidence'
        | 'no_commits'
        | 'no_new_commits'
        | 'commit_not_recent'
        | 'output_stale'
    }

export interface ExtensionInput {
  readonly heartbeats: readonly ProgressHeartbeat[]
  /** The job's current deadline, ms after its start. */
  readonly capMs: number
  /** Commit count the previous extension saw; null before the first one. */
  readonly lastExtendedCommits: number | null
  /** Latest job-log write (epoch ms); null when unobservable. */
  readonly lastOutputMs: number | null
  readonly nowMs: number
}

/** Pure sliding-extension verdict; any missing or ambiguous evidence keeps the current deadline. */
export function progressExtensionVerdict(
  input: ExtensionInput,
  budgets: ProgressBudgets = WORKER_PROGRESS_DEADLINE_BUDGETS,
): ExtensionVerdict {
  const { heartbeats, capMs, lastExtendedCommits, lastOutputMs, nowMs } = input
  const nextCapMs = Math.min(capMs + budgets.extendStepMs, budgets.absoluteCapMs)
  if (!(nextCapMs > capMs)) return { extend: false, reason: 'at_absolute_cap' }
  const latest = heartbeats.at(-1)
  if (latest === undefined) return { extend: false, reason: 'no_progress_evidence' }
  const commits = latest.commits
  if (commits === null || commits < 1) return { extend: false, reason: 'no_commits' }
  if (lastExtendedCommits !== null && commits <= lastExtendedCommits) {
    return { extend: false, reason: 'no_new_commits' }
  }
  // First heartbeat showing the current HEAD; at index 0 the move predates the readable log tail (ambiguous).
  let since = heartbeats.length - 1
  while (since > 0 && heartbeats[since - 1]!.head === latest.head) since--
  if (since === 0 || latest.elapsedMs - heartbeats[since]!.elapsedMs > budgets.progressWindowMs) {
    return { extend: false, reason: 'commit_not_recent' }
  }
  if (lastOutputMs === null || nowMs - lastOutputMs > budgets.progressWindowMs) {
    return { extend: false, reason: 'output_stale' }
  }
  return { extend: true, capMs: nextCapMs, commits }
}

/** The mutable run-batch job slots the deadline drives (cleared by run-batch's `clearJobTimers`). */
export interface ProgressDeadlineJob {
  readonly name: string
  readonly startedAt?: number
  readonly logPath?: string
  state: string
  timeoutTimer?: NodeJS.Timeout
  timeoutReason?: string
}

/** run-batch's injected readers: heartbeat parse of the job log, and its stderr line sink. */
export interface ProgressDeadlineIo {
  readonly readHeartbeats: (logPath: string) => readonly ProgressHeartbeat[]
  readonly say: (line: string) => void
}

export interface ProgressDeadlineArm {
  readonly timeoutSec: number
  readonly io: ProgressDeadlineIo
  readonly lastOutputMs: (logPath: string) => number | null
  readonly onExpire: () => void
  readonly now: () => number
}

/** Arm the sliding wall-clock deadline; `onExpire` runs once at the final cap (`job.timeoutReason` names it). */
export function armProgressAwareDeadline(job: ProgressDeadlineJob, arm: ProgressDeadlineArm): void {
  const { timeoutSec, io, lastOutputMs, onExpire, now } = arm
  const baseMs = timeoutSec * 1000
  const startedAt = job.startedAt ?? now()
  let capMs = baseMs
  let lastExtendedCommits: number | null = null
  const schedule = (fn: () => void, ms: number) => {
    job.timeoutTimer = setTimeout(fn, Math.max(0, ms))
    job.timeoutTimer.unref()
  }
  const expire = () => {
    if (job.state !== 'running') return
    const capSec = Math.round(capMs / 1000)
    job.timeoutReason =
      capMs === baseMs
        ? `TIMEOUT after ${timeoutSec}s`
        : `TIMEOUT after ${capSec}s (extended from ${timeoutSec}s)`
    onExpire()
  }
  const decide = () => {
    if (job.state !== 'running') return
    const t = now()
    const { logPath } = job
    const v: ExtensionVerdict = logPath
      ? progressExtensionVerdict({
          heartbeats: io.readHeartbeats(logPath),
          capMs,
          lastExtendedCommits,
          lastOutputMs: lastOutputMs(logPath),
          nowMs: t,
        })
      : { extend: false, reason: 'no_progress_evidence' }
    if (!v.extend) {
      schedule(expire, startedAt + capMs - t)
      return
    }
    capMs = v.capMs
    lastExtendedCommits = v.commits
    const capSec = Math.round(capMs / 1000)
    io.say(`WORKER_TIMEOUT_EXTENDED job=${job.name} commits=${v.commits} new_cap_sec=${capSec}`)
    schedule(decide, startedAt + capMs - PROGRESS_DECISION_LEAD_MS - t)
  }
  // A deadline inside the decision lead has no pre-checkpoint decision point: plain wall-clock kill.
  if (baseMs <= PROGRESS_DECISION_LEAD_MS) schedule(expire, startedAt + baseMs - now())
  else schedule(decide, startedAt + baseMs - PROGRESS_DECISION_LEAD_MS - now())
}
