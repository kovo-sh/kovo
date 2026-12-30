/**
 * A dropped branch stays dropped: the rule `enqueueBranch` applies under the queue lock (2026-12-30: an operator dropped
 * a failed branch 14 seconds after its automatic conflict repair started; the repair queued its new head 18 minutes
 * later and it landed).
 *
 * `dropBranch` records each operator drop on the queue document (`drops`, the latest per branch), also when the branch
 * has no live ticket. An enqueue made by a job states when that job started, and is refused when the branch was dropped
 * at or after that time. Every pass of one job (repair, escalation, remerge, flake re-arm) keeps the start of its first
 * pass. So a job started after the drop queues the branch, and so does an enqueue by hand, which states no job. The
 * record outlives a later enqueue by hand: a job from before the drop never replaces the head somebody queued since.
 *
 * Only an operator drop is recorded. A ticket retired for another reason (re-slice, same commit, landed sibling, closed
 * P0) ends `superseded` too but leaves no record here.
 *
 * A job in the dispatcher's own process states its start on the ticket. One that enqueues through a child process
 * (merge-stream.sh, the `enqueue` CLI) hands it down in MERGE_JOB_START_ENV, which names the branch it speaks for; an
 * orphan repair already carries its dispatch time in its binding (merge-train-repair-binding.mts).
 */
import { performance } from 'node:perf_hooks'
import { repairBindingFor } from './merge-train-repair-binding.mts'

type Env = Record<string, string | undefined>

/** The latest operator drop of one branch. */
export interface OperatorDrop {
  readonly branch: string
  readonly reason: string
  readonly at: string
}

/** Record an operator drop, replacing an earlier one of the same branch. */
export function recordOperatorDrop(q: { drops?: OperatorDrop[] }, drop: OperatorDrop): void {
  q.drops = [...(q.drops ?? []).filter(d => d.branch !== drop.branch), drop]
}

/** Why a job started at `jobStartedAt` may not queue `branch` (null = it may; so may an enqueue by hand: no job). */
export function operatorDropRefusal(
  q: { readonly drops?: readonly OperatorDrop[] },
  branch: string,
  jobStartedAt: string | null,
): string | null {
  if (jobStartedAt === null) return null
  const drop = q.drops?.find(d => d.branch === branch)
  // An unreadable stamp on either side fails closed: only a start proven later than the drop passes.
  if (!drop || Date.parse(jobStartedAt) > Date.parse(drop.at)) return null
  return (
    `${branch} superseded/DROPPED by an operator at ${drop.at}: ${drop.reason} ` +
    `(this job started at ${jobStartedAt}, before the drop; enqueue by hand or start a new job to queue it)`
  )
}

const MERGE_JOB_START_ENV = 'KOVO_MERGE_JOB_START'

/** When this process started: the job start of a process that is itself one job. */
const processStartedAt = (): string => new Date(performance.timeOrigin).toISOString()

/** `env` for a child that enqueues `branch` for the job this process runs. A start already handed down is kept. */
export function mergeJobEnv<E extends Env>(env: E, branch: string): E {
  const startedAt = jobStartFor(env, branch) ?? processStartedAt()
  return { ...env, [MERGE_JOB_START_ENV]: JSON.stringify({ branch, startedAt }) }
}

/** The start of the job this process enqueues `branch` for, as handed down in `env`; null = none (by hand). */
export function jobStartFor(env: Env, branch: string): string | null {
  const repair = repairBindingFor(env, branch)
  if (repair) return repair.dispatchedAt
  const raw = env[MERGE_JOB_START_ENV]
  if (!raw) return null
  const job = JSON.parse(raw) as { branch?: unknown; startedAt?: unknown } | null
  if (typeof job?.branch !== 'string' || !Number.isFinite(Date.parse(String(job.startedAt))))
    throw new Error(`malformed ${MERGE_JOB_START_ENV} ${raw}`)
  return job.branch === branch ? String(job.startedAt) : null
}
