/**
 * pool-offline-deadline: run-batch's deadline for a job whose every eligible node is OFFLINE (power-cut G2).
 *
 * pool-headroom files a probe miss (`offline`) as a transient refusal, so a job whose only eligible node is down
 * waits in `nodes_unavailable` and re-probes. Busy nodes clear on their own; a node that stays unreachable does not,
 * and lanes only one node can take (an agy pin, a mirror-only lane, a codex-attested node) would otherwise wait
 * forever. Once every eligible node has stayed offline for the deadline, the job fails as unplaceable with
 * POOL_NODES_OFFLINE and exit 69 (run-batch POOL_UNAVAILABLE_EXIT_CODE).
 *
 *  - "Every eligible node offline": pool-headroom `offlineEligibleNodes` (the transient-refusal classifier's owner).
 *    Nodes refused permanently (missing capability, `headless_only`) are not eligible; a node that is up but busy
 *    (`disk_low`, `containers_saturated`, ...) or a capacity wait ends the streak.
 *  - Complete view only: the decision must have judged EVERY eligible node (`wait.eligible`). A node held back from
 *    the decision (reserved by an earlier blocked job, contested on the priority board) may be up and merely busy, so
 *    a partial all-offline view is ambiguous and ends the streak (fail closed: never refuse on a partial view).
 *    `judgedEveryNode` owns that check; run-batch-admission `isUnplaceable` applies it to permanent refusals.
 *  - Deadline: `KOVO_POOL_NODES_OFFLINE_DEADLINE_MS` (operator / tests), default 10 minutes.
 */
export const POOL_NODES_OFFLINE = 'POOL_NODES_OFFLINE'
export const POOL_NODES_OFFLINE_DEADLINE_ENV = 'KOVO_POOL_NODES_OFFLINE_DEADLINE_MS'
/** Default wait before a job whose every eligible node is offline fails (operator-approved, power-cut drill G2). */
export const POOL_NODES_OFFLINE_DEADLINE_MS = 10 * 60_000

type Env = Record<string, string | undefined>
type Rejection = { readonly node: string; readonly reason: string }
type DeadlineJob = { name: string; kind?: string; offlineSince?: number }

/** The deadline from POOL_NODES_OFFLINE_DEADLINE_ENV (a non-negative number of ms), else the default. */
export function poolNodesOfflineDeadlineMs(env: Env): number {
  const raw = env[POOL_NODES_OFFLINE_DEADLINE_ENV]?.trim()
  const ms = raw ? Number(raw) : NaN
  return Number.isFinite(ms) && ms >= 0 ? ms : POOL_NODES_OFFLINE_DEADLINE_MS
}

/** Whether a non-placing decision (its `rejected` list) judged EVERY node of `eligible`; a partial view never refuses a job. */
export function judgedEveryNode(
  rejected: readonly Rejection[] | undefined,
  eligible: readonly string[],
): boolean {
  const judged = new Set((rejected ?? []).map(r => r.node))
  return eligible.every(n => judged.has(n))
}

/**
 * End `job`'s offline streak: a wait that is not a complete all-offline view, e.g. every eligible node reserved by a
 * blocked job ahead of it (a partial view: those nodes may be up and merely busy).
 */
export function endOfflineStreak(job: DeadlineJob): void {
  delete job.offlineSince
}

/**
 * Record one wait of `job` (`wait.offline`: pool-headroom `offlineEligibleNodes` of its decision; `wait.eligible`:
 * every eligible node name, each of which the decision must have rejected): an all-offline
 * wait opens (or extends) its offline streak, any other wait ends it. Returns the POOL_NODES_OFFLINE refusal once the
 * streak has reached `deadlineMs`, else null.
 */
export function nodesOfflineRefusal(
  job: DeadlineJob,
  wait: {
    readonly offline: readonly string[] | null
    readonly rejected?: readonly Rejection[]
    readonly eligible: readonly string[]
  },
  nowMs: number,
  deadlineMs: number,
): { reason: typeof POOL_NODES_OFFLINE; rejected: readonly Rejection[]; line: string } | null {
  const nodes = judgedEveryNode(wait.rejected, wait.eligible) ? wait.offline : null
  if (!nodes) {
    endOfflineStreak(job)
    return null
  }
  job.offlineSince ??= nowMs
  const waitedMs = nowMs - job.offlineSince
  if (waitedMs < deadlineMs) return null
  const waited = `waited_sec=${Math.round(waitedMs / 1000)} deadline_sec=${Math.round(deadlineMs / 1000)}`
  const line = `[run-batch] ${POOL_NODES_OFFLINE} nodes=${nodes.join(',')} job=${job.name} kind=${job.kind} ${waited}`
  return { reason: POOL_NODES_OFFLINE, rejected: wait.rejected ?? [], line }
}

type OfflineWait = Parameters<typeof nodesOfflineRefusal>[1]

/**
 * One run-batch placement pass over the deadline: `refusal` judges a job's wait (nodesOfflineRefusal at the current
 * clock), `settle` ends the streak of every job the pass did NOT judge. A pass that skips a job (every slot full, the
 * in-loop max-parallel break, all eligible nodes reserved ahead, an early exit) observed nothing about its nodes, so
 * its `offlineSince` must not span that gap: the next all-offline view reopens the streak instead of firing on it.
 */
export function offlineStreakPass(deadlineMs: number) {
  const judged = new Set<DeadlineJob>()
  return {
    refusal(job: DeadlineJob, wait: OfflineWait) {
      judged.add(job)
      return nodesOfflineRefusal(job, wait, Date.now(), deadlineMs)
    },
    settle(jobs: readonly DeadlineJob[]): void {
      for (const job of jobs) if (!judged.has(job)) endOfflineStreak(job)
    },
  }
}
