/**
 * kovo-dispatch auto-merge default (AUTO-MERGE-DEFAULT -> a): `implement` jobs land through the ONE merge
 * train unless the caller opts out with `--hold` (CLI) or `"hold": true` / `"autoMerge": false` (per DAG
 * job). `--auto-merge` / `"autoMerge": true` stay accepted as no-ops. research / review / ops never merge
 * (buildJobPlan gates merge wiring on `implement`); `--dry-run` never spawns.
 *
 * Kernel lane (fail closed, never relying on merge-batch alone): a kernel-touching branch that would land
 * on main or on a `--target-branch` integration branch needs the R3-05 `--kernel-review` chain; `--allow-kernel` alone yields KERNEL_REVIEW_REQUIRED.
 *
 * Merge-train priority lane: `--merge-priority critical|high|normal|low` (DAG job field `"mergePriority"`)
 * becomes the enqueued ticket's `priority` (scripts/lib/merge-train-priority.mts). Fix-forwards that repair main
 * (post-merge P0 auto-dispatch, ci-auto-heal) pass `critical`; flagship council cutover streams pass `high`;
 * background recall / bug-hunt streams may pass `low`. Unset enqueues with no priority, so the queue's default
 * (`normal`) applies and a ticket an operator already raised keeps its lane.
 */

import { TICKET_PRIORITIES, type TicketPriority } from './merge-train-priority.mts'

export const HOLD_FLAG = '--hold'
export const KERNEL_REVIEW_REQUIRED = 'KERNEL_REVIEW_REQUIRED'

export const MERGE_PRIORITY_FLAG = '--merge-priority'

type UsageErrorCtor = new (message: string) => Error

/** Validate a `--merge-priority` / `"mergePriority"` value at parse time (unknown values are usage errors). */
export function parseMergePriority(
  raw: unknown,
  where: string,
  UsageError: UsageErrorCtor,
): TicketPriority {
  const legal: readonly unknown[] = TICKET_PRIORITIES
  if (legal.includes(raw)) return raw as TicketPriority
  throw new UsageError(
    `${where} must be one of ${TICKET_PRIORITIES.join('|')} (got ${JSON.stringify(raw)})`,
  )
}

/** CLI: effective auto-merge (default on). `--hold` + `--auto-merge` is a contradiction, not a precedence rule. */
export function resolveCliAutoMerge(
  flags: { hold: boolean; autoMerge: boolean },
  UsageError: UsageErrorCtor,
): boolean {
  if (flags.hold && flags.autoMerge)
    throw new UsageError(`${HOLD_FLAG} cannot be combined with --auto-merge`)
  return !flags.hold
}

/**
 * DAG node: per-job auto-merge override. `"hold": true` -> false; `"autoMerge": <bool>` -> that value;
 * neither -> undefined (inherit the run default). Both `"hold": true` and `"autoMerge": true` is a usage error.
 */
export function resolveDagNodeAutoMerge(
  raw: { hold?: unknown; autoMerge?: unknown },
  where: string,
  UsageError: UsageErrorCtor,
): boolean | undefined {
  if (raw.hold !== undefined && typeof raw.hold !== 'boolean')
    throw new UsageError(`${where}: hold must be a boolean`)
  if (raw.autoMerge !== undefined && typeof raw.autoMerge !== 'boolean')
    throw new UsageError(`${where}: autoMerge must be a boolean`)
  if (raw.hold === true && raw.autoMerge === true)
    throw new UsageError(`${where}: "hold": true cannot be combined with "autoMerge": true`)
  return raw.hold === true ? false : raw.autoMerge
}

/** Plan-level hold: at least one implement job and none of them lands (main merge train or --target-branch). */
export function planIsHeld(
  jobs: ReadonlyArray<{ mode: string; autoMerge: unknown; targetMerge?: unknown }>,
): boolean {
  const implement = jobs.filter(j => j.mode === 'implement')
  return implement.length > 0 && implement.every(j => !j.autoMerge && !j.targetMerge)
}

/**
 * job-done kernel lane: a kernel diff on a job that would land (main merge train, or `landsOnTarget`: the
 * `--target-branch` fast-merge, B-05) without the R3-05 review chain. Returns the failure detail, or null
 * when the job may proceed (no kernel files, held, or on the R3-05 lane).
 */
export function kernelReviewRequiredDetail(
  job: { autoMerge?: boolean; landsOnTarget?: boolean; kernelLane?: boolean },
  kernelFiles: readonly string[],
): string | null {
  const lands = Boolean(job.autoMerge || job.landsOnTarget)
  if (kernelFiles.length === 0 || !lands || job.kernelLane) return null
  return `${KERNEL_REVIEW_REQUIRED} files=${kernelFiles.join(',')}`
}
