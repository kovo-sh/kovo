/**
 * THE content check for an implement job's branch: does it carry any work of its own? Shared by kovo-dispatch's
 * job-done (an exit-0 implement job with no own content is classified by no-commits-outcome.mts) and the `JOB_DONE_HOOK_FAILED`
 * recovery (merge-queue-silent-failures.mts), so neither ever hands the merge train an empty branch that would
 * settle as a no-op "landing".
 *
 * Zero dependencies.
 */

type Git = (cwd: string, args: string[]) => { readonly code: number; readonly stdout: string }

/** The fields of a dispatch job context the check reads. */
export interface ImplementBranchJob {
  readonly branch: string
  readonly baseSha?: string | null
  readonly targetBranch?: string | null
  readonly targetMerge?: { readonly into?: string | null } | null
}

/** The job's integration branch: `--target-branch`, else its target-merge ref, else `main`. */
export function integrationBranch(job: Omit<ImplementBranchJob, 'branch'>): string {
  return job.targetBranch || job.targetMerge?.into || 'main'
}

/**
 * True when `job.branch` is absent, sits at `job.baseSha`, or carries no own content: its commits past the base only
 * merge the integration branch in, so its tip tree equals the tree at its merge-base with that branch (a
 * conflict-resolving merge differs and counts). Unresolvable refs (git error) cannot prove emptiness: false, so the
 * branch proceeds to the normal pre-merge gates (whose own checks still run).
 */
export function isEmptyImplementBranch(
  job: ImplementBranchJob,
  repoRoot: string,
  git: Git,
): boolean {
  const ref = `refs/heads/${job.branch}`
  if (git(repoRoot, ['show-ref', '--verify', '--quiet', ref]).code !== 0) return true
  if (!job.baseSha) return false
  const ahead = git(repoRoot, ['rev-list', '--count', `${job.baseSha}..${ref}`])
  if (ahead.code !== 0) return false
  if (ahead.stdout.trim() === '0') return true
  const mb = git(repoRoot, ['merge-base', integrationBranch(job), ref])
  if (mb.code !== 0 || !mb.stdout.trim()) return false
  return git(repoRoot, ['diff', '--quiet', mb.stdout.trim(), ref]).code === 0
}
