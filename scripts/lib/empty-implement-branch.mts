/**
 * THE content check for an implement job's branch: does it carry any work of its own? Shared by kovo-dispatch's
 * job-done (an exit-0 implement job with no own content is classified by no-commits-outcome.mts) and the `JOB_DONE_HOOK_FAILED`
 * recovery (merge-queue-silent-failures.mts), so neither ever hands the merge train an empty branch that would
 * settle as a no-op "landing".
 */
import {
  gateVerdict,
  type InfraFault,
  type InfraVerdict,
  verdictExitsReading,
} from './merge-infra-verdict.mts'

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
 * The content check's result. `empty`: the branch is absent (show-ref exit 1), sits at the base, or carries no own
 * content. `not_empty`: it carries own content, or git's own answer (a bad base, no merge-base) cannot prove emptiness,
 * so the branch proceeds to the normal pre-merge gates. `inconclusive`: a git run named no verdict (spawn fault,
 * timeout, signal, or an exit outside the command's verdict codes): the caller retries or keeps waiting, never settles
 * the branch as empty.
 */
export type ImplementBranchContent =
  | { readonly kind: 'empty' }
  | { readonly kind: 'not_empty' }
  | { readonly kind: 'inconclusive'; readonly fault: InfraFault; readonly detail: string }

const EMPTY = { kind: 'empty' } as const
const NOT_EMPTY = { kind: 'not_empty' } as const

/**
 * Whether `job.branch` carries own content: its commits past the base only merging the integration branch in leave
 * its tip tree equal to the tree at its merge-base with that branch (a conflict-resolving merge differs and counts).
 * `git` returns the run's shell status (merge-infra-verdict `exitStatus`: 124 / 127 / 128+n when git named none).
 */
export function isEmptyImplementBranch(
  job: ImplementBranchJob,
  repoRoot: string,
  git: Git,
): ImplementBranchContent {
  const ref = `refs/heads/${job.branch}`
  // One git run -> git's own exit when `codes` lists it; none (spawn / timeout / signal) or any other is a fault.
  const run = (args: readonly string[], codes: readonly number[]) => {
    const r = git(repoRoot, [...args])
    const v = gateVerdict(
      r.code,
      `git ${args.join(' ')}`,
      verdictExitsReading(codes, c => c),
    )
    return v.kind === 'conclusive' ? { code: v.value, stdout: r.stdout.trim() } : v
  }
  const fault = (v: Extract<InfraVerdict<never>, { readonly kind: 'inconclusive' }>) =>
    ({ kind: 'inconclusive', fault: v.fault, detail: v.detail }) as const
  const zeroOrOne = [0, 1]
  // rev-list / merge-base: 0, 1 (merge-base: no common ancestor) and 128 (bad revision: unprovable) are git's answer.
  const gitAnswer = [0, 1, 128]
  const shown = run(['show-ref', '--verify', '--quiet', ref], zeroOrOne)
  if ('kind' in shown) return fault(shown)
  if (shown.code === 1) return EMPTY
  if (!job.baseSha) return NOT_EMPTY
  const ahead = run(['rev-list', '--count', `${job.baseSha}..${ref}`], gitAnswer)
  if ('kind' in ahead) return fault(ahead)
  if (ahead.code !== 0) return NOT_EMPTY
  if (ahead.stdout === '0') return EMPTY
  const mb = run(['merge-base', integrationBranch(job), ref], gitAnswer)
  if ('kind' in mb) return fault(mb)
  if (mb.code !== 0 || !mb.stdout) return NOT_EMPTY
  const diff = run(['diff', '--quiet', mb.stdout, ref], zeroOrOne)
  if ('kind' in diff) return fault(diff)
  return diff.code === 0 ? EMPTY : NOT_EMPTY
}
