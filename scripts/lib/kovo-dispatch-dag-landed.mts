/**
 * Landed-upstream probes for `--dag` `dependsOn` edges (MASTER-PLAN-ASAP a). A node can exit non-zero AFTER its branch
 * already landed on the mainline (a post-merge bookkeeping warning, a post-run lease audit note): its code is on
 * `main`, so the strict `dependsOn` prerequisite is met and dependents must run instead of cascading
 * `skipped-upstream-failed`. The node itself keeps its failed status and detail.
 *
 * Both probes are bindings of the ONE landed-on-main predicate (`landedOnMain`, landed-on-main.mts; QA 558fcd95b):
 * own commits, ancestry of a trusted mainline ref (`refs/heads/main` / `refs/remotes/origin/main`) and its one
 * revert model (a live commit undoing the landing's WHOLE change vetoes it; a partial revert does not). Wire facts
 * only, never the row's own claim. Any missing input or git failure is `not_landed` (fail closed: the dependents are
 * skipped as before); a garbage-collected branch ref with no durable merge-commit evidence is `unknown` (never landed).
 */
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import {
  type GitRun,
  type LandedOnMainQuery,
  LandedOnMainGitError,
  landedOnMain,
  spawnGitRun,
} from './landed-on-main.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'

export type BranchLanding =
  | { readonly kind: 'landed'; readonly ref: string; readonly tip: string }
  | { readonly kind: 'not_landed'; readonly reason: string }
  /** The branch ref is gone (housekeeping GC) and no durable mainline evidence decides it: never read as landed. */
  | { readonly kind: 'unknown'; readonly reason: string }

export interface BranchLandingWhere {
  readonly repoRoot: string | undefined
  readonly branch: string | null | undefined
  readonly baseSha: string | undefined
}

/** `landedOnMain` against every trusted mainline ref; a git failure is `null` (fail closed) with its message. */
function judgeOnMainline(
  query: Omit<LandedOnMainQuery, 'mainRefs' | 'landingRecords'>,
  git: GitRun,
): ReturnType<typeof landedOnMain> | { kind: 'git_fault'; detail: string } {
  try {
    return landedOnMain({ ...query, mainRefs: TRUSTED_MAINLINE_REFS, landingRecords: [] }, git)
  } catch (err) {
    if (err instanceof LandedOnMainGitError) return { kind: 'git_fault', detail: err.message }
    throw err
  }
}

/** A `landedOnMain` verdict (or git fault) as a `BranchLanding`. */
function toBranchLanding(
  v: ReturnType<typeof judgeOnMainline>,
): BranchLanding | { readonly kind: 'missing' } {
  switch (v.kind) {
    case 'landed':
      return v.mainRef === null
        ? { kind: 'not_landed', reason: 'main_ref_unknown' }
        : { kind: 'landed', ref: v.mainRef, tip: v.tip }
    case 'pending':
      return { kind: 'not_landed', reason: v.reason }
    case 'git_fault':
      return { kind: 'not_landed', reason: `git_fault: ${v.detail}` }
    case 'missing':
      return { kind: 'missing' }
    case 'no_own_commits':
    case 'main_absent':
      return { kind: 'not_landed', reason: v.kind }
    default: {
      const never: never = v
      throw new Error(`branchLandedOnMainline: unknown verdict ${JSON.stringify(never)}`)
    }
  }
}

/**
 * Durable evidence for a branch whose ref is gone (housekeeping GC deletes merged `agents/*` refs): the newest
 * first-parent merge-train merge `Merge <branch>[ ...]` past `baseSha` on a trusted mainline ref. Its second parent
 * is the branch tip the train merged, judged by `landedOnMain` exactly like a live ref (past-base own commits, the one
 * revert model). Only the newest such merge decides (a later reverted re-landing is not landed, never masked by an
 * older one). No such merge on any ref, or an unreadable ref, is `unknown` (fail closed).
 */
function landedFromMergeCommit(branch: string, baseSha: string, git: GitRun): BranchLanding {
  for (const ref of TRUSTED_MAINLINE_REFS) {
    const head = git(['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`])
    if (head.status === 1) continue // absent ref: nothing landed on it
    if (head.status !== 0) return { kind: 'unknown', reason: `git_fault: rev-parse ${ref}` }
    const range = `${baseSha}..${ref}`
    const r = git(['log', '--first-parent', '--merges', '--format=%H%x1f%P%x1f%s', range, '--'])
    if (r.status !== 0) return { kind: 'unknown', reason: `git_fault: log ${range}` }
    for (const line of r.stdout.split('\n')) {
      const [, parents = '', subject = ''] = line.split('\x1f')
      const tip = parents.split(' ')[1]
      if (!tip || !subject.startsWith('Merge ')) continue
      if (subject.slice('Merge '.length).split(' ')[0] !== branch) continue
      const v = judgeOnMainline(
        { branch, tipRefs: [], witnessedTip: tip, freshness: { kind: 'past-base', base: baseSha } },
        git,
      )
      const landing = toBranchLanding(v)
      return landing.kind === 'missing'
        ? { kind: 'unknown', reason: 'ref_gc_tip_unresolved' }
        : landing
    }
  }
  return { kind: 'unknown', reason: 'ref_gone_no_merge_evidence' }
}

/**
 * Whether `branch`'s own commits (beyond `baseSha`) landed on a trusted mainline ref and stay there
 * (`landedOnMain` `past-base`; reverted: `reverted_on_mainline`). A garbage-collected branch ref falls back to the
 * durable merge-train merge commit on the mainline (`landedFromMergeCommit`), else `unknown`.
 */
export function branchLandedOnMainline(
  { repoRoot, branch, baseSha }: BranchLandingWhere,
  git: GitRun | null = null,
): BranchLanding {
  if (!repoRoot || !branch || !baseSha)
    return { kind: 'not_landed', reason: 'repo_branch_or_base_unknown' }
  const run = git ?? spawnGitRun(repoRoot)
  const v = judgeOnMainline(
    {
      branch,
      tipRefs: [`refs/heads/${branch}`],
      witnessedTip: null,
      freshness: { kind: 'past-base', base: baseSha },
    },
    run,
  )
  const landing = toBranchLanding(v)
  return landing.kind === 'missing' ? landedFromMergeCommit(branch, baseSha, run) : landing
}

export interface RetryLandingWhere {
  readonly repoRoot: string
  /** The failed upstream's stream key (`<stream>`, branch `agents/<stream>`). */
  readonly stream: string
  /** ISO-8601 instant the DAG started: only a landing merged since then satisfies the edge. */
  readonly since: string
}

/**
 * `agents/<stream>` itself or a numbered retry `agents/<stream>-r<N>` (N all digits); never a longer sibling name.
 * One direction only: `retryStreamLandedOnMainline` must not read an earlier attempt as the landing of a later one.
 */
function isStreamOrRetry(branch: string, base: string): boolean {
  if (branch === base) return true
  const n = branch.startsWith(`${base}-r`) ? branch.slice(base.length + 2) : ''
  return n !== '' && [...n].every(c => c >= '0' && c <= '9')
}

/**
 * Whether two branches are attempts of the same work: each is a common stem or a numbered retry of it, in any order
 * (`foo`, `foo-r2`, `foo-r3`). Says whose commits they are, never that one of them landed.
 */
export function isSameWork(branch: string, other: string): boolean {
  if (isStreamOrRetry(branch, other)) return true
  const stem = other.slice(0, Math.max(0, other.lastIndexOf('-r')))
  return isStreamOrRetry(other, stem) && isStreamOrRetry(branch, stem)
}

/**
 * The branch (`agents/<stream>` or a retry `agents/<stream>-r<N>`) whose merge-train merge commit
 * (`Merge <branch>[ ...]`) reached a trusted mainline ref since `since` with its tip (the merge's second parent)
 * still landed per `landedOnMain` (not undone by a live revert on any trusted ref), else null. Reads local refs only
 * (the merge train's push updates `refs/remotes/origin/main`); a git failure is no landing (fail closed).
 */
export function retryStreamLandedOnMainline(
  { repoRoot, stream, since }: RetryLandingWhere,
  git: GitRun = spawnGitRun(repoRoot),
): string | null {
  const base = `${STREAM_BRANCH_PREFIX}${streamKeyOf(stream)}`
  for (const ref of TRUSTED_MAINLINE_REFS) {
    const head = git(['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`])
    if (head.status === 1) continue // absent ref: nothing landed on it
    const r = git(['log', '--merges', `--since=${since}`, '--format=%H%x1f%P%x1f%s', ref, '--'])
    if (head.status !== 0 || r.status !== 0) return null // unreadable ref: fail closed
    for (const line of r.stdout.split('\n')) {
      const [, parents = '', subject = ''] = line.split('\x1f')
      const tip = parents.split(' ')[1]
      if (!tip || !subject.startsWith('Merge ')) continue
      const branch = subject.slice('Merge '.length).split(' ')[0] ?? ''
      if (!isStreamOrRetry(branch, base)) continue
      const freshness = { kind: 'exact-tip', tip } as const
      const v = judgeOnMainline({ branch, tipRefs: [], witnessedTip: tip, freshness }, git)
      if (v.kind === 'landed') return branch
    }
  }
  return null
}
