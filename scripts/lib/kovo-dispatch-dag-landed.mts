/**
 * Landed-upstream probe for `--dag` `dependsOn` edges (MASTER-PLAN-ASAP a). A node can exit non-zero AFTER its branch
 * already landed on the mainline (a post-merge bookkeeping warning, a post-run lease audit note): its code is on
 * `main`, so the strict `dependsOn` prerequisite is met and dependents must run instead of cascading
 * `skipped-upstream-failed`. The node itself keeps its failed status and detail.
 *
 * Wire fact only, never the row's own claim: the branch tip must carry own commits beyond the plan base (a tip the base
 * already contains is a branch that never diverged, or a stale earlier landing) AND be an ancestor of a trusted
 * mainline ref (`refs/heads/main` / `refs/remotes/origin/main`). Any missing input or git failure is `not_landed`
 * (fail closed: the dependents are skipped exactly as before).
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { TRUSTED_MAINLINE_REFS } from './dispatch-branch-changes.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'

export type BranchLanding =
  | { readonly kind: 'landed'; readonly ref: string; readonly tip: string }
  | { readonly kind: 'not_landed'; readonly reason: string }

type GitSpawn = (
  cmd: string,
  args: string[],
  opts: { encoding: 'utf8' },
) => { status: number | null; stdout: string | Buffer | null }

export interface BranchLandingWhere {
  readonly repoRoot: string | undefined
  readonly branch: string | null | undefined
  readonly baseSha: string | undefined
}

/** Whether `branch`'s own commits (beyond `baseSha`) are all contained in a trusted mainline ref. */
export function branchLandedOnMainline(
  { repoRoot, branch, baseSha }: BranchLandingWhere,
  spawn: GitSpawn = nodeSpawnSync,
): BranchLanding {
  if (!repoRoot || !branch || !baseSha)
    return { kind: 'not_landed', reason: 'repo_branch_or_base_unknown' }
  const git = (args: string[]) => spawn('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
  const rev = (ref: string) => {
    const r = git(['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`])
    return r.status === 0 ? String(r.stdout ?? '').trim() || null : null
  }
  const isAncestor = (a: string, b: string) => git(['merge-base', '--is-ancestor', a, b]).status
  const tip = rev(`refs/heads/${branch}`)
  if (!tip) return { kind: 'not_landed', reason: 'branch_unreadable' }
  const base = isAncestor(tip, baseSha)
  if (base === 0) return { kind: 'not_landed', reason: 'no_own_commits' }
  if (base !== 1) return { kind: 'not_landed', reason: 'base_unreadable' }
  for (const ref of TRUSTED_MAINLINE_REFS) {
    const head = rev(ref)
    if (head && isAncestor(tip, head) === 0) return { kind: 'landed', ref, tip }
  }
  return { kind: 'not_landed', reason: 'not_on_mainline' }
}

export interface RetryLandingWhere {
  readonly repoRoot: string
  /** The failed upstream's stream key (`<stream>`, branch `agents/<stream>`). */
  readonly stream: string
  /** ISO-8601 instant the DAG started: only a landing merged since then satisfies the edge. */
  readonly since: string
}

/** `agents/<stream>` itself or a numbered retry `agents/<stream>-r<N>` (N all digits); never a longer sibling name. */
function isStreamOrRetry(branch: string, base: string): boolean {
  if (branch === base) return true
  const n = branch.startsWith(`${base}-r`) ? branch.slice(base.length + 2) : ''
  return n !== '' && [...n].every(c => c >= '0' && c <= '9')
}

const REVERT_MARK = 'This reverts commit '
const HEX = new Set('0123456789abcdef')

/** The sha a `git revert` commit body names (`This reverts commit <sha>`), else null. Wire fact, not the subject. */
function revertedShaOf(body: string): string | null {
  for (const line of body.split('\n')) {
    if (!line.startsWith(REVERT_MARK)) continue
    const sha = line.slice(REVERT_MARK.length, REVERT_MARK.length + 40)
    if (sha.length === 40 && [...sha].every(c => HEX.has(c))) return sha
  }
  return null
}

interface MainlineCommit {
  readonly sha: string
  readonly parents: readonly string[]
  readonly body: string
}

/**
 * Commits whose effect a later commit on the same history undid. Walks newest-first: a revert that was itself
 * reverted (a reapply) no longer undoes its target.
 */
function undoneShas(newestFirst: readonly MainlineCommit[]): Set<string> {
  const undone = new Set<string>()
  for (const c of newestFirst) {
    if (undone.has(c.sha)) continue
    const target = revertedShaOf(c.body)
    if (target) undone.add(target)
  }
  return undone
}

/**
 * The branch (`agents/<stream>` or a retry `agents/<stream>-r<N>`) whose merge-train merge commit
 * (`Merge <branch>[ ...]`) reached a trusted mainline ref since `since` and was not reverted by a later commit on
 * any trusted ref (`This reverts commit <merge-sha>` body line), else null. The landed tip is the merge's second parent, an
 * ancestor of the ref by construction. Reads local refs only (the merge train's push updates
 * `refs/remotes/origin/main`); a git failure on a ref is no landing (fail closed: dependents stay skipped).
 */
export function retryStreamLandedOnMainline(
  { repoRoot, stream, since }: RetryLandingWhere,
  spawn: GitSpawn = nodeSpawnSync,
): string | null {
  const base = `${STREAM_BRANCH_PREFIX}${streamKeyOf(stream)}`
  const histories: MainlineCommit[][] = []
  for (const ref of TRUSTED_MAINLINE_REFS) {
    const fmt = '--format=%H%x1f%P%x1f%B%x1e'
    const r = spawn('git', ['-C', repoRoot, 'log', `--since=${since}`, fmt, ref, '--'], {
      encoding: 'utf8',
    })
    if (r.status !== 0) continue
    const commits: MainlineCommit[] = []
    for (const rec of String(r.stdout ?? '').split('\x1e')) {
      const [sha = '', parents = '', body = ''] = (rec.startsWith('\n') ? rec.slice(1) : rec).split(
        '\x1f',
      )
      if (sha) commits.push({ sha, parents: parents.split(' ').filter(Boolean), body })
    }
    histories.push(commits)
  }
  // A revert seen on ANY trusted ref vetoes the merge (a stale local `main` must not outvote a pushed revert).
  const undone = new Set(histories.flatMap(h => [...undoneShas(h)]))
  for (const commits of histories) {
    for (const c of commits) {
      if (c.parents.length < 2 || undone.has(c.sha)) continue
      const subject = c.body.split('\n')[0] ?? ''
      if (!subject.startsWith('Merge ')) continue
      const branch = subject.slice('Merge '.length).split(' ')[0] ?? ''
      if (isStreamOrRetry(branch, base)) return branch
    }
  }
  return null
}
