/**
 * kovo-dispatch: move a branch ref to a finished job's head, and pick the preflight gate's range base.
 *
 *   1. `advanceRefToHead`: fast-forward `refs/heads/<ref>` to `head` by compare-and-swap (`update-ref <ref> <new>
 *      <old>`), or `merge --ff-only` inside the clean worktree that has `<ref>` checked out. A head that is not a
 *      descendant of the ref's tip is `not-ff` (TARGET_REF_NOT_FF): the ref is never forced.
 *   2. `syncLocalJobHead`: a local implement job whose worktree HEAD ran ahead of `agents/<stream>` (a detached
 *      HEAD, or commits on another local branch) moves the branch to that head, then re-attaches the worktree, so
 *      landing and every later re-enqueue gate the commits the job actually made. Remote jobs are already pulled
 *      back onto the branch (`+HEAD:refs/heads/<branch>`), so the branch tip is their head.
 *   3. `gateRangeBase`: the preflight gate's `KOVO_GATE_BASE_REF` is the newest of the merge-bases of HEAD with the
 *      review base and with each upstream (`origin/main`, `main`): commits a job merged in from main are main's,
 *      never the branch's (contract-change trailers, size ratchets and other `--base` range checks).
 */

import { existsSync } from 'node:fs'
import { TARGET_SYNC_UPSTREAMS, type Git } from './kovo-dispatch-target-branch.mts'

/** Log marker of a refused (non-fast-forward / raced) ref move. */
export const TARGET_REF_NOT_FF = 'TARGET_REF_NOT_FF'
/** Row / job-done detail of a job whose head could not fast-forward its branch. */
export const TARGET_REF_NOT_FF_DETAIL = 'target-ref-not-ff'

const SHA_RE = /^[0-9a-f]{40}$/

export type RefAdvance =
  | { ok: true; status: 'fast-forward' | 'noop'; sha: string }
  | { ok: false; status: 'not-ff' | 'failed'; why: string }

const revParse = (git: Git, cwd: string, rev: string): string | null => {
  const r = git(cwd, ['rev-parse', '--verify', '--quiet', `${rev}^{commit}`])
  return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
}
const isAncestor = (git: Git, cwd: string, a: string, b: string) =>
  git(cwd, ['merge-base', '--is-ancestor', a, b]).code === 0

/** One `<marker> ref=<ref> ...` line for a refused move (callers print it; never silent). */
export function refAdvanceLine(ref: string, head: string, r: RefAdvance): string {
  if (r.ok)
    return `[kovo-dispatch] TARGET_REF_${r.status === 'noop' ? 'NOOP' : 'FF'} ref=${ref} sha=${r.sha.slice(0, 12)}`
  const marker = r.status === 'not-ff' ? TARGET_REF_NOT_FF : 'TARGET_REF_FAILED'
  return `[kovo-dispatch] ${marker} ref=${ref} head=${head.slice(0, 12)} reason=${r.why}`
}

/**
 * Fast-forward `refs/heads/<ref>` to `head` (a commit sha). `worktree` is the worktree that has `<ref>` checked
 * out (null when none): it moves by `merge --ff-only` there, refused when dirty. Never forces.
 */
export function advanceRefToHead(o: {
  git: Git
  repoRoot: string
  ref: string
  head: string
  worktree: string | null
  isDirty: (worktree: string) => boolean
}): RefAdvance {
  const { git, repoRoot, ref, head } = o
  const tip = revParse(git, repoRoot, `refs/heads/${ref}`)
  if (!tip) return { ok: false, status: 'failed', why: `${ref} does not resolve` }
  if (!SHA_RE.test(head)) return { ok: false, status: 'failed', why: 'head is not a commit sha' }
  if (tip === head || isAncestor(git, repoRoot, head, tip))
    return { ok: true, status: 'noop', sha: tip }
  if (!isAncestor(git, repoRoot, tip, head))
    return {
      ok: false,
      status: 'not-ff',
      why: `${head.slice(0, 12)} does not descend from ${tip.slice(0, 12)}`,
    }
  if (o.worktree) {
    if (o.isDirty(o.worktree))
      return {
        ok: false,
        status: 'failed',
        why: `${ref} is checked out at ${o.worktree} with uncommitted changes`,
      }
    const m = git(o.worktree, ['merge', '--ff-only', '--quiet', head])
    if (m.code !== 0)
      return { ok: false, status: 'failed', why: `merge --ff-only failed: ${m.stderr ?? m.stdout}` }
    return { ok: true, status: 'fast-forward', sha: head }
  }
  const cas = git(repoRoot, [
    'update-ref',
    '-m',
    `kovo-dispatch: fast-forward ${ref}`,
    `refs/heads/${ref}`,
    head,
    tip,
  ])
  if (cas.code === 0) return { ok: true, status: 'fast-forward', sha: head }
  // Refused: a concurrent writer moved the ref (not-ff), or git itself failed with the ref untouched (failed).
  const now = revParse(git, repoRoot, `refs/heads/${ref}`)
  if (now !== tip)
    return {
      ok: false,
      status: 'not-ff',
      why: `${ref} moved during the update (compare-and-swap refused)`,
    }
  return { ok: false, status: 'failed', why: `update-ref failed: ${cas.stderr ?? cas.stdout}` }
}

/**
 * A finished local implement job (`job-done`): when its worktree HEAD is ahead of `refs/heads/<branch>` (detached
 * or on another branch), fast-forward the branch to it and re-attach the worktree. Remote / read-only jobs, and a
 * worktree already on the branch, are `noop`.
 */
export function syncLocalJobHead(
  job: { mode: string; branch?: string | null; localWorktree?: string | null },
  o: {
    node: string
    repoRoot: string
    git: Git
    say: (line: string) => void
  },
): { ok: boolean } {
  const { git, repoRoot, say } = o
  const { branch, localWorktree: worktree } = job
  if (
    job.mode !== 'implement' ||
    !branch ||
    !worktree ||
    o.node !== 'local' ||
    !existsSync(worktree)
  )
    return { ok: true }
  const head = revParse(git, worktree, 'HEAD')
  if (!head) return { ok: true } // no HEAD to carry: the empty-branch check fails the job closed
  if (git(worktree, ['symbolic-ref', '-q', 'HEAD']).stdout === `refs/heads/${branch}`)
    return { ok: true }
  // The branch is this job's own (checked out nowhere else): a CAS update-ref, then a same-commit checkout.
  const r = advanceRefToHead({
    git,
    repoRoot,
    ref: branch,
    head,
    worktree: null,
    isDirty: () => false,
  })
  if (!r.ok || r.status === 'fast-forward') say(refAdvanceLine(branch, head, r))
  if (!r.ok) return r
  if (revParse(git, repoRoot, `refs/heads/${branch}`) === head) {
    const co = git(worktree, ['checkout', '--quiet', branch])
    if (co.code !== 0)
      say(
        `[kovo-dispatch] TARGET_REF_REATTACH_FAILED worktree=${worktree} branch=${branch} ${co.stderr ?? ''}`,
      )
  }
  return r
}

/**
 * The preflight gate's range base for `head`: the newest of `merge-base(<reviewBase>, head)` and the merge-bases
 * with each resolvable upstream. When the review base and an upstream diverge (the job merged a main the
 * integration branch lacks), the upstream wins: main's commits are never the branch's to account for.
 */
export function gateRangeBase(o: {
  git: Git
  repoRoot: string
  reviewBase: string
  head: string
}): string | null {
  const { git, repoRoot, head } = o
  const mergeBase = (ref: string) => {
    const r = git(repoRoot, ['merge-base', ref, head])
    return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
  }
  let best = mergeBase(o.reviewBase)
  if (!best) return null
  for (const up of TARGET_SYNC_UPSTREAMS) {
    if (up === o.reviewBase || !revParse(git, repoRoot, up)) continue
    const mb = mergeBase(up)
    if (!mb || mb === best || isAncestor(git, repoRoot, mb, best)) continue
    best = mb // best is mb's ancestor (newer upstream), or they diverged (upstream wins)
  }
  return best
}
