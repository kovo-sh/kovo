/**
 * kovo-dispatch resume placement + auto-repair landing guard (extracted from scripts/kovo-dispatch.mjs).
 *
 *   detachForRemoteResume   A clean resume worktree must stop holding agents/<stream> so the remote pull-back can
 *                           update the ref. `git checkout --detach` first; when it fails, a provably stale
 *                           `index.lock` is cleared (kovo-dispatch-stale-index-lock.mts) and the checkout retried
 *                           once. Otherwise HEAD is detached without touching the index (`update-ref --no-deref
 *                           HEAD <tip>`, REMOTE_PULL): the job stays remote, its remote worktree is cut from the
 *                           shipped branch tip, and the pull-back lands on the branch. Only a dirty worktree, a HEAD
 *                           that moved off the planned tip, or a failed update-ref pins the job local; every reason
 *                           carries git's stderr.
 *   landedRepairSkip        A merge-failed row whose branch tip is already an ancestor of main (it landed through
 *                           another ticket) is never repaired: REPAIR_SKIPPED_LANDED, and the row settles as landed.
 */
import { REPAIR_BASE_REF } from './kovo-dispatch-repair-brief.mts'
import { type GitRunner, preflightIndexLock } from './kovo-dispatch-stale-index-lock.mts'

type GitResult = ReturnType<GitRunner>

/** `<what> failed: <first stderr line>` (or `exit <code>` when git printed nothing). */
export function gitFailure(what: string, r: GitResult): string {
  const line =
    (r.stderr ?? '')
      .trim()
      .split('\n')
      .find(l => l.trim()) ?? ''
  return `${what} failed: ${line.trim() || `exit ${r.code}`}`
}

export type ResumeDetach =
  | { readonly ok: true; readonly via?: never }
  | { readonly ok: true; readonly via: 'remote_pull'; readonly reason: string }
  | { readonly ok: false; readonly reason: string }

export interface ResumeDetachInput {
  readonly worktree: string
  /** The planned resume tip (agents/<stream> at plan time) the remote run is cut from. */
  readonly branchTipSha: string | null
  readonly git: GitRunner
  readonly isDirty: (worktree: string) => boolean
  readonly say: (line: string) => void
}

const detachCheckout = (i: ResumeDetachInput): GitResult =>
  i.git(i.worktree, ['checkout', '-q', '--detach'])

export function detachForRemoteResume(i: ResumeDetachInput): ResumeDetach {
  if (i.isDirty(i.worktree)) return { ok: false, reason: 'worktree became dirty before dispatch' }
  const first = detachCheckout(i)
  if (first.code === 0) return { ok: true }
  let reason = gitFailure('git checkout --detach', first)
  const lock = preflightIndexLock({ worktree: i.worktree, git: i.git, say: i.say })
  if (lock.ok && lock.cleared) {
    const retry = detachCheckout(i)
    if (retry.code === 0) return { ok: true }
    reason = `${reason}; retry after clearing a stale index.lock: ${gitFailure('git checkout --detach', retry)}`
  } else if (!lock.ok) {
    reason = `${reason}; ${lock.reason}`
  }
  // REMOTE_PULL: detach HEAD without the index (no index.lock needed); the tree stays exactly the tip's.
  const head = i.git(i.worktree, ['rev-parse', '--verify', '-q', 'HEAD^{commit}'])
  const sha = head.code === 0 ? head.stdout.trim() : ''
  if (!sha) return { ok: false, reason: `${reason}; ${gitFailure('git rev-parse HEAD', head)}` }
  if (i.branchTipSha && sha !== i.branchTipSha) {
    return {
      ok: false,
      reason: `${reason}; HEAD ${sha.slice(0, 12)} is not the planned tip ${i.branchTipSha.slice(0, 12)}`,
    }
  }
  const msg = 'kovo-dispatch: detach for remote resume (REMOTE_PULL)'
  const ref = i.git(i.worktree, ['update-ref', '--no-deref', '-m', msg, 'HEAD', sha])
  if (ref.code !== 0)
    return { ok: false, reason: `${reason}; ${gitFailure('git update-ref --no-deref HEAD', ref)}` }
  return { ok: true, via: 'remote_pull', reason }
}

export interface LandedRepairRow {
  readonly stream: string
  readonly branch: string
}

export interface LandedRepairSkip {
  readonly exit: 0
  readonly detail: 'already-landed'
  readonly merge: { readonly exit: 0; readonly line: string }
}

/**
 * The settled row of a merge-failed branch whose tip is already on main (null = not landed: repair it). An
 * unresolvable tip or a failed ancestry probe is "not landed": the normal repair path decides.
 */
export function landedRepairSkip(
  row: LandedRepairRow,
  deps: {
    readonly repoRoot: string
    readonly git: GitRunner
    readonly say: (line: string) => void
  },
): LandedRepairSkip | null {
  const tip = deps.git(deps.repoRoot, [
    'rev-parse',
    '--verify',
    '-q',
    `refs/heads/${row.branch}^{commit}`,
  ])
  const sha = tip.code === 0 ? tip.stdout.trim() : ''
  if (!sha) return null
  const anc = deps.git(deps.repoRoot, ['merge-base', '--is-ancestor', sha, REPAIR_BASE_REF])
  if (anc.code !== 0) return null
  const line = `REPAIR_SKIPPED_LANDED job=${row.stream} branch=${row.branch} tip=${sha.slice(0, 12)} on=${REPAIR_BASE_REF}`
  deps.say(`[kovo-dispatch] ${line}`)
  return { exit: 0, detail: 'already-landed', merge: { exit: 0, line } }
}
