/**
 * Kernel post-reviews a release branch owes through `git cherry-pick -x` (`check-kernel-review.ts --fail-on-pending`).
 * The pick copies the kernel commit, but its `Post-review: pending <id>` sits on another commit that stays on `main`:
 * an empty marker commit on top of the kernel branch, or the merge itself. HEAD's own history never names that id.
 */
import { type CherryPicks, ownCommits } from './cherry-picks.mts'
import { gateGitProbe } from './gate-git.mts'
import { type Git, landingRange } from './kernel-post-review-supersession.mts'

/** The refs whose pending markers count, whichever of them the checkout has. */
const MAIN_REFS = ['refs/heads/main', 'refs/remotes/origin/main']

/** The commits of the main refs that HEAD does not hold, one `git log` argument list per distinct tip. */
export function mainOnlyRevs(root: string): Array<{ tip: string; logArgs: string[] }> {
  const tips = MAIN_REFS.flatMap(ref => {
    const r = gateGitProbe(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
    return r.ok ? [r.stdout.trim()] : []
  })
  return [...new Set(tips)].map(tip => ({ tip, logArgs: [tip, '^HEAD'] }))
}

/**
 * Whether HEAD copied a commit that the review registered by `pending` reads: `pending^1..pending`, or the landing that
 * brought `pending` onto the main tip `tip` (the reviewer's own range). A string says why git cannot tell; callers
 * treat it as a yes.
 */
export function pickedUnderReview(
  root: string,
  picks: CherryPicks,
  pending: string,
  tip: string,
): boolean | string {
  const own = ownCommits(root, pending)
  if (own.some(c => picks.copied.has(c))) return true
  const git: Git = args => {
    const r = gateGitProbe(root, args)
    return { ok: r.ok, out: r.stdout.trim() }
  }
  const range = landingRange(git, pending, tip)
  // A merge that carries the marker itself already showed its whole range above.
  if (typeof range === 'string') return own.length > 1 ? false : range
  const landed = git(['rev-list', range.head, `^${range.base}`])
  if (!landed.ok) return `git rev-list ${range.base}..${range.head} failed`
  return landed.out.split('\n').some(c => picks.copied.has(c))
}
