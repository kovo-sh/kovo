/**
 * The post-merge P0 ids a branch head claims to fix, read from its real commits (`base..head`): every
 * `Fixes-post-merge: <id>` line (post-merge-p0-fixes-line.mts, the parser the landing close uses) and every
 * `Closes-post-review: <id>` trailer (kernel-post-review.ts). merge-train-git-facts.mts `branchLaneFacts` stores them on
 * the ticket (`claimedP0s`) so `admitTicketLane` raises an open-P0 fix-forward to critical from its commits, never from
 * its branch or stream name (a relaunched / renamed fix keeps its claim).
 */
import { parseClosesPostReviewTrailers } from './kernel-post-review.ts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { parseFixesPostMergeIds } from './post-merge-p0-fixes-line.mts'

/**
 * Deduped P0 ids claimed by the commits in `base..head`, newest commit first. Fail closed like `branchLaneFacts`'s
 * unreadable diff (= kernel lane): when git cannot read the range the head claims nothing, so it is never raised.
 */
export function claimedP0sOf(repo: string, base: string, head: string): string[] {
  // `git log` documents exit 0 only: any other end (fault or non-zero exit) is an unreadable range.
  const run = trainGit(repo, ['log', '--format=%B%x1e', `${base}..${head}`], process.env)
  const r = gitVerdict(run, 'git log', [0])
  if (r.kind !== 'verdict') return []
  const ids = new Set<string>()
  for (const message of r.stdout.split('\x1e'))
    for (const id of claimedP0IdsOfMessage(message)) ids.add(id)
  return [...ids]
}

/**
 * Deduped P0 ids one commit message claims: its `Fixes-post-merge: <id>` lines then its `Closes-post-review: <id>`
 * trailers. Shared by the critical lane (`claimedP0sOf`) and the landing close (post-merge-p0-dispatch.mts
 * `closeLandedFixes`), so a kernel P0 fix carrying only `Closes-post-review:` closes its finding when it lands.
 */
export function claimedP0IdsOfMessage(message: string): string[] {
  return [
    ...new Set([...parseFixesPostMergeIds(message), ...parseClosesPostReviewTrailers(message).ids]),
  ]
}
