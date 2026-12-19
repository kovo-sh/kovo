/**
 * The post-merge P0 ids a branch head claims to fix, read from its real commits (`base..head`): every
 * `Fixes-post-merge: <id>` line (post-merge-p0-fixes-line.mts, the parser the landing close uses) and every
 * `Closes-post-review: <id>` trailer (kernel-post-review.ts). merge-train-queue.mjs `branchLaneFacts` stores them on
 * the ticket (`claimedP0s`) so `admitTicketLane` raises an open-P0 fix-forward to critical from its commits, never from
 * its branch or stream name (a relaunched / renamed fix keeps its claim).
 */
import { spawnSync } from 'node:child_process'
import { parseClosesPostReviewTrailers } from './kernel-post-review.ts'
import { parseFixesPostMergeIds } from './post-merge-p0-fixes-line.mts'

/**
 * Deduped P0 ids claimed by the commits in `base..head`, newest commit first. Fail closed like `branchLaneFacts`'s
 * unreadable diff (= kernel lane): when git cannot read the range the head claims nothing, so it is never raised.
 */
export function claimedP0sOf(repo: string, base: string, head: string): string[] {
  const r = spawnSync('git', ['-C', repo, 'log', '--format=%B%x1e', `${base}..${head}`], {
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  if (r.status !== 0) return []
  const ids = new Set<string>()
  for (const message of r.stdout.split('\x1e')) {
    for (const id of parseFixesPostMergeIds(message)) ids.add(id)
    for (const id of parseClosesPostReviewTrailers(message).ids) ids.add(id)
  }
  return [...ids]
}
