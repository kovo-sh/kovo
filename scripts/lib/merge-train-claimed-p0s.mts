/**
 * The post-merge P0 ids a branch head claims to fix, read from its real commits (`base..head`): every
 * `Fixes-post-merge: <id>` line (post-merge-p0-fixes-line.mts, the parser the landing close uses).
 * merge-train-git-facts.mts `branchLaneFacts` stores them on the ticket (`claimedP0s`) so `admitTicketLane` raises an
 * open-P0 fix-forward from its commits, never from its branch or stream name (a relaunched / renamed fix keeps its claim).
 */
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
 * Deduped P0 ids one commit message claims. Shared by the lane floor (`claimedP0sOf`) and the landing close
 * (post-merge-p0-dispatch.mts `closeLandedFixes`).
 */
export const claimedP0IdsOfMessage = (message: string): string[] => [
  ...new Set(parseFixesPostMergeIds(message)),
]
