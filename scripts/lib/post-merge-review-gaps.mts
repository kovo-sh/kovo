/**
 * Starts the reviews that landings left out (post-merge-review-coverage.mts): a merge batch killed between its push and
 * its end, or a landing path that starts none. Each landing is reviewed by itself, from its first parent. Two callers: the
 * end of every merge batch (merge-batch-finish.mts), after its own review started, and the standing consumer's start.
 * Nothing is thrown: what could not be read or started stays without a row, and the release check blocks on it.
 */
import { gateGitRead } from './gate-git.mts'
import type { ReviewRange } from './post-merge-review.mts'
import { landedTips, readCoverage } from './post-merge-review-coverage.mts'
import { ledgerPath, readLedger } from './post-merge-review-ledger.mts'

export interface GapTarget {
  readonly repo: string
  /** The branch landings go to. */
  readonly base: string
  readonly stateDir: string
  readonly queueFile: string
}

/** The branch a merge subject names (`Merge <b> (merge batch)`, git's `Merge branch '<b>' ...`), else the landing. */
function landedName(subject: string, landing: string): string {
  const named = /^Merge (?:branch '([^']+)'|(\S+) \(merge batch\)$)/.exec(subject)
  return named?.[1] ?? named?.[2] ?? `landing-${landing.slice(0, 12)}`
}

function startGaps(
  t: GapTarget,
  tips: readonly string[],
  start: (range: ReviewRange) => unknown,
  say: (line: string) => void,
): void {
  const { records } = readLedger(ledgerPath(t.stateDir))
  const { unreviewed } = readCoverage(t.repo, tips, tips, records)
  for (const { landing, base, tip, commits } of unreviewed) {
    const subject = gateGitRead(t.repo, ['show', '-s', '--format=%s', landing]).trim()
    const name = landedName(subject, landing)
    say(`POST_MERGE_REVIEW_GAP landing=${landing} branch=${name} commits=${commits.length}`)
    const { repo, stateDir, queueFile } = t
    const range = { repo, baseSha: base, headSha: landing, stateDir, queueFile }
    start({ ...range, branches: [{ name, sha: tip }] })
  }
}

const unread = (say: (line: string) => void, err: unknown): void =>
  say(`POST_MERGE_REVIEW_GAPS_ERROR reason=${(err as Error)?.message ?? err}`)

/** Start the review of every landing of `t.base` without one. For a holder of the merge lock: no landing is under way. */
export function reviewGaps(
  t: GapTarget,
  start: (range: ReviewRange) => unknown,
  say: (line: string) => void,
): void {
  try {
    startGaps(t, landedTips(t.repo, t.base), start, say)
  } catch (err) {
    unread(say, err)
  }
}

/**
 * The same without the merge lock, whose live holder `landingPid` names (null: none). A landing that runs now may have
 * pushed without a row yet, and its batch does this at its end, so a live holder is left alone. The tips are read before
 * the lock and the ledger after it: a landing that starts in between is not in the tips, and one that ended has its row.
 */
export function reviewGapsAtConsumerStart(
  t: GapTarget,
  landingPid: () => number | null,
  start: (range: ReviewRange) => unknown,
  say: (line: string) => void,
): void {
  try {
    const tips = landedTips(t.repo, t.base)
    const pid = landingPid()
    if (pid !== null) return say(`POST_MERGE_REVIEW_GAPS_LEFT to the landing of pid=${pid}`)
    startGaps(t, tips, start, say)
  } catch (err) {
    unread(say, err)
  }
}
