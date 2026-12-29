/**
 * The post-merge review of a force-landed range (merge-train-force-land.mts), exactly once: by the step every batch
 * landing takes (merge-batch-finish.mts `startLandedReview`), and only when the review ledger has no row for the
 * landing. A force-land that died after its push left none, so its re-run starts here from what git remembers.
 */
import { git } from './merge-batch-git.mts'
import { type PostMergeReview, startLandedReview } from './merge-batch-finish.mts'
import {
  type LedgerRecord,
  type ReviewSkipReason,
  ledgerPath,
  readLedger,
} from './post-merge-review-ledger.mts'

/** Main before the landing: `known` to the run that pushes it, else read back from the `main` ref that holds it. */
export type LandedBase =
  | { readonly kind: 'known'; readonly sha: string }
  | { readonly kind: 'from_history'; readonly main: string }

interface ForceLanding {
  readonly repo: string
  /** Gate state dir: holds the review ledger. */
  readonly stateDir: string
  /** The audit queue the review's P1s go to. */
  readonly queueFile: string
  readonly branch: string
  /** The ticket's head. */
  readonly sha: string
  /** The landing: the commit of main's first-parent line that brought `sha` in. */
  readonly head: string
  readonly base: LandedBase
}

/** Where each commit of a ref's first-parent line sits on it (0: the ref itself); NaN off the line. */
type Place = (sha: string | undefined) => number

function firstParentLine(repo: string, ref: string): Place {
  const line = git(repo, ['rev-list', '--first-parent', ref]).out.split('\n')
  const at = new Map(line.map((sha, i) => [sha, i]))
  return sha => at.get(sha ?? '') ?? Number.NaN
}

/** Whether `r` is a review row whose range holds `head` (an intentional skip: only one that names `branch`). */
function covers(r: LedgerRecord, place: Place, head: string, branch: string): boolean {
  switch (r.kind) {
    case 'review_started':
    case 'review_done':
    case 'review_error':
      break
    case 'review_skipped':
      if (!r.landed.includes(branch)) return false
      break
    default:
      return false
  }
  return place(r.head) <= place(head) && place(head) < place(r.base)
}

/**
 * Where `main` stood before the landing: a merge's own first parent. A fast-forward put every commit of the branch on
 * main's line, so only main's reflog says where it started (the oldest value, if main came past the landing twice).
 */
function baseFromHistory(l: ForceLanding, main: string, place: Place): string {
  if (l.head !== l.sha) return git(l.repo, ['rev-parse', '--verify', `${l.head}^1`]).out
  const values = git(l.repo, ['log', '-g', '--format=%H', main]).out.split('\n') // newest first
  const from = values.filter(
    (v, i) => place(v) > place(l.head) && place(values[i - 1]) <= place(l.head),
  )
  const [base] = from.sort((a, b) => place(b) - place(a))
  if (base === undefined)
    throw new Error(`the reflog of ${main} does not say where it stood before`)
  return base
}

/** Start the landing's review, or not (`skip`, or a row covers it); how that ended. Never throws: main already moved. */
export function reviewLanding(
  l: ForceLanding,
  skip: ReviewSkipReason | null,
  start: PostMergeReview,
  say: (line: string) => void,
): string {
  const { repo, stateDir, queueFile, branch, sha, head, base } = l
  const begin = (baseSha: string): string => {
    const range = { repo, baseSha, headSha: head, branches: [{ name: branch, sha }] }
    const r = startLandedReview({ ...range, stateDir, queueFile }, skip, start)
    return r?.started ? 'started' : r?.error ? 'error' : `skipped:${r?.skipped}`
  }
  let from: string
  try {
    const place = firstParentLine(repo, base.kind === 'known' ? head : base.main)
    const { records } = readLedger(ledgerPath(stateDir))
    if (records.some(r => covers(r, place, head, branch))) return 'already_ledgered'
    from = base.kind === 'known' ? base.sha : baseFromHistory(l, base.main, place)
  } catch (err) {
    if (base.kind === 'known') return begin(base.sha) // a second review beats none; a fault that stays is ledgered
    const why = JSON.stringify(err instanceof Error ? err.message : String(err))
    say(`FORCE_LAND_REVIEW_OWED branch=${branch} landed=${head} err=${why} (review it by hand)`)
    return 'error'
  }
  return begin(from)
}
