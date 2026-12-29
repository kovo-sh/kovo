/**
 * Close the `r305-pm-*` coord-backlog rows whose post-merge P0s have all settled. The after-landing kernel
 * review filed one such row per rejected review before kernel changes were reviewed first; its findings close in the post-merge review ledger (landed
 * fix-forward, `check-post-merge-review.mts --close`), which is the only source of truth for this reconcile.
 *
 * A row's findings are the union of the ids its summary names, every finding of the review its `ref` names, and every
 * R3-05 finding on the reviewed commit its `ref` names (`fileP0FixForward` keeps ONE open row per commit, so a later
 * rejection's P0s ride a row whose summary never lists them). The row closes only when that set is non-empty, every id
 * is in the ledger and every finding is `closed` / `overridden`. A review attempt still in flight keeps it open.
 */
import { existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import {
  type BacklogItem,
  BACKLOG_FILENAME,
  defaultBacklogPath,
  doneItems,
  mutateBacklog,
} from './coord-backlog.mts'
import { parseP0Id } from './post-merge-p0-id.mts'
import {
  type FoldedFinding,
  type FoldedReview,
  foldLedger,
  readLedger,
  resolveStateDir,
} from './post-merge-review-ledger.mts'

const PMR_ITEM_PREFIX = 'r305-pm-'
const PMR_REF_PREFIX = 'post-merge-reviews:'

export interface PmrBacklogPaths {
  readonly backlogPath: string
  readonly pmrLedgerPath: string
}

export type PmrReconcile =
  | { readonly kind: 'reconciled'; readonly closed: readonly string[] }
  /** A file is absent, or the ledger has lines that may hide an open finding: nothing was closed. */
  | { readonly kind: 'skipped'; readonly reason: string }

/** The backlog beside a ledger: the state root's for the host `gate` ledger, else the ledger's own directory. */
export function backlogPathForLedger(ledger: string, env: NodeJS.ProcessEnv): string {
  const dir = dirname(resolve(ledger))
  return dir === resolveStateDir(env) ? defaultBacklogPath(env) : join(dir, BACKLOG_FILENAME)
}

/** `post-merge-reviews:<reviewId>[@<sha>]` */
function parseRef(ref: string | undefined): { reviewId: string | null; sha: string | null } {
  if (!ref?.startsWith(PMR_REF_PREFIX)) return { reviewId: null, sha: null }
  const [reviewId, sha] = ref.slice(PMR_REF_PREFIX.length).split('@')
  return { reviewId: reviewId || null, sha: sha || null }
}

function isSettled(
  item: BacklogItem,
  findings: readonly FoldedFinding[],
  reviews: readonly FoldedReview[],
): boolean {
  const { reviewId, sha } = parseRef(item.ref)
  const onCommit = (landed: readonly string[]) => sha !== null && landed.includes(sha)
  if (reviews.some(r => r.state === 'pending' && (r.reviewId === reviewId || onCommit(r.landed))))
    return false
  const named = new Set(item.summary.split(/[\s,()]+/).filter(t => parseP0Id(t) !== null))
  const referenced = findings.filter(
    f => named.has(f.id) || f.reviewId === reviewId || (f.ruleId === 'R3-05' && onCommit(f.landed)),
  )
  const known = new Set(referenced.map(f => f.id))
  return (
    referenced.length > 0 &&
    [...named].every(id => known.has(id)) &&
    referenced.every(f => f.status !== 'open')
  )
}

/** Mark every settled open `r305-pm-*` row done; writes nothing when no row settles (idempotent). */
export function reconcileSettledPmrBacklogItems(
  { backlogPath, pmrLedgerPath }: PmrBacklogPaths,
  now: string = new Date().toISOString(),
): PmrReconcile {
  for (const file of [backlogPath, pmrLedgerPath])
    if (!existsSync(file)) return { kind: 'skipped', reason: `${file} does not exist` }
  return mutateBacklog<PmrReconcile>(backlogPath, items => {
    // Read under the backlog lock: the ledger is never older than the rows it settles.
    const { records, malformed } = readLedger(pmrLedgerPath)
    if (malformed) {
      const reason = `${malformed} unparsable line(s) in ${pmrLedgerPath}`
      return { items: null, result: { kind: 'skipped', reason } }
    }
    const { findings, reviews } = foldLedger(records)
    const closed = items
      .filter(i => i.status === 'open' && i.id.startsWith(PMR_ITEM_PREFIX))
      .filter(i => isSettled(i, findings, reviews))
      .map(i => i.id)
    return {
      items: closed.length ? doneItems(items, closed, null, now).items : null,
      result: { kind: 'reconciled', closed },
    }
  })
}

/** The automatic callers' form: a reconcile fault is reported on `say`, never the caller's own outcome. */
export function reconcilePmrBacklogAfterSettle(
  paths: PmrBacklogPaths,
  say: (line: string) => void,
): void {
  try {
    const r = reconcileSettledPmrBacklogItems(paths)
    if (r.kind === 'skipped') say(`PMR_BACKLOG_RECONCILE_SKIPPED reason=${r.reason}`)
    else for (const id of r.closed) say(`PMR_BACKLOG_CLOSED id=${id}`)
  } catch (err) {
    say(`PMR_BACKLOG_RECONCILE_ERROR reason=${err instanceof Error ? err.message : String(err)}`)
  }
}
