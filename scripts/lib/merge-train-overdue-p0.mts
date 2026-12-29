/**
 * Overdue post-merge P0s (P0-FIX-ORDER a): which queued tickets carry a fix for an open P0 past its resolve target.
 * merge-train-priority.mts `leadWithOverdueP0` lets them lead the next head batch. Queue order only: a post-merge P0 is
 * still no emergency (STRICT-CRITICAL), so no lane, gate, review or red-lock rule reads this.
 */
import {
  type FoldedFinding,
  foldLedger,
  isOpenP0,
  ledgerPath,
  readLedger,
  resolveStateDir,
} from './post-merge-review-ledger.mts'

/** The post-merge P0 resolve target (merge-train-ci SKILL.md §1 "post-merge P0 open age": resolve <= 60 min). */
export const POST_MERGE_P0_RESOLVE_TARGET_MS = 60 * 60_000

/** The OPEN, non-deferred post-merge P0s by id. An unreadable ledger throws. */
export function openP0s(env: NodeJS.ProcessEnv): ReadonlyMap<string, FoldedFinding> {
  const { findings, deferrals } = foldLedger(readLedger(ledgerPath(resolveStateDir(env))).records)
  return new Map(findings.filter(f => isOpenP0(f) && !deferrals.has(f.id)).map(f => [f.id, f]))
}

/** The ticket facts that name the P0s its head fixes: its commits' trailers, and the P0 that floored its lane. */
export interface P0Claimant {
  readonly sha?: unknown
  readonly claimedP0s?: unknown
  readonly laneAdmission?: unknown
}

function p0IdsOf(e: P0Claimant): readonly unknown[] {
  const a = e.laneAdmission as { kind?: unknown; id?: unknown } | undefined | null
  return [
    ...(Array.isArray(e.claimedP0s) ? e.claimedP0s : []),
    ...(a?.kind === 'p0_floor' ? [a.id] : []),
  ]
}

/** A ticket whose head fixes an overdue P0: the oldest one it claims, and that P0's open age. */
export interface OverdueP0Ticket<T> {
  readonly ticket: T
  readonly p0: string
  readonly ageMs: number
}

export type OverdueP0s<T> =
  | { readonly kind: 'known'; readonly tickets: readonly OverdueP0Ticket<T>[] }
  /** The ledger could not be read: nothing is known to be overdue, so the claim keeps its usual order. */
  | { readonly kind: 'unreadable'; readonly line: string }

/**
 * The `tickets` whose head claims an open, non-deferred P0 open for longer than POST_MERGE_P0_RESOLVE_TARGET_MS, oldest
 * P0 first (queue order on a tie). A head in `failedHeads` (merge-train-batch-size.mts) is none of them until its sha
 * changes, so a fix that keeps failing leads once. The ledger is read only when a ticket claims a P0. Never throws.
 */
export function overdueP0Tickets<T extends P0Claimant>(
  tickets: readonly T[],
  failedHeads: ReadonlySet<string>,
  nowMs: number,
  env: NodeJS.ProcessEnv,
): OverdueP0s<T> {
  const claimants = tickets.filter(e => !failedHeads.has(String(e.sha)) && p0IdsOf(e).length > 0)
  if (!claimants.length) return { kind: 'known', tickets: [] }
  let open: ReadonlyMap<string, FoldedFinding>
  try {
    open = openP0s(env)
  } catch (err) {
    const reason = JSON.stringify(err instanceof Error ? err.message : String(err))
    return {
      kind: 'unreadable',
      line: `OVERDUE_P0_UNREADABLE reason=${reason} (usual claim order)`,
    }
  }
  const overdue = claimants.flatMap((ticket): OverdueP0Ticket<T>[] => {
    const aged = p0IdsOf(ticket)
      .flatMap(id => open.get(String(id)) ?? [])
      .map(f => ({ ticket, p0: f.id, ageMs: nowMs - Date.parse(f.ts) }))
      .filter(p => p.ageMs > POST_MERGE_P0_RESOLVE_TARGET_MS) // an unparseable time is not overdue
      .sort((a, b) => b.ageMs - a.ageMs)
    return aged.slice(0, 1)
  })
  return { kind: 'known', tickets: overdue.sort((a, b) => b.ageMs - a.ageMs) }
}
