/**
 * Which `pre-enqueue-tree-cache.jsonl` rows a receipt write keeps (pre-enqueue-tree-attestation.mts
 * `recordTreeAttestation`). The row-count ceiling bounds the rewritten file only; within it, every row stays,
 * expired ones included: a lookup filters freshness itself, so a kept expired row changes no verdict, and a ticket
 * whose receipt aged out misses as `no_ticket_attestation:expired` instead of `missing`. Over the ceiling, rows that
 * can never cut a fast suite go first, then the oldest:
 *   1. expired rows (no lookup credits them),
 *   2. `static-only` rows (they never project to a suite attestation),
 *   3. the oldest `suites` rows by `passedAt`.
 * Eviction only removes reuse (the gate then runs the suites itself); it never credits a suite. Pure.
 */

/** The row fields retention reads. */
export interface RetainedRow {
  readonly passedAt: number
  readonly coverage: { readonly kind: 'static-only' | 'suites' }
}

/** Why a row is evicted before another: lower ranks go first (expired, then static-only, then live suites). */
const rank = (row: RetainedRow, now: number, windowMs: number): number =>
  now - row.passedAt > windowMs ? 0 : row.coverage.kind === 'static-only' ? 1 : 2

/**
 * The rows of `rows` (file order) to keep beside one new row, at most `room`: all of them when they fit, else the
 * `rows.length - room` lowest-ranked (oldest first within a rank) dropped. `evicted` counts the drop (telemetry).
 */
export function retainReceiptRows<T extends RetainedRow>(
  rows: readonly T[],
  opts: { readonly now: number; readonly windowMs: number; readonly room: number },
): { readonly kept: T[]; readonly evicted: number } {
  const over = rows.length - Math.max(0, opts.room)
  if (over <= 0) return { kept: [...rows], evicted: 0 }
  const order = rows
    .map((row, i) => ({ i, rank: rank(row, opts.now, opts.windowMs), at: row.passedAt }))
    .sort((a, b) => a.rank - b.rank || a.at - b.at || a.i - b.i)
  const drop = new Set(order.slice(0, over).map(o => o.i))
  return { kept: rows.filter((_, i) => !drop.has(i)), evicted: drop.size }
}
