/**
 * Which `pre-enqueue-tree-cache.jsonl` rows a receipt write keeps (pre-enqueue-tree-attestation.mts
 * `recordTreeAttestation`). Eviction is TTL-only: a row inside the freshness window (`now - passedAt <= windowMs`) is
 * never evicted, whatever its coverage or the file's size, so a landing burst never drops a live `suites` receipt the
 * merge train could still reuse. Expired rows stay too while the file is under its high-water mark: a lookup filters
 * freshness itself, so a kept expired row changes no verdict, and a ticket whose receipt aged out misses as
 * `no_ticket_attestation:expired` instead of `missing`. Once the rows exceed `room` (disk sanity only), every expired
 * row goes. Live rows past `room` stay and are reported as `liveOverflow` (telemetry; the window bounds them).
 * Eviction only removes reuse (the gate then runs the suites itself); it never credits a suite. Pure.
 */

/** The row field retention reads. */
export interface RetainedRow {
  readonly passedAt: number
}

/**
 * The rows of `rows` (file order) to keep beside one new row: all of them while they fit in `room`, else only the
 * live ones. `evicted` counts the expired rows dropped; `liveOverflow` the live rows kept past `room`.
 */
export function retainReceiptRows<T extends RetainedRow>(
  rows: readonly T[],
  opts: { readonly now: number; readonly windowMs: number; readonly room: number },
): { readonly kept: T[]; readonly evicted: number; readonly liveOverflow: number } {
  const room = Math.max(0, opts.room)
  if (rows.length <= room) return { kept: [...rows], evicted: 0, liveOverflow: 0 }
  const kept = rows.filter(row => opts.now - row.passedAt <= opts.windowMs)
  return {
    kept,
    evicted: rows.length - kept.length,
    liveOverflow: Math.max(0, kept.length - room),
  }
}
