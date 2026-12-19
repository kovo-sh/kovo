/**
 * KILL-RETRIES-AND-TRAIN-CHURN b: settle a branch tip the R3-05 chain is writing before the pre-enqueue check
 * re-runs (kovo-dispatch-kernel-overlap.mts). A passing review always writes the branch (reviewer pin commit +
 * host `Reviewed-by:` commit), so the check that ran concurrently on the pre-review head is superseded: its
 * verdict (and its `PRE_ENQUEUE_FAIL` line) is dropped, and ONE check runs on the settled tip. A tip that keeps
 * moving through SETTLE_MAX_MS never gets a check: the caller fails closed.
 */

/** Spacing between the two equal head reads that settle a tip. */
export const BRANCH_TIP_SETTLE_POLL_MS = 500
/** A tip still moving after this long is unsettled (fail closed, no check runs on a moving tip). */
export const BRANCH_TIP_SETTLE_MAX_MS = 120_000

export type SettledTip =
  | { readonly kind: 'settled'; readonly head: string }
  | { readonly kind: 'unsettled'; readonly last: string | null; readonly waitedMs: number }

export interface SettleTipDeps {
  readonly readHead: () => string | null
  readonly sleep: (ms: number) => Promise<void>
  readonly now: () => number
  readonly pollMs: number
  readonly maxMs: number
}

export const sleepMs = (ms: number): Promise<void> => new Promise(r => setTimeout(r, ms))

/** Resolve once two head reads `pollMs` apart agree (no branch write in flight), else `unsettled` at `maxMs`. */
export async function awaitSettledBranchTip(d: SettleTipDeps): Promise<SettledTip> {
  const start = d.now()
  let prev = d.readHead()
  for (;;) {
    await d.sleep(d.pollMs)
    const cur = d.readHead()
    if (cur !== null && cur === prev) return { kind: 'settled', head: cur }
    prev = cur
    const waitedMs = d.now() - start
    if (waitedMs >= d.maxMs) return { kind: 'unsettled', last: cur, waitedMs }
  }
}

/** A concurrent check is superseded when it did not start AND end on the settled tip. */
export function supersededBy(
  run: { readonly headStart: string | null; readonly headEnd: string | null },
  settled: string,
): boolean {
  return run.headStart !== settled || run.headEnd !== settled
}
