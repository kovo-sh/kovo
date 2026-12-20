/** The speculative cycle's ONE merge-batch summary over its settled passes (merge-train-speculative.mts). */
import type { BatchSummary, QueueClaim, Settled } from './merge-train-speculative.mts'

/**
 * One merge-batch summary over every settled pass (rows in landing order; counters summed). Built from explicit
 * fields only: a pass-local field (post-merge review start, hooks) is never silently taken from the last pass alone
 * (each pass already reported its own on stderr / the ledger); speculative reuse / discard live on their log lines.
 */
export function combine(
  passes: readonly { s: BatchSummary; claims: readonly QueueClaim[]; settled: Settled }[],
) {
  const sum = (f: (s: BatchSummary) => number) => passes.reduce((n, p) => n + f(p.s), 0)
  const cat = <T,>(f: (p: (typeof passes)[number]) => readonly T[]) => passes.flatMap(f)
  const last = passes[passes.length - 1].s
  return {
    base: last.base,
    baseSha: last.baseSha,
    ...(last.dryRun === undefined ? {} : { dryRun: last.dryRun }),
    gateCalls: sum(s => s.gateCalls),
    landings: sum(s => s.landings),
    elapsedMs: sum(s => s.elapsedMs),
    results: cat(p => p.s.results),
    merged: cat(p => p.s.merged),
    failed: cat(p => p.s.failed),
    queue: {
      dequeued: passes.reduce((n, p) => n + p.claims.length, 0),
      settled: {
        landed: cat(p => p.settled.landed),
        requeued: cat(p => p.settled.requeued),
        failed: cat(p => p.settled.failed),
        stale: cat(p => p.settled.stale),
      },
    },
  }
}
