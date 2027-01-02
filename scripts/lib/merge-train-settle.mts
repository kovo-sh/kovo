/**
 * Queue settlement adapter for `runQueuedBatch()` in scripts/merge-batch.mjs.
 *
 * A pushed landing is final: nothing may unwind its tickets back to `queued`.
 *   - a landing settles its own tickets `landed` the moment it is pushed (merge-batch-run-state.mts `settleLanded`); a
 *     settle error is logged as `QUEUE_SETTLE_DEFERRED`, never thrown, so the batch still runs its post-merge review /
 *     red-lock handling. The cycle-end `applyBatchResults` then settles the MERGED rows `landed` (idempotent with a
 *     successful early settle), and the stall sweeper re-settles in-flight tickets whose head is in main if that also
 *     fails.
 *   - `landedAwareRelease` is the release-on-throw path: a claim whose pinned sha is already contained in <base> is
 *     settled `landed` (fail closed toward landed), only the rest go back to `queued`. A ticket the run had settled
 *     failed early (merge-batch-run-state.mts `settleFailed`) is settled landed the same way, else it stays failed.
 */
import { LANDED_OVER } from './merge-train-settlement.mts'

export interface SettleClaim {
  readonly branch: string
  readonly sha: string
}

export interface SettleIo {
  readonly markLanded: (
    branch: string,
    sha: string,
    o: { readonly file?: string; readonly landedSha: string; readonly from: readonly string[] },
  ) => unknown
  readonly log: (line: string) => void
}

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/**
 * `releaseClaims` that settles already-landed claims (sha contained in any of `baseRefs`: the local base AND its
 * pushed `origin/<base>`, which a pushed landing can lead) instead of re-queueing them. Ancestry is tri-state: a
 * git error (`null`) is never read as "not landed" -- that claim is left for the stall sweeper (logged), never
 * re-queued. A settle error on one claim is logged and never strands the remaining releases.
 */
export function landedAwareRelease(
  io: SettleIo & {
    readonly releaseClaims: (
      claims: readonly SettleClaim[],
      o: { readonly file?: string },
    ) => unknown
    /** true = contained, false = not contained, null = unknown (git error). */
    readonly isAncestor: (sha: string, ref: string) => boolean | null
    /** The first-parent commit of `ref` that landed `sha` (red-revert maps a ticket by it). */
    readonly landingOf: (sha: string, ref: string) => string
    readonly baseRefs: readonly string[]
  },
) {
  return <C extends SettleClaim>(claims: readonly C[], o: { readonly file?: string }) => {
    const release: C[] = []
    for (const c of claims) {
      const verdicts = io.baseRefs.map(ref => ({ ref, in: io.isAncestor(c.sha, ref) }))
      const hit = verdicts.find(v => v.in === true)
      if (!hit) {
        const unknown = verdicts.filter(v => v.in === null).map(v => v.ref)
        if (unknown.length === 0) release.push(c)
        else
          io.log(
            `QUEUE_RELEASE_DEFERRED branch=${c.branch} sha=${c.sha} ancestry unknown in ${unknown.join(',')}`,
          )
        continue
      }
      io.log(`QUEUE_RELEASE_LANDED branch=${c.branch} sha=${c.sha} (already in ${hit.ref})`)
      try {
        const landedSha = io.landingOf(c.sha, hit.ref)
        io.markLanded(c.branch, c.sha, { file: o.file, landedSha, from: LANDED_OVER })
      } catch (err) {
        io.log(
          `QUEUE_SETTLE_DEFERRED branch=${c.branch} sha=${c.sha} err=${JSON.stringify(errText(err))}`,
        )
      }
    }
    return io.releaseClaims(release, o)
  }
}
