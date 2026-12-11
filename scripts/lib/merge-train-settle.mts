/**
 * Queue settlement adapters for `runQueuedBatch()` in scripts/merge-batch.mjs.
 *
 * A pushed landing is final: nothing may unwind its tickets back to `queued`.
 *   - `deferringOnLanded` settles tickets `landed` the moment their landing is pushed; a settlement error (e.g. the
 *     queue flock busy) is logged as `QUEUE_SETTLE_DEFERRED` and swallowed so the batch still runs its post-merge
 *     review / red-lock handling. The cycle-end `applyBatchResults` then settles the MERGED rows `landed`
 *     (idempotent with a successful early settle), and the stall sweeper re-settles in-flight tickets whose head is in
 *     main if that also fails.
 *   - `landedAwareRelease` is the release-on-throw path: a claim whose pinned sha is already contained in <base> is
 *     settled `landed` (fail closed toward landed), only the rest go back to `queued`.
 */

export interface SettleClaim {
  readonly branch: string
  readonly sha: string
}

export interface SettleIo {
  readonly markLanded: (
    branch: string,
    sha: string,
    o: { readonly file?: string; readonly landedSha: string },
  ) => unknown
  readonly log: (line: string) => void
}

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/** `onLanded` for a pass pinned to `pins` (branch -> claimed sha); never throws past a pushed landing. */
export function deferringOnLanded(
  pins: Readonly<Record<string, string>>,
  file: string | undefined,
  io: SettleIo,
) {
  return ({ branches, sha }: { readonly branches: readonly string[]; readonly sha: string }) => {
    for (const b of branches) {
      try {
        io.markLanded(b, pins[b], { file, landedSha: sha })
      } catch (err) {
        io.log(
          `QUEUE_SETTLE_DEFERRED branch=${b} sha=${pins[b]} landed=${sha} err=${JSON.stringify(errText(err))}`,
        )
      }
    }
  }
}

/** `releaseClaims` that settles already-landed claims (sha contained in `baseRef`) instead of re-queueing them. */
export function landedAwareRelease(
  io: SettleIo & {
    readonly releaseClaims: (
      claims: readonly SettleClaim[],
      o: { readonly file?: string },
    ) => unknown
    readonly isAncestor: (sha: string, ref: string) => boolean
    readonly baseRef: string
  },
) {
  return <C extends SettleClaim>(claims: readonly C[], o: { readonly file?: string }) => {
    const landed = claims.filter(c => io.isAncestor(c.sha, io.baseRef))
    for (const c of landed) {
      io.log(`QUEUE_RELEASE_LANDED branch=${c.branch} sha=${c.sha} (already in ${io.baseRef})`)
      io.markLanded(c.branch, c.sha, { file: o.file, landedSha: '' })
    }
    return io.releaseClaims(
      claims.filter(c => !landed.includes(c)),
      o,
    )
  }
}
