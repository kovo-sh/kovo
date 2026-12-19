/**
 * The `--status` dispatch-rejection ledger file and its ONE append: a dependency-free leaf, so a writer deep in the
 * merge-train graph (ratchet-regen-fence.mts under merge-train-manifest-conflict / merge-train-generated-reset) can append without
 * importing merge-queue-silent-failures.mts (its reader) and closing an import cycle through it. dispatch-rejections.mts
 * and merge-queue-silent-failures.mts re-export both names for their existing callers.
 */
import { appendFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'

export const DISPATCH_REJECTIONS_FILE = 'dispatch-rejections.jsonl'

/**
 * The ONE append of the `--status` dispatch-rejection ledger (dir 0700, file 0600): appends `rec` as a JSON line under
 * `stateDir` and returns null, or the write error code (callers print it; a ledger failure never throws).
 */
export function appendDispatchRejection(stateDir: string, rec: object): string | null {
  try {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 })
    appendFileSync(join(stateDir, DISPATCH_REJECTIONS_FILE), `${JSON.stringify(rec)}\n`, {
      mode: 0o600,
    })
    return null
  } catch (err) {
    return (
      (err as NodeJS.ErrnoException)?.code || (err instanceof Error ? err.message : String(err))
    )
  }
}
