/**
 * Fail-soft removal of the fast-test runners' per-file sandboxes and run dirs (`test-run-dir.mts`).
 *
 * A leaked grandchild (one that escaped the test child's process group) can still be writing into its sandbox when
 * the runner removes it, so a bare recursive `rmSync` throws `ENOTEMPTY` and crashes the whole gate. Cleanup is
 * bookkeeping, never a verdict: both removers retry (`maxRetries` / `retryDelay`, which re-tries `EBUSY` / `ENOTEMPTY` /
 * `EPERM` / `EMFILE` / `ENFILE`), and on a final failure log ONE `SANDBOX_CLEANUP_DEFERRED dir=<path> code=<errno>` line
 * on stderr, leave the dir behind and return false. The leaked writer is killed by the fleet orphan reaper
 * (`scripts/lib/pool-orphan-reaper.mts`, by its command line); the dir goes with its run dir, at the latest in a later
 * runner's sweep. They never throw, so no test verdict, count, or exit code depends on them.
 */
import { rmSync } from 'node:fs'
import { rm } from 'node:fs/promises'

/** Re-tries a racing writer gets before the dir is deferred (linear backoff: ~1.5s worst case). */
const SANDBOX_RM_MAX_RETRIES = 5 // kovo-cap: physical:SANDBOX_RM_RETRY_BUDGET (bounded wait per dir, then deferred)
const SANDBOX_RM_RETRY_DELAY_MS = 100
const SANDBOX_RM_OPTIONS = {
  recursive: true,
  force: true,
  maxRetries: SANDBOX_RM_MAX_RETRIES,
  retryDelay: SANDBOX_RM_RETRY_DELAY_MS,
} as const

function deferred(dir: string, err: unknown): false {
  const code = String((err as NodeJS.ErrnoException).code ?? (err as Error).name ?? 'UNKNOWN')
  process.stderr.write(`SANDBOX_CLEANUP_DEFERRED dir=${dir} code=${code}\n`)
  return false
}

/** Remove `dir` recursively; on persistent failure log `SANDBOX_CLEANUP_DEFERRED` once and return false, never throw. */
export function removeTestSandboxDir(dir: string): boolean {
  try {
    rmSync(dir, SANDBOX_RM_OPTIONS)
    return true
  } catch (err) {
    return deferred(dir, err)
  }
}

/** `removeTestSandboxDir` off the event loop (the sweep of dead run dirs must not stall a live run). Never rejects. */
export async function removeTestSandboxDirAsync(dir: string): Promise<boolean> {
  try {
    await rm(dir, SANDBOX_RM_OPTIONS)
    return true
  } catch (err) {
    return deferred(dir, err)
  }
}
