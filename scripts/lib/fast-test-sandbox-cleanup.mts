/**
 * Fail-soft removal of the fast-test runners' per-file sandboxes (`prepareHermeticTestDir`: `kf-*` isolated, `kw-*` warm).
 *
 * A leaked grandchild (one that escaped the test child's process group) can still be writing into its sandbox when
 * the runner removes it, so a bare recursive `rmSync` throws `ENOTEMPTY` and crashes the whole gate. Cleanup is
 * bookkeeping, never a verdict: `removeTestSandboxDir` retries (`rmSync` `maxRetries` / `retryDelay`, which re-tries
 * `EBUSY` / `ENOTEMPTY` / `EPERM` / `EMFILE` / `ENFILE`), and on a final failure logs ONE
 * `SANDBOX_CLEANUP_DEFERRED dir=<path> code=<errno>` line on stderr and leaves the dir behind. The leaked writer is
 * killed by the fleet orphan reaper (`scripts/lib/pool-orphan-reaper.mts`, which targets `kf-*` command lines and
 * removes stale `/tmp/kf-*` dirs). It never throws, so no test verdict, count, or exit code depends on it.
 */
import { rmSync } from 'node:fs'

/** Re-tries a racing writer gets before the dir is deferred (linear backoff: ~1.5s worst case). */
const SANDBOX_RM_MAX_RETRIES = 5 // kovo-cap: physical:SANDBOX_RM_RETRY_BUDGET (bounded wait per dir, then deferred)
const SANDBOX_RM_RETRY_DELAY_MS = 100

/** Remove `dir` recursively; on persistent failure log `SANDBOX_CLEANUP_DEFERRED` once and return, never throw. */
export function removeTestSandboxDir(dir: string): void {
  try {
    rmSync(dir, {
      recursive: true,
      force: true,
      maxRetries: SANDBOX_RM_MAX_RETRIES,
      retryDelay: SANDBOX_RM_RETRY_DELAY_MS,
    })
  } catch (err) {
    const code = String((err as NodeJS.ErrnoException).code ?? (err as Error).name ?? 'UNKNOWN')
    process.stderr.write(`SANDBOX_CLEANUP_DEFERRED dir=${dir} code=${code}\n`)
  }
}
