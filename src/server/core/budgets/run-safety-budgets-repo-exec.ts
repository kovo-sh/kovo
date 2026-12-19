/**
 * `kovo.repoExec` (remediation patched-repo test execution) physical ceilings.
 *
 * Every container `execInPatchedRepo` starts (Tier-1 offline run, Tier-2 Phase-1 lockfile-only dependency install,
 * Tier-2 Phase-2 offline rebuild + test) is bounded by these host-side OOM/DoS guards. Output past the inline budget
 * is never dropped silently: the result carries `outputTruncated` plus the total byte count, and the tail is kept.
 */

/** Wall-clock ceiling for one container (install or test). Expiry kills the container and reports exit `null`. */
const REPO_EXEC_CONTAINER_TIMEOUT_MS = 600_000
/** Writable `/tmp` tmpfs inside every repo-exec container. */
const REPO_EXEC_TMPFS_BYTES = 512 * 1024 * 1024
/** Container memory (and memory+swap) ceiling. */
const REPO_EXEC_MEMORY_BYTES = 2 * 1024 * 1024 * 1024
/** Inline stdout / stderr bytes retained per stream (tail kept; `outputTruncated` + totals reported past it). */
const REPO_EXEC_INLINE_OUTPUT_BYTES = 64 * 1024

/** Process-table ceiling (fork-bomb guard). Physical process count, not a work-item cap. */
// kovo-cap: physical:REPO_EXEC_BUDGETS (pids cgroup ceiling)
const REPO_EXEC_PIDS_CEILING = 512

export const REPO_EXEC_BUDGETS = Object.freeze({
  containerTimeoutMs: REPO_EXEC_CONTAINER_TIMEOUT_MS,
  tmpfsBytes: REPO_EXEC_TMPFS_BYTES,
  memoryBytes: REPO_EXEC_MEMORY_BYTES,
  pidsLimit: REPO_EXEC_PIDS_CEILING,
  inlineOutputBytes: REPO_EXEC_INLINE_OUTPUT_BYTES,
})
