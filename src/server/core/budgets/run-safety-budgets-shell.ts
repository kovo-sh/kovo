/**
 * Native worker shell (`WorkerSession.shellExec` → session `shell_exec` → `worker/shell-exec.ts`) physical ceilings.
 *
 * Single source of truth. The host clamps every request against these and always sends explicit `timeoutMs` /
 * `maxInlineBytes`, so the worker never runs on its own defaults. The worker image is built from `worker/` alone and
 * cannot import this module at runtime: `worker/shell-exec.ts` exports a byte-identical `SHELL_EXEC_WORKER_LIMITS`
 * mirror that `tests/worker-shell-cli.test.ts` locks to this table (any drift fails the gate).
 *
 * Never silent: output past the inline budget spills to `<scratch>/outputs/turn-<seq>.txt` and the reply carries
 * `truncated` + `totalBytes` + head/tail + `outputPath`; a spill that hits the disk ceiling reports `spillTruncated`.
 * The runtime sandbox port counts both (`sandbox.shell_exec.spilled` / `sandbox.shell_exec.spill_truncated`).
 */

/** Inline combined stdout+stderr budget before the write-time disk spill engages. */
// kovo-cap: physical:SHELL_EXEC_BUDGETS (inline reply size; spill keeps the full output + reports totalBytes)
export const DEFAULT_SHELL_INLINE_BYTES = 16_384
export const MIN_SHELL_INLINE_BYTES = 1_024
/** Stays well below the bridge NDJSON IPC spill threshold so typical replies remain single-line. */
export const MAX_SHELL_INLINE_BYTES = 32_768
/** Worker tmpfs ceiling per spill file; hitting it is reported as `spillTruncated` (never silent). */
export const MAX_SHELL_SPILL_BYTES = 64 * 1024 * 1024
export const DEFAULT_SHELL_TIMEOUT_MS = 60_000
export const MIN_SHELL_TIMEOUT_MS = 1_000
export const MAX_SHELL_TIMEOUT_MS = 120_000
/**
 * Longest host-served wait one shell call may carry unbilled. Not a budget: the run deadline and abort signal bound the
 * wait, and this only keeps the RPC timer (timeout + wait + grace) inside Node's signed 32-bit `setTimeout` range.
 */
// kovo-cap: physical:NODE_TIMER_MAX_DELAY
export const MAX_SHELL_HOST_WAIT_MS = 2 ** 31 - 1 - 600_000
/** Command text ceiling (fails closed with an error; never sliced). */
export const MAX_SHELL_COMMAND_BYTES = 256 * 1024
/** Per-env-override value ceiling (fails closed with an error). */
export const MAX_SHELL_ENV_VALUE_BYTES = 4_096
/** Host RPC deadline slack past the worker-side kill deadline (process-group reap + reply serialization). */
export const SHELL_EXEC_RPC_GRACE_MS = 15_000

/** The worker-enforced subset, compared field-for-field against `worker/shell-exec.ts` `SHELL_EXEC_WORKER_LIMITS`. */
export const SHELL_EXEC_BUDGETS = Object.freeze({
  defaultInlineBytes: DEFAULT_SHELL_INLINE_BYTES,
  minInlineBytes: MIN_SHELL_INLINE_BYTES,
  maxInlineBytes: MAX_SHELL_INLINE_BYTES,
  maxSpillBytes: MAX_SHELL_SPILL_BYTES,
  defaultTimeoutMs: DEFAULT_SHELL_TIMEOUT_MS,
  minTimeoutMs: MIN_SHELL_TIMEOUT_MS,
  maxTimeoutMs: MAX_SHELL_TIMEOUT_MS,
  maxCommandBytes: MAX_SHELL_COMMAND_BYTES,
  maxEnvValueBytes: MAX_SHELL_ENV_VALUE_BYTES,
} as const)
