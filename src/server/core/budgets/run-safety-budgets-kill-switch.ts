/**
 * Kill-switch external-state poll ceiling (`src/server/kill-switch.ts`).
 *
 * `pollIntervalMs`: minimum wall-clock gap between two file/DB reads of the cross-process kill-switch state while the
 * in-memory switch is inactive. A trip written by another process is adopted at most this late; a forced sync
 * (`syncFromExternal(true)`) always reads. `KillSwitchOptions.pollIntervalMs` overrides it (tests only).
 */
// kovo-cap: physical:KILL_SWITCH_POLL_BUDGETS (ms between external kill-switch state reads)
export const KILL_SWITCH_POLL_BUDGETS = Object.freeze({
  pollIntervalMs: 25,
} as const)
