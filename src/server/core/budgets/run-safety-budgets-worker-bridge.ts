/**
 * Worker bridge one-shot staging (`worker/bridge.ts` `stageFile`) physical ceilings.
 *
 * Single source of truth, in ONE unit (UTF-8 bytes). The host `jobSchema` rejects any `files[].content` over
 * `maxStagedFileBytes` before a container is touched, so the bridge never fails a host-accepted job. The worker image
 * is built from `worker/` alone and cannot import this module at runtime: `worker/bridge.ts` exports a byte-identical
 * `BRIDGE_WORKER_LIMITS` mirror that `tests/worker-bridge-staged-file-limit-unit-parity.test.ts` locks to this table.
 */
// kovo-cap: physical:WORKER_BRIDGE_BUDGETS (per staged input file; over-cap jobs fail closed at host validation)
export const WORKER_BRIDGE_BUDGETS = Object.freeze({
  maxStagedFileBytes: 2 * 1024 * 1024,
} as const)
