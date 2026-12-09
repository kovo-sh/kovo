/**
 * Read-only run-file inspection (`app/rpc/run-fs-jail.ts`: `listRunFiles` / `readRunFileSlice`) physical ceilings.
 *
 * Single source of truth for the operator scratch / artifact viewer. Never silent:
 *   - a slice past `maxSliceBytes` is clamped and the reply carries `nextOffset` + `totalBytes` (pagination, no drop);
 *   - a directory page past `maxListPageEntries` carries `nextOffset` + `totalEntries`;
 *   - a file larger than `maxScrubFileBytes` fails closed (`RUN_FS_FILE_TOO_LARGE`, counted as
 *     `rpc.run_fs.oversize_rejected`): the whole file is scrubbed BEFORE slicing so no secret can straddle a page
 *     boundary, and an unscrubbable file is never served raw.
 */

export const RUN_FS_BUDGETS = Object.freeze({
  // kovo-cap: physical:RUN_FS_SLICE_BYTES — default byte window per slice reply (operator viewer page).
  defaultSliceBytes: 64 * 1024,
  // kovo-cap: physical:RUN_FS_SLICE_BYTES — hard per-reply byte ceiling (RPC payload / render bound).
  maxSliceBytes: 1024 * 1024,
  // kovo-cap: physical:RUN_FS_SCRUB_OOM_GUARD — whole-file scrub ceiling (file is read + redacted in memory).
  maxScrubFileBytes: 32 * 1024 * 1024,
  // kovo-cap: physical:RUN_FS_LIST_PAGE — directory entries per listing page (lstat work + payload bound).
  defaultListPageEntries: 500,
  // kovo-cap: physical:RUN_FS_LIST_PAGE — hard per-page entry ceiling.
  maxListPageEntries: 2_000,
} as const)

/** Clamp a requested slice window to the registered ceiling (non-finite / non-positive → default). */
export function resolveRunFsSliceBytes(requested: number | undefined): number {
  if (requested === undefined || !Number.isFinite(requested) || requested <= 0) {
    return RUN_FS_BUDGETS.defaultSliceBytes
  }
  return Math.min(RUN_FS_BUDGETS.maxSliceBytes, Math.max(1, Math.trunc(requested)))
}

/** Clamp a requested listing page size to the registered ceiling (non-finite / non-positive → default). */
export function resolveRunFsListPageEntries(requested: number | undefined): number {
  if (requested === undefined || !Number.isFinite(requested) || requested <= 0) {
    return RUN_FS_BUDGETS.defaultListPageEntries
  }
  return Math.min(RUN_FS_BUDGETS.maxListPageEntries, Math.max(1, Math.trunc(requested)))
}
