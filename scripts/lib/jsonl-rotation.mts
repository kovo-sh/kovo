/**
 * jsonl-rotation: the ONE size-triggered rotation of an append-only JSONL telemetry ledger (kovo-housekeeping.mts
 * `--apply`) and the archive naming its readers follow (merge-queue-silent-failures.mts `readDispatchRejections`).
 *
 * Rotation is rename-only, never copy + truncate: `<file>.<keep-1>` -> `<file>.<keep>` ... `<file>` -> `<file>.1`.
 * Every writer appends through `appendFileSync`, which opens the path per line, so a line is written whole either into
 * the inode that became `<file>.1` or into the fresh `<file>` the next append creates: zero torn or lost lines.
 */
import { renameSync, statSync } from 'node:fs'

/** `<file>.<n>`: the n-th newest rotated archive (n >= 1). */
export function jsonlArchivePath(file: string, n: number): string {
  return `${file}.${n}`
}

export type JsonlRotation =
  | { readonly kind: 'missing'; readonly file: string }
  | { readonly kind: 'under-threshold'; readonly file: string; readonly bytes: number }
  | { readonly kind: 'due'; readonly file: string; readonly bytes: number }
  | { readonly kind: 'rotated'; readonly file: string; readonly bytes: number }

const sizeOf = (file: string): number | null => {
  try {
    return statSync(file).size
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/**
 * Rotate `file` when it is larger than `maxBytes`, keeping `keep` archives (the oldest is overwritten by the rename).
 * `apply: false` only reports `due`. A failed rename throws (the caller surfaces it; nothing is half-rotated beyond
 * an archive shift, which loses no line).
 */
export function rotateJsonl(
  file: string,
  o: { readonly maxBytes: number; readonly keep: number; readonly apply: boolean },
): JsonlRotation {
  const bytes = sizeOf(file)
  if (bytes === null) return { kind: 'missing', file }
  if (bytes <= o.maxBytes) return { kind: 'under-threshold', file, bytes }
  if (!o.apply) return { kind: 'due', file, bytes }
  for (let n = o.keep - 1; n >= 1; n--) {
    const from = jsonlArchivePath(file, n)
    if (sizeOf(from) !== null) renameSync(from, jsonlArchivePath(file, n + 1))
  }
  renameSync(file, jsonlArchivePath(file, 1))
  return { kind: 'rotated', file, bytes }
}
