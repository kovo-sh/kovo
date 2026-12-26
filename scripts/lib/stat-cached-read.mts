/**
 * Re-read a state file only when it changed. Every waiting dispatcher polls the same few files (the merge-train queue is
 * several MB), so an idle poll must cost one `stat`, not a parse.
 *
 * Writers replace these files by rename or append to them, so `dev:ino:size:mtimeNs:ctimeNs` moves with every write.
 * The signature is taken BEFORE the read: a write that lands during the read is seen by the next call. The value is
 * shared between calls: callers must never mutate it. A read that throws is never remembered.
 */
import { statSync } from 'node:fs'

/** The file's change signature; null when it is absent. Any other stat fault throws (as the read itself would). */
export function fileSignature(path: string): string | null {
  try {
    const s = statSync(path, { bigint: true })
    return `${s.dev}:${s.ino}:${s.size}:${s.mtimeNs}:${s.ctimeNs}`
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    throw err
  }
}

/** `read(path)`, repeated only when the file's signature moved. Holds the last `(path, value)` only. */
export function statCached<T>(read: (path: string) => T): (path: string) => T {
  let last: { readonly path: string; readonly sig: string | null; readonly value: T } | null = null
  return path => {
    const sig = fileSignature(path)
    if (last === null || last.path !== path || last.sig !== sig)
      last = { path, sig, value: read(path) }
    return last.value
  }
}
