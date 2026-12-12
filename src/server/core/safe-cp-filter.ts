/**
 * Shared `fs.cpSync` filter for every repository-tree copy. Node's recursive `cpSync` has no branch for special
 * entries (Unix domain sockets, FIFOs, block/character devices) and dies with `ERR_INTERNAL_ASSERTION:
 * Unreachable code` on the first one it meets — e.g. a dev server's `oob.sock` left in a checkout. Repository
 * copies only ever need regular files, directories, and symlinks, so special entries are skipped here, before
 * `cpSync` dispatches on the entry type.
 */
import { lstatSync } from 'node:fs'

/**
 * `true` only for regular files, directories, and symlinks (each caller decides separately whether symlinks are
 * copied verbatim, dereferenced, or refused). Sockets, FIFOs, and device nodes return `false`, as does an entry
 * that vanished between `readdir` and this check (`ENOENT`). Any other `lstat` failure is rethrown so the copy
 * fails with its real cause instead of silently dropping an entry.
 */
export function isCopyableFsEntry(srcPath: string): boolean {
  let st
  try {
    st = lstatSync(srcPath)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw err
  }
  return st.isFile() || st.isDirectory() || st.isSymbolicLink()
}

/**
 * A `cpSync` `filter` that skips special entries, then defers to `inner` (when given) so a caller's existing
 * exclusions keep running unchanged on every copyable entry.
 */
export function composeSafeCpFilter(
  inner?: (src: string, dest: string) => boolean,
): (src: string, dest: string) => boolean {
  return (src, dest) => isCopyableFsEntry(src) && (inner === undefined || inner(src, dest))
}
