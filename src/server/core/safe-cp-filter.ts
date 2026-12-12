/**
 * Shared `fs.cpSync` filter for every repository-tree copy. Node's JS `cpSync` path (taken whenever a `filter` is
 * set) has no branch for special entries (Unix domain sockets, FIFOs, block/character devices) and dies with
 * `ERR_INTERNAL_ASSERTION: Unreachable code` on the first one it meets — e.g. a dev server's `oob.sock` left in a
 * checkout. Repository copies only ever need regular files, directories, and symlinks, so special entries are
 * skipped here, before `cpSync` dispatches on the entry type.
 */
import { lstatSync } from 'node:fs'
import { resolve } from 'node:path'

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
 * A `cpSync` `filter` for copying `srcRoot`: skips special entries below the root, then defers to `inner` (when
 * given) so a caller's existing exclusions keep running unchanged on every copyable entry. `cpSync` filters the
 * root first, and a `false` there turns the whole copy into a silent no-op, so the root itself is `lstat`ed
 * strictly: a missing root still throws `ENOENT`, and a special-file root throws instead of copying nothing.
 */
export function composeSafeCpFilter(
  srcRoot: string,
  inner?: (src: string, dest: string) => boolean,
): (src: string, dest: string) => boolean {
  const root = resolve(srcRoot)
  return (src, dest) => {
    if (resolve(src) === root) {
      const st = lstatSync(src)
      if (!st.isFile() && !st.isDirectory() && !st.isSymbolicLink()) {
        throw new Error(
          `Refusing to copy a special filesystem entry (socket, FIFO, or device): ${src}`,
        )
      }
    } else if (!isCopyableFsEntry(src)) {
      return false
    }
    return inner === undefined || inner(src, dest)
  }
}
