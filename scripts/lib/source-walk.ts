/**
 * Shared recursive file walker for static-check scripts (BL07-11).
 *
 * One traversal policy for every caller, so walkers can no longer drift apart on extensions, symlinks,
 * or error handling:
 *   - Only regular files whose name ends with one of `exts` are returned (absolute paths, sorted).
 *   - Symlinks (to files or directories) are never followed or returned: no cycles, no out-of-tree reads.
 *   - Any readdir error (missing root, unreadable subdirectory) throws, so a check that cannot see its
 *     tree fails instead of passing on a partial scan. Callers that tolerate an absent optional root
 *     check `ENOENT` on the thrown error themselves.
 */
import { join } from 'node:path'
import { listRepoTree } from './fast-test-repo-snapshot.mts'

export interface WalkFilesOptions {
  /** File-name suffixes to keep (e.g. `['.md']`, `['.ts', '.mts']`). */
  readonly exts: readonly string[]
}

/** Every regular file under `dir` (recursive) whose name ends with one of `opts.exts`, sorted. Throws on readdir errors. */
export function walkFiles(dir: string, opts: WalkFilesOptions): string[] {
  const out: string[] = []
  const visit = (current: string): void => {
    for (const entry of listRepoTree(current)) {
      const path = join(current, entry.name)
      if (entry.kind === 'directory') visit(path)
      else if (entry.kind === 'file' && opts.exts.some(ext => entry.name.endsWith(ext)))
        out.push(path)
    }
  }
  visit(dir)
  return out.sort()
}
