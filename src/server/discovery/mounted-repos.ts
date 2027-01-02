/** The mounted repositories of a project's repos folder: the one `<owner>/<repo>` listing every layer above reads. */
import { lstatSync, readdirSync, type Dirent } from 'node:fs'
import { join } from 'node:path'

/** A real (non-symlink), non-hidden directory whose name can be one mount path segment. */
function isMountSegment(entry: Dirent): boolean {
  if (entry.name.startsWith('.') || !entry.isDirectory() || entry.isSymbolicLink()) return false
  // @syntactic-regex: wire-grammar POSIX portable filename character set
  return /^[a-zA-Z0-9_.-]{1,128}$/.test(entry.name)
}

/** A folder's entries; none when it does not exist. */
function entriesIfPresent(dir: string): Dirent[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw error
  }
}

/**
 * Mounted repos under the project repos root as `/repos/<owner>/<repo>` (two safe, non-hidden,
 * non-symlink directory levels), sorted. Shared by repo sync (remediation) and Phase-0 discovery.
 * Empty only when nothing is there: a folder that cannot be read throws its file-system error.
 */
export function listMountedRepos(reposDir: string): string[] {
  // @syntactic-regex: rfc RFC 4180 §2 — comma, CR and LF delimit a `--mount` option list; NUL ends a path
  if (!reposDir || /[\0,\r\n]/.test(reposDir)) return []
  if (!lstatSync(reposDir, { throwIfNoEntry: false })?.isDirectory()) return []

  const mounted: string[] = []
  for (const ownerEntry of entriesIfPresent(reposDir)) {
    if (!isMountSegment(ownerEntry)) continue
    for (const repoEntry of entriesIfPresent(join(reposDir, ownerEntry.name)))
      if (isMountSegment(repoEntry)) mounted.push(`/repos/${ownerEntry.name}/${repoEntry.name}`)
  }
  return mounted.sort()
}
