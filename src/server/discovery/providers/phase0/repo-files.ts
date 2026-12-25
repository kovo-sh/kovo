import {
  closeSync,
  constants as fsConstants,
  lstatSync,
  openSync,
  readFileSync,
} from 'node:fs'
import {
  listMountedRepos,
  type StaticWorkspaceSnapshot,
} from '../../../static-workspace-snapshot.ts'

const NO_FOLLOW = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0

/**
 * Read a repo file only when it is a regular file that is not a symlink. `O_NOFOLLOW` closes the
 * lstat/read race, so a manifest-shaped link to /etc/passwd is never dereferenced.
 */
export function readRepoRegularFile(path: string, maxBytes: number): string | null {
  let fd: number | undefined
  try {
    const st = lstatSync(path)
    if (!st.isFile() || st.size > maxBytes) return null
    fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW)
    return readFileSync(fd, 'utf8')
  } catch {
    return null
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {
        /* already closed */
      }
    }
  }
}

/** Mounted repos as `owner/repo` (snapshot list when present, else the repos-dir listing without the `/repos/` mount root). */
export function phase0MountedRepos(
  reposDir: string | undefined,
  snapshot: StaticWorkspaceSnapshot | undefined,
): readonly string[] {
  return (
    snapshot?.mountedRepos ??
    (reposDir ? listMountedRepos(reposDir).map(mounted => mounted.replace(/^\/repos\//, '')) : [])
  ) // `owner/repo`
}
