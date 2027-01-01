/**
 * The run's white-box source root under a project repos mount (`<reposDir>/<owner>/<repo>`): the single mounted repo
 * directly, else the multi-repo parent itself; `null` when nothing is mounted. The ONE resolution shared by the agentic
 * seam (`resolveV9RepoDir`) and the Verify-Fix replay retest, so host source witnesses attest over the same checkout.
 *
 * The multi-repo parent is itself no git checkout: every source path under it starts with `<owner>/<repo>/`, and the
 * Tier 2 intake pin (`intake-pin.ts`) seals each repo's working tree as regular files under that same prefix.
 */
import { join } from 'node:path'
import { mountedRepoReaderPort } from '../ports/storage-boundary-ports.ts'

const MOUNT_PREFIX = '/repos/'

export function resolveWhiteBoxRepoRoot(reposDir: string): string | null {
  const [only, ...rest] = mountedRepoReaderPort().listMountedRepos(reposDir)
  if (only === undefined) return null
  if (rest.length > 0) return reposDir
  return join(reposDir, only.startsWith(MOUNT_PREFIX) ? only.slice(MOUNT_PREFIX.length) : only)
}
