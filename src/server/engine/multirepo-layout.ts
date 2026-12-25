import { resolveWhiteBoxRepoRoot } from '../core/fs/white-box-repo-root.ts'
import { projectReposDir } from '../remediation/github-connector.ts'
import type { Store } from '../store.ts'

/** Resolve the run's white-box repo root: the single mounted repo directly, else the multi-repo `<owner>/<repo>` parent. */
export function resolveV9RepoDir(storage: Store, projectId: string): string | null {
  try {
    return resolveWhiteBoxRepoRoot(projectReposDir(storage.directory, projectId))
  } catch { return null }
}
