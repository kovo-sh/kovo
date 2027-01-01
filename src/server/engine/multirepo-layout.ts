import { resolveWhiteBoxRepoRoot } from '../core/fs/white-box-repo-root.ts'
import { projectReposDir } from '../remediation/github-connector.ts'
import type { Store } from '../store.ts'

/** The run's white-box checkout: a failed read never reads as "no repo mounted" (a black-box run). */
export type V9RepoDirReading =
  /** The single mounted repo directly, else the multi-repo `<owner>/<repo>` parent. */
  | { readonly kind: 'mounted'; readonly dir: string }
  | { readonly kind: 'none_mounted' }
  | { readonly kind: 'unreadable'; readonly errorName: string }

export function resolveV9RepoDir(storage: Store, projectId: string): V9RepoDirReading {
  try {
    const dir = resolveWhiteBoxRepoRoot(projectReposDir(storage.directory, projectId))
    return dir === null ? { kind: 'none_mounted' } : { kind: 'mounted', dir }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code
    return { kind: 'unreadable', errorName: code ?? (err instanceof Error ? err.name : typeof err) }
  }
}
