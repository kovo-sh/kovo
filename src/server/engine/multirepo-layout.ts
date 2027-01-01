import { phase0MountedRepos } from '../discovery/providers/phase0/repo-files.ts'
import {
  resolveWhiteBoxRepoRoot,
  WHITE_BOX_REPO_UNREADABLE_EVENT,
} from '../core/fs/white-box-repo-root.ts'
import { projectReposDir } from '../remediation/github-connector.ts'
import type { Run, Store } from '../store.ts'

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

/** The source one session reads. A folder that cannot be read is an event of the run, which goes on without source. */
export function sessionSourceOf(
  storage: Store,
  run: Run,
): { readonly repoDir: string | null; readonly mountedRepos: readonly string[] } {
  const reading = resolveV9RepoDir(storage, run.projectId)
  if (reading.kind === 'unreadable')
    storage.event(
      run.id,
      WHITE_BOX_REPO_UNREADABLE_EVENT,
      `The mounted repository could not be read (${reading.errorName}); this run continues without white-box source.`,
      { errorName: reading.errorName },
    )
  if (reading.kind !== 'mounted') return { repoDir: null, mountedRepos: [] }
  const reposDir = projectReposDir(storage.directory, run.projectId)
  return { repoDir: reading.dir, mountedRepos: phase0MountedRepos(reposDir, undefined) }
}
