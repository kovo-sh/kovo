/**
 * Single authoritative "re-sync one linked repo into a project" primitive (shallow `historyDepth: 1`
 * clone via `syncGithubRepos` + repo-derived spec upsert + stale-spec purge + `repo.resynced` event).
 *
 * Shared by the manual per-repo Re-sync RPC (`app/rpc/sources.ts`) and the automatic scan-start sync
 * (`./scan-start-repo-sync.ts`) so the clone / spec-invalidation logic never forks into two paths. The bulk
 * Discover & sync RPC (`app/rpc/github.ts`) clones as one batch and shares `replaceRepoDerivedSpecs`.
 */
import { assertNever } from '../../shared/run-status.ts'
import type { StorePart } from '../store.ts'
import { projectReposDir, syncGithubRepos } from './github-repo-sync.ts'
import type { GithubSyncOptions, SyncedGithubRepo } from './github-repo-sync.ts'

export type ProjectRepoResyncStore = StorePart<'directory' | 'event' | 'project' | 'projectsRepo' | 'upsertProjectSpecRaw'>

export interface ProjectRepoResyncOptions extends GithubSyncOptions {
  signal?: AbortSignal
  /**
   * HEAD SHA of the cached checkout before this sync. When set and `skipSpecsIfUnchanged` is true,
   * an unchanged HEAD skips repo-derived spec re-extraction (specs from that commit are already current).
   */
  previousCommitSha?: string | null
  skipSpecsIfUnchanged?: boolean
}

export interface ProjectRepoResyncResult {
  fullName: string
  defaultBranch: string
  commitSha: string | null
  filesCount: number
  specsImported: number
  /** True when HEAD was unchanged and spec re-extraction was skipped. */
  specsUnchanged: boolean
  warnings: string[]
}

/** `git rev-parse --short` lengths can differ between reads; treat a prefix match as the same commit. */
function sameCommitSha(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false
  const x = a.trim().toLowerCase()
  const y = b.trim().toLowerCase()
  if (x.length < 7 || y.length < 7) return x === y
  return x.startsWith(y) || y.startsWith(x)
}

/** Delete every `<fullName>:*` repo-derived spec of a project (unlink). Returns the removed count. */
export function purgeRepoDerivedSpecs(db: StorePart<'projectsRepo'>, projectId: string, fullName: string): number {
  return db.projectsRepo.purgeProjectSpecsByPrefix(projectId, `${fullName}:`)
}

function unreadableReasonText(reason: SyncedGithubRepo['unreadableSpecs'][number]['reason']): string {
  switch (reason) {
    case 'oversized': return 'is too large to read'
    case 'unparseable': return 'is not valid JSON or YAML'
    case 'read_failed': return 'could not be read'
    default: return assertNever(reason)
  }
}

/**
 * Make a project's `<fullName>:*` specs match a fresh checkout: upsert every spec found in it, then purge the ones
 * that no longer exist upstream. The upsert omits `origin`, so the operator's Target origin survives.
 * A stored spec whose file is present but unreadable is kept as is, with a warning.
 */
export function replaceRepoDerivedSpecs(
  db: StorePart<'projectsRepo' | 'upsertProjectSpecRaw'>,
  projectId: string,
  repo: Pick<SyncedGithubRepo, 'fullName' | 'specs' | 'unreadableSpecs'>,
): { specsImported: number; staleSpecsRemoved: number; keptSpecWarnings: string[] } {
  const presentNames = new Set<string>()
  for (const spec of repo.specs) {
    db.upsertProjectSpecRaw(projectId, { name: spec.name, kind: spec.kind, content: spec.content })
    presentNames.add(spec.name)
  }
  const storedNames = new Set(db.projectsRepo.listProjectSpecs(projectId).map(spec => spec.name))
  const keptSpecWarnings: string[] = []
  for (const { name, reason } of repo.unreadableSpecs) {
    if (presentNames.has(name) || !storedNames.has(name)) continue
    presentNames.add(name)
    keptSpecWarnings.push(`Kept stored spec ${name}: the file is still in the repo but ${unreadableReasonText(reason)}.`)
  }
  const staleSpecsRemoved = db.projectsRepo.purgeProjectSpecsByPrefix(projectId, `${repo.fullName}:`, presentNames)
  return { specsImported: repo.specs.length, staleSpecsRemoved, keptSpecWarnings }
}

export async function resyncProjectRepo(
  db: ProjectRepoResyncStore,
  projectId: string,
  repoSlug: string,
  options: ProjectRepoResyncOptions = {},
): Promise<ProjectRepoResyncResult> {
  db.project(projectId)
  const { signal, previousCommitSha, skipSpecsIfUnchanged, ...syncOptions } = options
  const synced = await syncGithubRepos([repoSlug], signal, {
    dataDir: db.directory,
    cloneDir: projectReposDir(db.directory, projectId),
    historyDepth: 1,
    ...syncOptions,
  })
  const repo = synced[0]
  if (!repo) {
    throw new Error(`Repository "${repoSlug}" could not be synced.`)
  }
  const specsUnchanged = Boolean(skipSpecsIfUnchanged) && sameCommitSha(previousCommitSha, repo.commitSha)
  const { specsImported, staleSpecsRemoved, keptSpecWarnings } = specsUnchanged
    ? { specsImported: 0, staleSpecsRemoved: 0, keptSpecWarnings: [] }
    : replaceRepoDerivedSpecs(db, projectId, repo)
  db.event(null, 'repo.resynced', `Re-synced repository ${repo.fullName}.`, {
    projectId,
    repoSlug: repo.fullName,
    commitSha: repo.commitSha ?? null,
    specsImported,
    staleSpecsRemoved,
    unreadableSpecsKept: keptSpecWarnings.length,
    specsUnchanged,
  })
  return {
    fullName: repo.fullName,
    defaultBranch: repo.defaultBranch,
    commitSha: repo.commitSha ?? null,
    filesCount: repo.files.length,
    specsImported,
    specsUnchanged,
    warnings: [...repo.warnings, ...keptSpecWarnings],
  }
}
