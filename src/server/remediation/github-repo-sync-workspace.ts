/**
 * Repo workspace lifecycle manager and the clone-only `syncGithubRepos` entry point, split from
 * `github-repo-sync.ts`.
 */
import {
  DEFAULT_CLONE_DEPTH,
  DEFAULT_MAX_PROJECT_DISK_BYTES,
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_DISK_BYTES,
  DEFAULT_MAX_REPO_FILES,
  type GithubSyncOptions,
  type OrphanCleanupResult,
  type ProjectMountedRepo,
  type RepoWorkspaceManagerOptions,
  type SyncedGithubRepo,
  type UnlinkMountedRepoOptions,
  type UnlinkMountedRepoResult,
} from './github-repo-sync-types.ts'
import { parseRepoFullName, withRepoOperationLock } from './github-repo-sync-helpers.ts'
import {
  cleanupOrphanedRepoDirs,
  listProjectMountedRepos,
  measureProjectDiskBytes,
  projectReposDir,
  unlinkProjectMountedRepoUnlocked,
} from './github-repo-sync-api.ts'
import { cloneGithubRepos } from './github-repo-sync-clone.ts'

/**
 * Coordinates repository workspace lifecycle under `repos/<projectId>/<owner>/<repo>`:
 * per-repo operation locks, orphan `.tmp-*`/`.old-*` GC, shallow hardened clones,
 * and per-repo / per-project disk quotas.
 */
export class RepoWorkspaceManager {
  readonly maxRepoDiskBytes: number
  readonly maxProjectDiskBytes: number
  readonly maxRepoFiles: number
  readonly maxRepoDepth: number
  readonly shallowDepth: number

  constructor(options: RepoWorkspaceManagerOptions = {}) {
    this.maxRepoDiskBytes = options.maxRepoDiskBytes ?? DEFAULT_MAX_REPO_DISK_BYTES
    this.maxProjectDiskBytes = options.maxProjectDiskBytes ?? DEFAULT_MAX_PROJECT_DISK_BYTES
    this.maxRepoFiles = options.maxRepoFiles ?? DEFAULT_MAX_REPO_FILES
    this.maxRepoDepth = options.maxRepoDepth ?? DEFAULT_MAX_REPO_DEPTH
    this.shallowDepth = Math.max(
      1,
      Math.min(Math.floor(options.shallowDepth ?? DEFAULT_CLONE_DEPTH), 100),
    )
  }

  async withLock<T>(
    dataDir: string,
    projectId: string,
    repoSlug: string,
    fn: () => Promise<T> | T,
    signal?: AbortSignal,
  ): Promise<T> {
    return await withRepoOperationLock(projectReposDir(dataDir, projectId), repoSlug, fn, {
      signal,
    })
  }

  /**
   * @deprecated No-op: live Docker workers always mount immutable per-run snapshots via
   * `prepareReposMount`, so re-syncing or unlinking a repo never corrupts live worker mounts.
   */
  async assertNoActiveRuns(
    _projectId: string,
    _action: 're-sync' | 'unlink',
    _repoSlug: string,
  ): Promise<void> {
    // Intentionally a no-op: per-run immutable repo snapshots decouple host checkout mutations from live runs.
  }

  cleanupOrphans(dataDir: string, projectId: string): OrphanCleanupResult {
    return cleanupOrphanedRepoDirs(projectReposDir(dataDir, projectId))
  }

  listRepos(dataDir: string, projectId: string): ProjectMountedRepo[] {
    return listProjectMountedRepos(dataDir, projectId)
  }

  async measureProjectBytes(dataDir: string, projectId: string): Promise<number> {
    return await measureProjectDiskBytes(projectReposDir(dataDir, projectId), {
      maxDepth: this.maxRepoDepth,
      maxFiles: Math.max(DEFAULT_MAX_PROJECT_FILES, this.maxRepoFiles),
    })
  }

  async syncRepos(
    dataDir: string,
    projectId: string,
    repoFullNames: readonly string[],
    signal?: AbortSignal,
    options: GithubSyncOptions = {},
  ): Promise<SyncedGithubRepo[]> {
    const cloneDir = projectReposDir(dataDir, projectId)
    return await cloneGithubRepos(repoFullNames, cloneDir, signal, {
      dataDir,
      historyDepth: this.shallowDepth,
      maxRepoDiskBytes: this.maxRepoDiskBytes,
      maxProjectDiskBytes: this.maxProjectDiskBytes,
      maxRepoFiles: this.maxRepoFiles,
      maxRepoDepth: this.maxRepoDepth,
      ...options,
    })
  }

  async unlinkRepo(
    dataDir: string,
    projectId: string,
    repoSlug: string,
    options: UnlinkMountedRepoOptions & { signal?: AbortSignal } = {},
  ): Promise<UnlinkMountedRepoResult> {
    const { fullName } = parseRepoFullName(repoSlug)
    return await this.withLock(
      dataDir,
      projectId,
      fullName,
      () => unlinkProjectMountedRepoUnlocked(dataDir, projectId, fullName, options),
      options.signal,
    )
  }
}

/**
 * Sync GitHub repositories as hardened shallow clones under `options.cloneDir`. Fails closed when no
 * `cloneDir` is supplied: there is no partial REST-API sampling fallback.
 */
export async function syncGithubRepos(
  repoFullNames: readonly string[],
  signal?: AbortSignal,
  options: GithubSyncOptions = {},
): Promise<SyncedGithubRepo[]> {
  if (!options.cloneDir) {
    throw new Error(
      'syncGithubRepos requires options.cloneDir: repositories are always synced as full clones.',
    )
  }
  return await cloneGithubRepos(repoFullNames, options.cloneDir, signal, options)
}
