import type { MeasureDirectoryOptions, SyncedRepoFile, SyncedRepoSpec } from './github-repo-sync-types.ts'
import { measureDirectoryUsage } from './github-repo-sync-api.ts'
import { bindGithubRepoSyncHostPort } from './github-repo-sync-host.ts'

export {
  DEFAULT_CLONE_DEPTH,
  DEFAULT_MAX_PROJECT_DISK_BYTES,
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_DISK_BYTES,
  DEFAULT_MAX_REPO_FILES,
  RepoDepthLimitExceededError,
  RepoDiskQuotaExceededError,
  RepoFileLimitExceededError,
  RepoWorkspaceBusyError,
} from './github-repo-sync-types.ts'
export type {
  DirectoryMeasurement,
  GithubSyncOptions,
  MeasureDirectoryOptions,
  OrphanCleanupResult,
  ProjectMountedRepo,
  SyncedGithubRepo,
  SyncedRepoFile,
  SyncedRepoSpec,
  UnlinkMountedRepoOptions,
  UnlinkMountedRepoResult,
} from './github-repo-sync-types.ts'
export {
  buildHardenedGitCloneArgs,
  verifyAndStripRepoSymlinks,
} from './github-repo-sync-git.ts'
export {
  isRepoOperationLocked,
  withRepoOperationLock,
} from './github-repo-sync-helpers.ts'
export {
  cleanupOrphanedRepoDirs,
  listMountedRepos,
  listProjectMountedRepos,
  measureDirectoryUsage,
  measureProjectDiskBytes,
  projectReposDir,
  unlinkProjectMountedRepo,
  unlinkProjectMountedRepoLocked,
} from './github-repo-sync-api.ts'
export { cloneGithubRepos } from './github-repo-sync-clone.ts'
export { syncGithubRepos } from './github-repo-sync-workspace.ts'

function isTestRuntime(): boolean {
  if (typeof process === 'undefined') return false
  return Boolean(process.env.NODE_TEST_CONTEXT)
    || process.env.NODE_ENV === 'test'
    || (Array.isArray(process.execArgv) && process.execArgv.includes('--test'))
}

function parsePositiveEnvBytes(name: string): number | undefined {
  if (typeof process === 'undefined' || !process.env) return undefined
  const raw = process.env[name]?.trim()
  if (!raw) return undefined
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.floor(parsed)
}

/**
 * Asynchronously measure directory disk usage in bytes, failing closed on over-depth
 * directories (`> 32` by default) and file/inode caps.
 */
export async function measureDirectoryBytes(
  dirPath: string,
  options: MeasureDirectoryOptions = {},
): Promise<number> {
  const usage = await measureDirectoryUsage(dirPath, options)
  return usage.bytes
}

/** Generated / dependency / VCS directory basenames the cloned-tree walk never descends into. */
const SKIPPED_DIR_TABLE: Readonly<Record<string, true>> = {
  '.git': true,
  node_modules: true,
  dist: true,
  build: true,
  '.next': true,
  '.nuxt': true,
  '.vercel': true,
  coverage: true,
  vendor: true,
  __pycache__: true,
  '.venv': true,
  target: true,
}
const skippedDirNames: ReadonlySet<string> = new Set(Object.keys(SKIPPED_DIR_TABLE))

function repoSpecName(fullName: string, path: string): string {
  return `${fullName}:${path}`.slice(0, 160)
}

/** One importable spec per API schema document found in the cloned tree. */
function buildClonedRepoSpecs(fullName: string, schemaFiles: readonly SyncedRepoFile[]): SyncedRepoSpec[] {
  return schemaFiles.map(file => ({
    name: repoSpecName(fullName, file.path),
    kind: file.category,
    content: file.content.slice(0, 512 * 1024),
  }))
}

bindGithubRepoSyncHostPort({
  isTestRuntime,
  parsePositiveEnvBytes,
  gitProcessEnv: () => ({ PATH: process.env.PATH, HOME: process.env.HOME }),
  resolveFetch: fetchImpl => fetchImpl ?? fetch,
  repoSpecName,
  buildClonedRepoSpecs,
  skippedDirNames,
})
