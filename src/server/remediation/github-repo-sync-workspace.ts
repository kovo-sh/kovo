/**
 * Clone-only `syncGithubRepos` entry point, split from `github-repo-sync.ts`.
 */
import type { GithubSyncOptions, SyncedGithubRepo } from './github-repo-sync-types.ts'
import { cloneGithubRepos } from './github-repo-sync-clone.ts'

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
