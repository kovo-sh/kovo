/**
 * Host port for the `github-repo-sync.ts` split: the facade keeps the ratcheted repo-content policy
 * (spec windows, environment reads) and binds it here at load,
 * so the clone/sync stage modules reach it without importing the facade (no runtime cycle).
 */
import type { SyncedRepoFile, SyncedRepoSpec } from './github-repo-sync-types.ts'

export interface GithubRepoSyncHostPort {
  isTestRuntime(): boolean
  parsePositiveEnvBytes(name: string): number | undefined
  /** The `PATH` / `HOME` pair every hardened git child process inherits. */
  gitProcessEnv(): Pick<NodeJS.ProcessEnv, 'PATH' | 'HOME'>
  /** Caller-injected `fetch`, else the global one (the raw-dialer fallback stays in the allowlisted facade). */
  resolveFetch(fetchImpl: typeof fetch | undefined): typeof fetch
  /** Stored name of the spec at `path`; imported and unreadable files must agree on it. */
  repoSpecName(fullName: string, path: string): string
  buildClonedRepoSpecs(fullName: string, schemaFiles: readonly SyncedRepoFile[]): SyncedRepoSpec[]
  skippedDirNames: ReadonlySet<string>
}

let boundHostPort: GithubRepoSyncHostPort | null = null

export function bindGithubRepoSyncHostPort(port: GithubRepoSyncHostPort): void {
  boundHostPort = port
}

export function githubRepoSyncHost(): GithubRepoSyncHostPort {
  if (!boundHostPort) {
    throw new Error(
      'github-repo-sync host port is unbound: import src/server/remediation/github-repo-sync.ts first.',
    )
  }
  return boundHostPort
}
