/**
 * Host port for the `github-repo-sync.ts` split: the facade keeps the ratcheted repo-content policy
 * (dependency parsing, spec windows, environment reads) and binds it here at load,
 * so the clone/sync stage modules reach it without importing the facade (no runtime cycle).
 */
import type { RepoDependency, SyncedRepoFile, SyncedRepoSpec } from './github-repo-sync-types.ts'

/** Inventory + schema inputs for the cloned-repo spec builder. */
export interface ClonedRepoSpecInput {
  fullName: string
  defaultBranch: string
  commitSha?: string
  mountPath: string
  treeCount: number
  topLevelDirs: readonly string[]
  topLevelFiles: readonly string[]
  manifestPaths: readonly string[]
  schemaFiles: readonly SyncedRepoFile[]
  dependencies: readonly RepoDependency[]
}

export interface GithubRepoSyncHostPort {
  isTestRuntime(): boolean
  parsePositiveEnvBytes(name: string): number | undefined
  /** The `PATH` / `HOME` pair every hardened git child process inherits. */
  gitProcessEnv(): Pick<NodeJS.ProcessEnv, 'PATH' | 'HOME'>
  /** Caller-injected `fetch`, else the global one (the raw-dialer fallback stays in the allowlisted facade). */
  resolveFetch(fetchImpl: typeof fetch | undefined): typeof fetch
  /** Dispatches a manifest/lockfile to the authoritative SCA parser; parser diagnostics land in `warnings`. */
  parseDependenciesFromFile(
    filePath: string,
    content: string,
    warnings?: string[],
  ): RepoDependency[]
  deduplicateDependencies(allDependencies: readonly RepoDependency[]): RepoDependency[]
  buildClonedRepoSpecs(input: ClonedRepoSpecInput): SyncedRepoSpec[]
  defaultMaxLockfileBytes: number
  skippedDirNames: ReadonlySet<string>
  /** Lowercased lockfile basenames with an SCA parser behind `parseDependenciesFromFile` (excludes `package.json`). */
  lockfileNames: ReadonlySet<string>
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
