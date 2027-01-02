/** Public types, quota defaults and quota/busy error classes for GitHub repo sync (split from `github-repo-sync.ts`). */

/** An API schema the walk read whole; one over the size limit is an `UnreadableRepoFile` instead. */
export interface SyncedRepoFile {
  path: string
  category: 'openapi' | 'graphql'
  size: number
  content: string
}

export interface SyncedRepoSpec {
  name: string
  kind: 'openapi' | 'graphql'
  content: string
}

/** A schema candidate the walk saw in the checkout but could not read: present upstream, so never "deleted". */
export interface UnreadableRepoFile {
  path: string
  reason: 'oversized' | 'unparseable' | 'read_failed'
}

export interface UnreadableRepoSpec extends UnreadableRepoFile {
  /** The name this file's spec is stored under when it is readable. */
  name: string
}

/** One fully walked checkout. A sync that stops early throws, so it never yields a value specs could be purged against. */
export interface SyncedGithubRepo {
  fullName: string
  defaultBranch: string
  private: boolean
  description: string | null
  language: string | null
  treeCount: number
  files: SyncedRepoFile[]
  specs: SyncedRepoSpec[]
  /** With `specs`, every schema candidate in the checkout; a stored spec in neither list is gone upstream. */
  unreadableSpecs: UnreadableRepoSpec[]
  warnings: string[]
  mountPath?: string
  localPath?: string
  /** `null`: the repo has no commit yet. */
  commitSha: string | null
  topLevelDirs?: string[]
  /** Bounded git history depth retained in the checkout (agents run `git log` / `git diff` directly). */
  gitHistory?: {
    depth: number
    metadataPreserved: boolean
  }
}

export interface GithubSyncOptions {
  dataDir?: string
  patPath?: string
  apiBaseUrl?: string
  githubBaseUrl?: string
  gitBaseUrl?: string
  cloneDir?: string
  fetchImpl?: typeof fetch
  maxFileBytes?: number
  cloneTimeoutMs?: number
  /** Bounded clone history depth (default 1 for shallow clone). `.git` is preserved unless explicitly stripped. */
  historyDepth?: number
  /** Remove `.git` from the mounted checkout after the sync walk. */
  stripGitMetadata?: boolean
  /** Maximum on-disk size in bytes allowed for a single cloned repository (default 256 MiB). */
  maxRepoDiskBytes?: number
  /** Maximum combined on-disk size in bytes allowed across all mounted repos for one project (default 1 GiB). */
  maxProjectDiskBytes?: number
  /** Maximum file count (inode cap) allowed for a single cloned repository (default 50,000). */
  maxRepoFiles?: number
  /** Maximum directory nesting depth allowed inside a repository tree (default 32). */
  maxRepoDepth?: number
  /** Optional observability hook invoked after pre-checkout tree quota checks pass and immediately before `git checkout`. */
  onBeforeCheckout?: (info: {
    stagingDir: string
    blobBytes: number
    fileCount: number
    inodeCount: number
    maxDepth: number
  }) => void
  /** Explicitly allow or disallow `file://` git origins (disabled in production; allowed in test runtime unless false). */
  allowLocalFileProtocol?: boolean
  /** Whether to query GitHub `/repos/<owner>/<repo>` size metadata prior to cloning when using HTTP(S) origins. */
  preflightSizeCheck?: boolean
  /** Active-run guard invoked inside the per-repo lock before mutating or swapping checkouts. */
  assertNoActiveRuns?: (repoFullName: string) => void | Promise<void>
  /** When true on multi-repo batches, isolate individual repo failures instead of aborting remaining repos. */
  continueOnError?: boolean
  /** Optional callback invoked for each per-repo error when `continueOnError` is true. */
  onRepoError?: (repoFullName: string, error: Error) => void
}

export const DEFAULT_CLONE_DEPTH = 1
export const DEFAULT_MAX_REPO_DISK_BYTES = 1024 * 1024 * 1024
export const DEFAULT_MAX_PROJECT_DISK_BYTES = 1024 * 1024 * 1024
// kovo-cap: physical:REPO_FILE_COUNT_INODE_GUARD — regular-file quota bounds checkout inodes per repo.
export const DEFAULT_MAX_REPO_FILES = 50_000
// kovo-cap: physical:REPO_FILE_COUNT_INODE_GUARD — regular-file quota bounds mounted-repo inodes per project.
export const DEFAULT_MAX_PROJECT_FILES = 200_000
export const DEFAULT_MAX_REPO_DEPTH = 32

export class RepoWorkspaceBusyError extends Error {
  readonly code: 'REPO_ACTIVE_RUN_LOCKED' | 'REPO_SYNC_IN_PROGRESS'
  readonly status = 409
  readonly activeRunIds: string[]

  constructor(
    code: 'REPO_ACTIVE_RUN_LOCKED' | 'REPO_SYNC_IN_PROGRESS',
    message: string,
    activeRunIds: readonly string[] = [],
  ) {
    super(message)
    this.name = 'RepoWorkspaceBusyError'
    this.code = code
    this.activeRunIds = [...activeRunIds]
  }
}

/** A sync could neither put the new checkout in place nor the old one back: `backupDir` holds the last copy of the repo. */
export interface RepoRestoreFailed {
  readonly kind: 'restore_failed'
  readonly fullName: string
  readonly backupDir: string
  readonly cause: Error
}

/** What a person is told of it. */
export const repoRestoreError = ({ fullName, backupDir, cause }: RepoRestoreFailed): Error =>
  new Error(
    `The old checkout of "${fullName}" could not be put back. It is kept in "${backupDir}". ${cause.message}`,
    { cause },
  )

export class RepoDiskQuotaExceededError extends Error {
  readonly code = 'REPO_DISK_QUOTA_EXCEEDED'
  readonly status = 413
  readonly scope: 'repo' | 'project'
  readonly repoFullName: string
  readonly actualBytes: number
  readonly quotaBytes: number

  constructor(
    scope: 'repo' | 'project',
    repoFullName: string,
    actualBytes: number,
    quotaBytes: number,
  ) {
    const scopeLabel =
      scope === 'repo'
        ? `Repository "${repoFullName}"`
        : `Project repositories including "${repoFullName}"`
    super(
      `${scopeLabel} exceeded the ${scope} disk quota (${actualBytes} bytes > ${quotaBytes} bytes limit).`,
    )
    this.name = 'RepoDiskQuotaExceededError'
    this.scope = scope
    this.repoFullName = repoFullName
    this.actualBytes = actualBytes
    this.quotaBytes = quotaBytes
  }
}

export class RepoDepthLimitExceededError extends Error {
  readonly code = 'REPO_DEPTH_LIMIT_EXCEEDED'
  readonly status = 413
  readonly target: string
  readonly depth: number
  readonly maxDepth: number
  readonly offendingPath: string

  constructor(target: string, depth: number, maxDepth: number, offendingPath: string) {
    super(
      `Repository "${target}" exceeded the maximum directory depth (${depth} > ${maxDepth} limit at "${offendingPath}").`,
    )
    this.name = 'RepoDepthLimitExceededError'
    this.target = target
    this.depth = depth
    this.maxDepth = maxDepth
    this.offendingPath = offendingPath
  }
}

export class RepoFileLimitExceededError extends Error {
  readonly code = 'REPO_FILE_LIMIT_EXCEEDED'
  readonly status = 413
  readonly scope: 'repo' | 'project' | 'directory'
  readonly target: string
  readonly actualFiles: number
  readonly maxFiles: number

  constructor(
    scope: 'repo' | 'project' | 'directory',
    target: string,
    actualFiles: number,
    maxFiles: number,
  ) {
    super(
      `Repository "${target}" exceeded the ${scope} file/inode cap (${actualFiles} > ${maxFiles} limit).`,
    )
    this.name = 'RepoFileLimitExceededError'
    this.scope = scope
    this.target = target
    this.actualFiles = actualFiles
    this.maxFiles = maxFiles
  }
}

export interface OrphanCleanupResult {
  removed: string[]
  warnings: string[]
}

export interface ProjectMountedRepo {
  fullName: string
  mountPath: string
  branch: string | null
  commitSha: string | null
  sizeBytes: number
  updatedAt: number
}

export interface UnlinkMountedRepoResult {
  unlinked: boolean
  fullName: string
}

export interface MeasureDirectoryOptions {
  /** Maximum allowed directory nesting depth below `dirPath` (default `DEFAULT_MAX_REPO_DEPTH` = 32). */
  maxDepth?: number
  /** Maximum allowed regular files (default `DEFAULT_MAX_REPO_FILES` = 50,000). */
  maxFiles?: number
  /** Maximum allowed total entries / inodes (files + directories + symlinks; default `maxFiles * 2`). */
  maxInodes?: number
  /** Optional early-abort byte ceiling; throws `RepoDiskQuotaExceededError` as soon as exceeded. */
  maxBytes?: number
  /** Scope label used in quota errors (default `'repo'`). */
  scope?: 'repo' | 'project'
  /** Target label (repo fullName or path) used in thrown errors. */
  targetLabel?: string
  /** Bounded async concurrency for filesystem stat operations (default 32). */
  concurrency?: number
  /** Optional abort signal. */
  signal?: AbortSignal
}

export interface DirectoryMeasurement {
  bytes: number
  fileCount: number
  inodeCount: number
  maxDepth: number
}

export interface UnlinkMountedRepoOptions {
  activeRunIds?: readonly string[]
  assertNoActiveRuns?: () => void
}

export interface GitTreeBlobEntry {
  mode: string
  oid: string
  size: number
  relPath: string
}

export interface PreCheckoutTreeSummary {
  blobBytes: number
  fileCount: number
  inodeCount: number
  maxDepth: number
  blobs: GitTreeBlobEntry[]
  gitattributesBlobs: GitTreeBlobEntry[]
}
