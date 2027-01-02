/**
 * Hardened shallow-clone pipeline (split from `github-repo-sync.ts`): per-repo staging clone,
 * pre-checkout quota / attribute inspection, bounded materialization, working-tree indexing, and the
 * atomic quota-checked swap into `repos/<owner>/<repo>`.
 */
import { randomUUID } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, realpathSync, renameSync, rmSync } from 'node:fs'
import { join, resolve, sep } from 'node:path'
import { DEFAULT_GITHUB_API_BASE_URL, resolveFreshGithubCredential } from '../github-auth.ts'
import type { NamedSecret } from '../redact.ts'
import { runKeyedExclusive } from '../run-safety-budgets.ts'
import { err, isErr, ok, type Result, unwrapOrThrow } from '../core/fx/result.ts'
import { githubBaseUrl, githubEndpoint } from './github-endpoints.ts'
import {
  DEFAULT_CLONE_DEPTH,
  DEFAULT_MAX_PROJECT_DISK_BYTES,
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_DISK_BYTES,
  DEFAULT_MAX_REPO_FILES,
  type GithubSyncOptions,
  RepoDiskQuotaExceededError,
  type RepoRestoreFailed,
  repoRestoreError,
  type SyncedGithubRepo,
} from './github-repo-sync-types.ts'
import {
  buildHardenedGitCloneArgs,
  checkGithubPreflightRepoSize,
  defaultCloneTimeoutMs,
  runGit,
  sanitizeGitMetadata,
  stripStagingRepoSymlinks,
} from './github-repo-sync-git.ts'
import {
  assertMountableRepoName,
  parseRepoFullName,
  withRepoOperationLock,
} from './github-repo-sync-helpers.ts'
import {
  activeStagingDirs,
  cleanupOrphanedRepoDirs,
  measureDirectoryUsage,
  measureProjectDiskBytes,
} from './github-repo-sync-api.ts'
import { githubRepoSyncHost } from './github-repo-sync-host.ts'
import { walkClonedRepo } from './github-repo-sync-walk.ts'
import {
  type BoundedTreeSummary,
  inspectGitTreeBeforeCheckout,
  materializeGitTreeBounded,
} from './github-repo-sync-snapshot.ts'

const defaultMaxFileBytes = 512 * 1024
const defaultHistoryDepth = DEFAULT_CLONE_DEPTH

/** Run-wide clone limits resolved once (options, then env overrides, then defaults) before any disk write. */
interface CloneRunLimits {
  gitBase: string
  gitBaseUrl: URL
  allowLocalFileProtocol: boolean
  maxFileBytes: number
  cloneTimeoutMs: number
  historyDepth: number
  stripGitMetadata: boolean
  maxRepoDiskBytes: number
  maxProjectDiskBytes: number
  maxRepoFiles: number
  maxProjectFiles: number
  maxRepoDepth: number
}

interface CloneRunContext extends CloneRunLimits {
  resolvedRoot: string
  shouldPreflightSize: boolean
  apiBase: string
  fetchFn: typeof fetch
  options: GithubSyncOptions
  signal?: AbortSignal
}

/** Per-repo credential material: every value to redact plus the authenticated git child env. */
interface RepoCloneAuth {
  secrets: NamedSecret[]
  gitEnv: NodeJS.ProcessEnv
}

/** Per-repo staging layout under the resolved clone root. */
interface RepoCloneTarget {
  fullName: string
  owner: string
  repo: string
  finalDir: string
  stagingDir: string
  backupDir: string
}

/** Result of the `--no-checkout` clone + pre-checkout quota inspection + bounded materialization. */
interface StagedRepoCheckout {
  defaultBranch: string
  commitSha: string | null
  gitDirPath: string
  gitDirUsage: Awaited<ReturnType<typeof measureDirectoryUsage>>
}

function resolveCloneRunLimits(options: GithubSyncOptions): CloneRunLimits {
  const { isTestRuntime, parsePositiveEnvBytes } = githubRepoSyncHost()
  const gitBase = githubBaseUrl(options.gitBaseUrl ?? 'https://github.com')
  const gitBaseUrl = new URL(gitBase)
  if (!['https:', 'http:', 'file:'].includes(gitBaseUrl.protocol)) {
    throw new Error(`Unsupported Git base protocol: ${gitBaseUrl.protocol}`)
  }
  const allowLocalFileProtocol =
    gitBaseUrl.protocol === 'file:' &&
    (options.allowLocalFileProtocol === true ||
      (options.allowLocalFileProtocol !== false && isTestRuntime()))
  if (gitBaseUrl.protocol === 'file:' && !allowLocalFileProtocol) {
    throw new Error('Git file:// protocol is disabled outside explicit test mode.')
  }

  const maxFileBytes = Math.max(
    1024,
    Math.min(options.maxFileBytes ?? defaultMaxFileBytes, 2 * 1024 * 1024),
  )
  const cloneTimeoutMs = Math.max(
    5_000,
    Math.min(options.cloneTimeoutMs ?? defaultCloneTimeoutMs, 600_000),
  )
  const historyDepth = Math.max(
    1,
    Math.min(Math.floor(options.historyDepth ?? defaultHistoryDepth), 100),
  )
  const stripGitMetadata = options.stripGitMetadata === true
  const maxRepoDiskBytes = Math.max(
    1024,
    Math.floor(
      options.maxRepoDiskBytes ??
        parsePositiveEnvBytes('KOVO_MAX_REPO_DISK_BYTES') ??
        DEFAULT_MAX_REPO_DISK_BYTES,
    ),
  )
  const maxProjectDiskBytes = Math.max(
    1024,
    Math.floor(
      options.maxProjectDiskBytes ??
        parsePositiveEnvBytes('KOVO_MAX_PROJECT_DISK_BYTES') ??
        DEFAULT_MAX_PROJECT_DISK_BYTES,
    ),
  )
  const maxRepoFiles = Math.max(
    1,
    Math.floor(
      options.maxRepoFiles ??
        parsePositiveEnvBytes('KOVO_MAX_REPO_FILES') ??
        DEFAULT_MAX_REPO_FILES,
    ),
  )
  const maxProjectFiles = Math.max(DEFAULT_MAX_PROJECT_FILES, maxRepoFiles)
  const maxRepoDepth = Math.max(
    0,
    Math.floor(
      options.maxRepoDepth ??
        parsePositiveEnvBytes('KOVO_MAX_REPO_DEPTH') ??
        DEFAULT_MAX_REPO_DEPTH,
    ),
  )
  return {
    gitBase,
    gitBaseUrl,
    allowLocalFileProtocol,
    maxFileBytes,
    cloneTimeoutMs,
    historyDepth,
    stripGitMetadata,
    maxRepoDiskBytes,
    maxProjectDiskBytes,
    maxRepoFiles,
    maxProjectFiles,
    maxRepoDepth,
  }
}

/** Checks and resolves what every repo of one sync shares, and sweeps what crashed syncs left. */
function openCloneRun(
  repoFullNames: readonly string[],
  targetRootDir: string,
  signal: AbortSignal | undefined,
  options: GithubSyncOptions,
): CloneRunContext {
  signal?.throwIfAborted()
  if (!targetRootDir || /[\0,\r\n]/.test(targetRootDir)) {
    throw new Error('Invalid repository clone root directory.')
  }
  for (const rawName of repoFullNames) assertMountableRepoName(rawName)

  const limits = resolveCloneRunLimits(options)

  mkdirSync(targetRootDir, { recursive: true, mode: 0o755 })
  chmodSync(targetRootDir, 0o755)
  const resolvedRoot = realpathSync(targetRootDir)

  // Sweep orphaned `.tmp-*` / `.old-*` directories left behind by crashed syncs.
  cleanupOrphanedRepoDirs(resolvedRoot)

  const shouldPreflightSize =
    limits.gitBaseUrl.protocol !== 'file:' &&
    options.preflightSizeCheck !== false &&
    (Boolean(options.apiBaseUrl) || limits.gitBaseUrl.hostname === 'github.com')
  const apiBase = githubBaseUrl(options.apiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL)
  const fetchFn = githubRepoSyncHost().resolveFetch(options.fetchImpl)
  const shared = { ...limits, resolvedRoot, shouldPreflightSize, apiBase, fetchFn, options }
  return signal ? { ...shared, signal } : shared
}

async function cloneOneRepo(
  ctx: CloneRunContext,
  rawName: string,
): Promise<Result<SyncedGithubRepo, RepoRestoreFailed>> {
  const { resolvedRoot, signal } = ctx
  signal?.throwIfAborted()
  const { fullName, owner, repo } = parseRepoFullName(rawName)
  return await withRepoOperationLock(
    resolvedRoot,
    fullName,
    () => cloneSingleRepoLocked(ctx, fullName, owner, repo),
    signal ? { signal } : {},
  )
}

/** Sync one repo, for a caller that has an answer for an old checkout that could not be put back. */
export async function cloneGithubRepo(
  repoFullName: string,
  targetRootDir: string,
  signal: AbortSignal | undefined,
  options: GithubSyncOptions,
): Promise<Result<SyncedGithubRepo, RepoRestoreFailed>> {
  return await cloneOneRepo(
    openCloneRun([repoFullName], targetRootDir, signal, options),
    repoFullName,
  )
}

/** Sync a list of repos. Every failure is thrown, or told to `onRepoError` under `continueOnError`. */
export async function cloneGithubRepos(
  repoFullNames: readonly string[],
  targetRootDir: string,
  signal?: AbortSignal,
  options: GithubSyncOptions = {},
): Promise<SyncedGithubRepo[]> {
  const ctx = openCloneRun(repoFullNames, targetRootDir, signal, options)
  const results: SyncedGithubRepo[] = []
  let firstError: unknown = null
  /** After the first error: each backup that holds the last copy of a repo. */
  const lastCopies: string[] = []

  for (const rawName of repoFullNames) {
    signal?.throwIfAborted()
    const { fullName } = parseRepoFullName(rawName)
    try {
      const cloned = await cloneOneRepo(ctx, rawName)
      if (isErr(cloned) && firstError) lastCopies.push(repoRestoreError(cloned.error).message)
      results.push(unwrapOrThrow(cloned, repoRestoreError))
    } catch (err) {
      if (!options.continueOnError || repoFullNames.length <= 1) {
        throw err
      }
      if (!firstError) firstError = err
      options.onRepoError?.(fullName, err instanceof Error ? err : new Error(String(err)))
    }
  }

  if (results.length === 0 && firstError) {
    if (lastCopies.length === 0) throw firstError
    const first = firstError instanceof Error ? firstError.message : String(firstError)
    throw new Error([first, ...lastCopies].join(' '), { cause: firstError })
  }

  return results
}

/** Resolve fresh credentials, run the optional size preflight, and build the hardened git child env. */
async function resolveRepoCloneAuth(
  ctx: CloneRunContext,
  fullName: string,
): Promise<RepoCloneAuth> {
  const { options, signal, gitBaseUrl } = ctx
  // Resolve fresh credentials per repo so long multi-repo batches pick up rotated tokens.
  const cred = await resolveFreshGithubCredential({
    ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
    ...(options.patPath !== undefined ? { patPath: options.patPath } : {}),
    ...(options.githubBaseUrl !== undefined ? { githubBaseUrl: options.githubBaseUrl } : {}),
    ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
    ...(signal !== undefined ? { signal } : {}),
  })
  const pat = cred.accessToken
  const basicAuth = Buffer.from(`x-access-token:${pat}`, 'utf8').toString('base64')
  const secrets: NamedSecret[] = [
    { value: pat, placeholder: '[redacted]' },
    { value: basicAuth, placeholder: '[redacted]' },
    ...(cred.refreshToken ? [{ value: cred.refreshToken, placeholder: '[redacted]' }] : []),
  ]

  if (ctx.shouldPreflightSize) {
    await checkGithubPreflightRepoSize({
      fullName,
      pat,
      apiBase: ctx.apiBase,
      fetchFn: ctx.fetchFn,
      maxRepoDiskBytes: ctx.maxRepoDiskBytes,
      ...(signal !== undefined ? { signal } : {}),
    })
  }

  const gitEnv: NodeJS.ProcessEnv = {
    ...githubRepoSyncHost().gitProcessEnv(),
    GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: 'echo',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
  }
  if (gitBaseUrl.protocol === 'https:' || gitBaseUrl.protocol === 'http:') {
    gitEnv.GIT_CONFIG_COUNT = '2'
    gitEnv.GIT_CONFIG_KEY_0 = `http.${gitBaseUrl.origin}/.extraHeader`
    gitEnv.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${basicAuth}`
    gitEnv.GIT_CONFIG_KEY_1 = 'core.symlinks'
    gitEnv.GIT_CONFIG_VALUE_1 = 'false'
  } else {
    gitEnv.GIT_CONFIG_COUNT = '1'
    gitEnv.GIT_CONFIG_KEY_0 = 'core.symlinks'
    gitEnv.GIT_CONFIG_VALUE_0 = 'false'
  }
  return { secrets, gitEnv }
}

async function cloneSingleRepoLocked(
  ctx: CloneRunContext,
  fullName: string,
  owner: string,
  repo: string,
): Promise<Result<SyncedGithubRepo, RepoRestoreFailed>> {
  const { resolvedRoot, signal } = ctx
  signal?.throwIfAborted()

  const auth = await resolveRepoCloneAuth(ctx, fullName)

  const ownerDir = join(resolvedRoot, owner)
  const finalDir = join(ownerDir, repo)
  if (!resolve(finalDir).startsWith(resolvedRoot + sep)) {
    throw new Error(`Resolved clone path escapes root directory: ${fullName}`)
  }

  mkdirSync(ownerDir, { recursive: true, mode: 0o755 })
  chmodSync(ownerDir, 0o755)

  const stagingDir = join(ownerDir, `.tmp-${repo}-${randomUUID()}`)
  const backupDir = join(ownerDir, `.old-${repo}-${randomUUID()}`)
  const resolvedStaging = resolve(stagingDir)
  const resolvedBackup = resolve(backupDir)
  activeStagingDirs.add(resolvedStaging)
  activeStagingDirs.add(resolvedBackup)

  const target: RepoCloneTarget = { fullName, owner, repo, finalDir, stagingDir, backupDir }
  const warnings: string[] = []

  try {
    const staged = await stageRepoCheckout(ctx, auth, target)
    return await finalizeStagedRepo(ctx, auth, target, staged, warnings)
  } finally {
    try {
      rmSync(stagingDir, { recursive: true, force: true })
    } catch {
      /* best-effort */
    }
    activeStagingDirs.delete(resolvedStaging)
    activeStagingDirs.delete(resolvedBackup)
  }
}

/**
 * Resolve the cloned HEAD fail-closed. Every probe below exits 0 for both a born and an unborn HEAD, so ANY rejected git
 * call (timeout, abort, corrupt metadata) propagates instead of being mistaken for an empty repo. A repo counts as empty
 * ONLY when HEAD is a symbolic ref to a branch with no commit AND `for-each-ref` lists no refs at all; an unborn HEAD in a
 * repo that does carry refs (remote HEAD naming a missing branch) is refused rather than synced as a silent empty tree.
 */
async function resolveClonedHead(
  git: (args: string[]) => Promise<{ stdout: string }>,
): Promise<{ defaultBranch: string; commitSha: string | null }> {
  let headRef: string
  try {
    headRef = (await git(['symbolic-ref', '-q', 'HEAD'])).stdout.trim()
  } catch {
    // Detached HEAD (`symbolic-ref` exit 1) always names a commit: it must resolve, or the whole sync fails closed.
    const sha = (await git(['rev-parse', '--verify', '--short', 'HEAD^{commit}'])).stdout.trim()
    if (!sha) throw new Error('git rev-parse returned no commit for a detached HEAD.')
    return { defaultBranch: 'main', commitSha: sha }
  }
  if (!headRef.startsWith('refs/heads/'))
    throw new Error(`Cloned HEAD is not a branch ref (${headRef || 'empty'}).`)
  const defaultBranch = headRef.slice('refs/heads/'.length)
  const sha = (await git(['for-each-ref', '--format=%(objectname:short)', headRef])).stdout.trim()
  if (sha) return { defaultBranch, commitSha: sha }
  const anyRef = (await git(['for-each-ref', '--count=1', '--format=%(refname)'])).stdout.trim()
  if (anyRef)
    throw new Error(
      `Cloned HEAD ${headRef} is unborn but the repo has refs (${anyRef}); refusing an empty sync.`,
    )
  return { defaultBranch, commitSha: null }
}

/**
 * Steps 1-5: `--no-checkout` clone, HEAD resolution, `.git` sanitize, pre-checkout project / `.git`
 * quota, streamed tree inspection, then ONE bounded, attribute-neutral working-tree materialization.
 */
async function stageRepoCheckout(
  ctx: CloneRunContext,
  auth: RepoCloneAuth,
  target: RepoCloneTarget,
): Promise<StagedRepoCheckout> {
  const {
    signal,
    cloneTimeoutMs,
    maxRepoDiskBytes,
    maxProjectDiskBytes,
    maxRepoFiles,
    maxRepoDepth,
  } = ctx
  const { gitEnv, secrets } = auth
  const { fullName, owner, repo, stagingDir } = target
  const repoUrl = githubEndpoint(ctx.gitBase, `/${owner}/${repo}.git`)

  // 1. Clone with `--no-checkout` so zero working-tree files hit disk before quota inspection.
  const cloneArgs = buildHardenedGitCloneArgs({
    repoUrl,
    stagingDir,
    depth: ctx.historyDepth,
    allowLocalFileProtocol: ctx.allowLocalFileProtocol,
    noCheckout: true,
  })
  await runGit(cloneArgs, gitEnv, secrets, signal, cloneTimeoutMs)

  const revParsePrefix = [
    '-C',
    stagingDir,
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    'protocol.file.allow=never',
    '-c',
    'protocol.ext.allow=never',
    '-c',
    'submodule.recurse=false',
  ]
  const { defaultBranch, commitSha } = await resolveClonedHead(args =>
    runGit([...revParsePrefix, ...args], gitEnv, secrets, signal, 10_000),
  )

  // 2. Sanitize `.git` metadata BEFORE inspecting or checking out anything.
  const gitDirPath = join(stagingDir, '.git')
  sanitizeGitMetadata(gitDirPath)

  // 3. Measure existing project disk usage and `.git` store asynchronously before checkout.
  const existingOtherBytesPre = await measureProjectDiskBytes(ctx.resolvedRoot, {
    excludeRepo: fullName,
    maxDepth: maxRepoDepth,
    maxFiles: ctx.maxProjectFiles,
    ...(signal !== undefined ? { signal } : {}),
  })
  const gitDirUsage = await measureDirectoryUsage(gitDirPath, {
    maxDepth: Math.max(maxRepoDepth, 16),
    maxFiles: Math.max(maxRepoFiles, 1000),
    maxBytes: ctx.stripGitMetadata ? Math.max(maxRepoDiskBytes, 1024 * 1024) : maxRepoDiskBytes,
    scope: 'repo',
    targetLabel: fullName,
    ...(signal !== undefined ? { signal } : {}),
  })
  const baseGitBytes = ctx.stripGitMetadata ? 0 : gitDirUsage.bytes
  if (baseGitBytes > maxRepoDiskBytes) {
    throw new RepoDiskQuotaExceededError('repo', fullName, baseGitBytes, maxRepoDiskBytes)
  }
  if (existingOtherBytesPre + baseGitBytes > maxProjectDiskBytes) {
    throw new RepoDiskQuotaExceededError(
      'project',
      fullName,
      existingOtherBytesPre + baseGitBytes,
      maxProjectDiskBytes,
    )
  }

  // 4. Stream `git ls-tree -r -t -l -z HEAD` to enforce uncompressed blob bytes, file/inode cap,
  //    and max directory depth BEFORE writing any working-tree file to disk.
  const treeSummary: BoundedTreeSummary =
    commitSha !== null
      ? await inspectGitTreeBeforeCheckout({
          stagingDir,
          fullName,
          gitEnv,
          secrets,
          maxRepoDiskBytes,
          maxProjectDiskBytes,
          existingProjectBytes: existingOtherBytesPre,
          baseGitBytes,
          maxRepoFiles,
          maxRepoDepth,
          ...(signal !== undefined ? { signal } : {}),
          timeoutMs: cloneTimeoutMs,
        })
      : { blobBytes: 0, fileCount: 0, inodeCount: 0, maxDepth: 0, blobs: [] }

  ctx.options.onBeforeCheckout?.({
    stagingDir,
    blobBytes: treeSummary.blobBytes,
    fileCount: treeSummary.fileCount,
    inodeCount: treeSummary.inodeCount,
    maxDepth: treeSummary.maxDepth,
  })

  // 5. Materialize working tree via ONE attribute-neutralized, streaming byte-accounted primitive
  //    (raw `cat-file --batch` bytes, so repo `.gitattributes` transforms never apply) after tree checks pass.
  if (commitSha !== null) {
    await materializeGitTreeBounded({
      stagingDir,
      fullName,
      gitEnv,
      secrets,
      blobs: treeSummary.blobs,
      maxRepoDiskBytes,
      maxProjectDiskBytes,
      existingProjectBytes: existingOtherBytesPre,
      baseGitBytes,
      ...(signal !== undefined ? { signal } : {}),
      timeoutMs: cloneTimeoutMs,
    })
  }

  return { defaultBranch, commitSha, gitDirPath, gitDirUsage }
}

/**
 * Put the staged checkout in the place of the old one. When that fails, the old one goes back and the failure is thrown;
 * `restore_failed` means that it could not go back either, so that `backupDir` holds the last copy.
 */
function swapIntoPlace({
  fullName,
  stagingDir,
  finalDir,
  backupDir,
}: RepoCloneTarget): Result<void, RepoRestoreFailed> {
  const replaces = existsSync(finalDir)
  if (replaces) renameSync(finalDir, backupDir)
  try {
    renameSync(stagingDir, finalDir)
  } catch (swapError) {
    if (replaces) {
      try {
        renameSync(backupDir, finalDir)
      } catch (cause) {
        return err({ kind: 'restore_failed', fullName, backupDir, cause: cause as Error })
      }
    }
    throw swapError
  }
  rmSync(backupDir, { recursive: true, force: true })
  return ok(undefined)
}

/**
 * Post-checkout: strip symlinks, walk + index the tree, mine bounded history, enforce the
 * post-checkout quotas, atomically swap the staged tree into place, and build the synced record.
 */
async function finalizeStagedRepo(
  ctx: CloneRunContext,
  auth: RepoCloneAuth,
  target: RepoCloneTarget,
  staged: StagedRepoCheckout,
  warnings: string[],
): Promise<Result<SyncedGithubRepo, RepoRestoreFailed>> {
  const {
    signal,
    resolvedRoot,
    stripGitMetadata,
    maxRepoDiskBytes,
    maxProjectDiskBytes,
    maxRepoFiles,
    maxRepoDepth,
  } = ctx
  const { fullName, owner, repo, finalDir, stagingDir } = target
  const { defaultBranch, commitSha, gitDirPath, gitDirUsage } = staged

  // Strip every OS symlink and escaping git mode-120000 placeholder before walking/indexing or swapping.
  stripStagingRepoSymlinks(stagingDir, warnings)

  // Walk full tree: enforce permissions for uid 10001:10001 and extract dependencies/schemas.
  const walked = walkClonedRepo(stagingDir, auth.secrets, ctx.maxFileBytes, warnings)

  if (stripGitMetadata) {
    rmSync(gitDirPath, { recursive: true, force: true })
  }

  // Defense-in-depth async post-checkout enforcement (depth, file/inode cap, per-repo & per-project bytes).
  const postCheckoutMaxFiles = stripGitMetadata
    ? maxRepoFiles
    : maxRepoFiles + Math.min(gitDirUsage.fileCount, 1000)
  const stagedUsage = await measureDirectoryUsage(stagingDir, {
    maxDepth: maxRepoDepth,
    maxFiles: postCheckoutMaxFiles,
    maxBytes: maxRepoDiskBytes,
    scope: 'repo',
    targetLabel: fullName,
    ...(signal !== undefined ? { signal } : {}),
  })
  if (stagedUsage.bytes > maxRepoDiskBytes) {
    throw new RepoDiskQuotaExceededError('repo', fullName, stagedUsage.bytes, maxRepoDiskBytes)
  }
  // Authoritative project-quota check + swap share one per-root mutex (no stale-quota race across parallel syncs).
  const swapped = await runKeyedExclusive(`repo-project-quota:${resolvedRoot}`, async () => {
    const existingOtherBytes = await measureProjectDiskBytes(resolvedRoot, {
      excludeRepo: fullName,
      maxDepth: maxRepoDepth,
      maxFiles: ctx.maxProjectFiles,
      ...(signal !== undefined ? { signal } : {}),
    })
    if (existingOtherBytes + stagedUsage.bytes > maxProjectDiskBytes) {
      throw new RepoDiskQuotaExceededError(
        'project',
        fullName,
        existingOtherBytes + stagedUsage.bytes,
        maxProjectDiskBytes,
      )
    }
    return swapIntoPlace(target)
  })
  if (isErr(swapped)) return swapped

  const mountPath = `/repos/${owner}/${repo}`
  const host = githubRepoSyncHost()
  const specs = host.buildClonedRepoSpecs(fullName, walked.schemaFiles)
  const unreadableSpecs = walked.unreadableFiles.map(file => ({
    ...file,
    name: host.repoSpecName(fullName, file.path),
  }))

  return ok({
    fullName,
    defaultBranch,
    private: true,
    description: null,
    language: null,
    treeCount: walked.treeCount,
    files: walked.schemaFiles,
    specs,
    unreadableSpecs,
    warnings,
    mountPath,
    localPath: finalDir,
    commitSha,
    topLevelDirs: walked.topLevelDirs,
    gitHistory: {
      depth: ctx.historyDepth,
      metadataPreserved: !stripGitMetadata,
    },
  })
}
