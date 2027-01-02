/** Project repo-workspace API: mount listing, bounded disk/file measurement, unlink, orphan cleanup (split from `github-repo-sync.ts`). */
import { execFile } from 'node:child_process'
import {
  existsSync,
  lstatSync,
  promises as fsp,
  readdirSync,
  realpathSync,
  rmdirSync,
  rmSync,
} from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { promisify } from 'node:util'
import {
  DEFAULT_MAX_PROJECT_FILES,
  DEFAULT_MAX_REPO_DEPTH,
  DEFAULT_MAX_REPO_FILES,
  type DirectoryMeasurement,
  type MeasureDirectoryOptions,
  type OrphanCleanupResult,
  type ProjectMountedRepo,
  RepoDepthLimitExceededError,
  RepoDiskQuotaExceededError,
  RepoFileLimitExceededError,
  RepoWorkspaceBusyError,
  type UnlinkMountedRepoOptions,
  type UnlinkMountedRepoResult,
} from './github-repo-sync-types.ts'
import {
  isRepoOperationLocked,
  parseRepoFullName,
  withRepoOperationLock,
} from './github-repo-sync-helpers.ts'
import { listMountedRepos } from '../discovery/mounted-repos.ts'
import { githubRepoSyncHost } from './github-repo-sync-host.ts'

export { listMountedRepos }

const safeSegmentPattern = /^[a-zA-Z0-9_.-]{1,128}$/
export const activeStagingDirs = new Set<string>()

/** The repo that a sync's `.tmp-<repo>-<uuid>` or `.old-<repo>-<uuid>` folder belongs to; empty for a shorter name. */
const repoOfStagingDir = (name: string): string => name.slice('.old-'.length, -'-'.length - 36)

/**
 * Deterministically remove orphaned `.tmp-*` and `.old-*` checkout directories left behind
 * by interrupted clones/swaps under `repos/<projectId>/`, skipping any paths actively in flight and every `.old-*`
 * whose repo has no checkout: it is the last copy.
 */
export function cleanupOrphanedRepoDirs(
  reposDir: string,
  options: { skipPaths?: ReadonlySet<string> } = {},
): OrphanCleanupResult {
  const removed: string[] = []
  const warnings: string[] = []
  if (!reposDir || /[\0,\r\n]/.test(reposDir) || !existsSync(reposDir)) {
    return { removed, warnings }
  }
  let rootStat
  try {
    rootStat = lstatSync(reposDir)
  } catch {
    return { removed, warnings }
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    return { removed, warnings }
  }
  const resolvedRoot = realpathSync(reposDir)

  const shouldSkip = (entryPath: string): boolean => {
    const resolved = resolve(entryPath)
    return activeStagingDirs.has(resolved) || Boolean(options.skipPaths?.has(resolved))
  }

  const removeIfOrphan = (entryPath: string, name: string): boolean => {
    if (!name.startsWith('.tmp-') && !name.startsWith('.old-')) return false
    if (shouldSkip(entryPath)) return false
    if (!resolve(entryPath).startsWith(resolvedRoot + sep)) return false
    const repo = repoOfStagingDir(name)
    if (repo && name.startsWith('.old-') && !existsSync(join(dirname(entryPath), repo))) {
      warnings.push(`Kept "${name}": it is the last copy of "${repo}".`)
      return false
    }
    try {
      const st = lstatSync(entryPath)
      if (st.isSymbolicLink()) {
        rmSync(entryPath, { force: true })
      } else {
        rmSync(entryPath, { recursive: true, force: true })
      }
      removed.push(relative(resolvedRoot, entryPath).split(sep).join('/'))
      return true
    } catch (err) {
      warnings.push(
        `Failed to clean orphaned checkout "${name}": ${err instanceof Error ? err.message : String(err)}`,
      )
      return false
    }
  }

  let topEntries
  try {
    topEntries = readdirSync(resolvedRoot, { withFileTypes: true })
  } catch {
    return { removed, warnings }
  }

  for (const topEntry of topEntries) {
    const topPath = join(resolvedRoot, topEntry.name)
    if (removeIfOrphan(topPath, topEntry.name)) continue
    if (topEntry.name.startsWith('.') || !safeSegmentPattern.test(topEntry.name)) continue
    let topStat
    try {
      topStat = lstatSync(topPath)
    } catch {
      continue
    }
    if (!topStat.isDirectory() || topStat.isSymbolicLink()) continue

    let ownerEntries
    try {
      ownerEntries = readdirSync(topPath, { withFileTypes: true })
    } catch {
      continue
    }
    let removedInOwner = false
    for (const child of ownerEntries) {
      const childPath = join(topPath, child.name)
      if (removeIfOrphan(childPath, child.name)) {
        removedInOwner = true
      }
    }
    if (removedInOwner) {
      try {
        if (readdirSync(topPath).length === 0) {
          rmdirSync(topPath)
        }
      } catch {
        // Best-effort cleanup of empty owner dir.
      }
    }
  }

  return { removed: removed.sort(), warnings }
}

export function projectReposDir(dataDir: string, projectId: string): string {
  if (!dataDir || /[\0,\r\n]/.test(dataDir)) {
    throw new Error('Invalid workspace data directory.')
  }
  if (
    !safeSegmentPattern.test(projectId) ||
    projectId === '.' ||
    projectId === '..' ||
    projectId.includes('..')
  ) {
    throw new Error(`Invalid project ID for repository directory: "${projectId}".`)
  }
  return join(dataDir, 'repos', projectId)
}

function resolveMeasureOptions(dirPath: string, options: MeasureDirectoryOptions = {}) {
  const maxDepth = Math.max(0, Math.floor(options.maxDepth ?? DEFAULT_MAX_REPO_DEPTH))
  const maxFiles = Math.max(1, Math.floor(options.maxFiles ?? DEFAULT_MAX_REPO_FILES))
  const maxInodes = Math.max(maxFiles, Math.floor(options.maxInodes ?? maxFiles * 2))
  const maxBytes =
    options.maxBytes !== undefined && Number.isFinite(options.maxBytes) && options.maxBytes >= 0
      ? Math.floor(options.maxBytes)
      : undefined
  const scope = options.scope ?? 'repo'
  const targetLabel = options.targetLabel ?? dirPath
  const concurrency = Math.max(1, Math.min(Math.floor(options.concurrency ?? 32), 64))
  return { maxDepth, maxFiles, maxInodes, maxBytes, scope, targetLabel, concurrency }
}

/**
 * Asynchronously measure directory disk usage, file/inode count, and nesting depth using
 * `fs.promises.readdir` / `lstat` with bounded concurrency and event-loop yields.
 * Always fails closed on over-depth directories (`> maxDepth`, default 32) and file/inode caps.
 */
export async function measureDirectoryUsage(
  dirPath: string,
  options: MeasureDirectoryOptions = {},
): Promise<DirectoryMeasurement> {
  options.signal?.throwIfAborted()
  const { maxDepth, maxFiles, maxInodes, maxBytes, scope, targetLabel, concurrency } =
    resolveMeasureOptions(dirPath, options)

  let rootStat
  try {
    rootStat = await fsp.lstat(dirPath)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return { bytes: 0, fileCount: 0, inodeCount: 0, maxDepth: 0 }
    }
    throw err
  }
  if (rootStat.isSymbolicLink()) {
    return { bytes: 0, fileCount: 0, inodeCount: 1, maxDepth: 0 }
  }
  if (rootStat.isFile()) {
    if (maxBytes !== undefined && rootStat.size > maxBytes) {
      throw new RepoDiskQuotaExceededError(scope, targetLabel, rootStat.size, maxBytes)
    }
    return { bytes: rootStat.size, fileCount: 1, inodeCount: 1, maxDepth: 0 }
  }
  if (!rootStat.isDirectory()) {
    return { bytes: 0, fileCount: 0, inodeCount: 0, maxDepth: 0 }
  }

  let bytes = 0
  let fileCount = 0
  let inodeCount = 0
  let observedMaxDepth = 0
  let opsSinceYield = 0
  const queue: Array<{ path: string; depth: number }> = [{ path: dirPath, depth: 0 }]

  while (queue.length > 0) {
    options.signal?.throwIfAborted()
    const current = queue.shift()!
    if (current.depth > maxDepth) {
      throw new RepoDepthLimitExceededError(targetLabel, current.depth, maxDepth, current.path)
    }
    if (current.depth > observedMaxDepth) {
      observedMaxDepth = current.depth
    }

    let entries
    try {
      entries = await fsp.readdir(current.path, { withFileTypes: true })
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code
      if (code === 'ENOENT') continue
      throw err
    }

    for (let i = 0; i < entries.length; i += concurrency) {
      options.signal?.throwIfAborted()
      const batch = entries.slice(i, i + concurrency)
      const statResults = await Promise.all(
        batch.map(async entry => {
          const fullPath = join(current.path, entry.name)
          try {
            const st = await fsp.lstat(fullPath)
            return { fullPath, st }
          } catch (err) {
            const code = (err as NodeJS.ErrnoException | undefined)?.code
            if (code === 'ENOENT') return null
            throw err
          }
        }),
      )

      for (const item of statResults) {
        if (!item) continue
        const { fullPath, st } = item
        if (st.isSymbolicLink()) {
          inodeCount += 1
          if (inodeCount > maxInodes) {
            throw new RepoFileLimitExceededError(scope, targetLabel, inodeCount, maxInodes)
          }
          continue
        }
        if (st.isFile()) {
          fileCount += 1
          inodeCount += 1
          bytes += st.size
          if (fileCount > maxFiles) {
            throw new RepoFileLimitExceededError(scope, targetLabel, fileCount, maxFiles)
          }
          if (inodeCount > maxInodes) {
            throw new RepoFileLimitExceededError(scope, targetLabel, inodeCount, maxInodes)
          }
          if (maxBytes !== undefined && bytes > maxBytes) {
            throw new RepoDiskQuotaExceededError(scope, targetLabel, bytes, maxBytes)
          }
        } else if (st.isDirectory()) {
          inodeCount += 1
          if (inodeCount > maxInodes) {
            throw new RepoFileLimitExceededError(scope, targetLabel, inodeCount, maxInodes)
          }
          const nextDepth = current.depth + 1
          if (nextDepth > maxDepth) {
            throw new RepoDepthLimitExceededError(targetLabel, nextDepth, maxDepth, fullPath)
          }
          queue.push({ path: fullPath, depth: nextDepth })
        }
      }

      opsSinceYield += batch.length
      if (opsSinceYield >= 256) {
        opsSinceYield = 0
        await new Promise<void>(resolveImmediate => setImmediate(resolveImmediate))
      }
    }
  }

  return { bytes, fileCount, inodeCount, maxDepth: observedMaxDepth }
}

export async function measureProjectDiskBytes(
  reposDir: string,
  options: {
    excludeRepo?: string
    maxDepth?: number
    maxFiles?: number
    maxInodes?: number
    signal?: AbortSignal
  } = {},
): Promise<number> {
  options.signal?.throwIfAborted()
  const excluded = options.excludeRepo
    ? parseRepoFullName(options.excludeRepo).fullName.toLowerCase()
    : null
  const mounted = listMountedRepos(reposDir)
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_REPO_DEPTH
  const maxFiles = Math.max(1, Math.floor(options.maxFiles ?? DEFAULT_MAX_PROJECT_FILES))
  const maxInodes = Math.max(maxFiles, Math.floor(options.maxInodes ?? maxFiles * 2))
  let totalBytes = 0
  let totalFiles = 0
  let totalInodes = 0
  for (const mountPath of mounted) {
    options.signal?.throwIfAborted()
    const fullName = mountPath.slice('/repos/'.length)
    if (excluded && fullName.toLowerCase() === excluded) continue
    const { owner, repo } = parseRepoFullName(fullName)
    const remainingFiles = Math.max(1, maxFiles - totalFiles)
    const remainingInodes = Math.max(1, maxInodes - totalInodes)
    const usage = await measureDirectoryUsage(join(reposDir, owner, repo), {
      maxDepth,
      maxFiles: remainingFiles,
      maxInodes: remainingInodes,
      scope: 'project',
      targetLabel: fullName,
      ...(options.signal !== undefined ? { signal: options.signal } : {}),
    })
    totalBytes += usage.bytes
    totalFiles += usage.fileCount
    totalInodes += usage.inodeCount
    if (totalFiles > maxFiles) {
      throw new RepoFileLimitExceededError('project', fullName, totalFiles, maxFiles)
    }
    if (totalInodes > maxInodes) {
      throw new RepoFileLimitExceededError('project', fullName, totalInodes, maxInodes)
    }
  }
  return totalBytes
}

/**
 * Operator file/depth caps for a single mounted repo: the `KOVO_MAX_REPO_FILES` / `KOVO_MAX_REPO_DEPTH`
 * overrides (same host-port env reads + floors as clone admission) over the registered defaults.
 */
export function resolveRepoTreeCaps(): { maxRepoFiles: number; maxRepoDepth: number } {
  const { parsePositiveEnvBytes } = githubRepoSyncHost()
  return {
    maxRepoFiles: Math.max(
      1,
      Math.floor(parsePositiveEnvBytes('KOVO_MAX_REPO_FILES') ?? DEFAULT_MAX_REPO_FILES),
    ),
    maxRepoDepth: Math.max(
      0,
      Math.floor(parsePositiveEnvBytes('KOVO_MAX_REPO_DEPTH') ?? DEFAULT_MAX_REPO_DEPTH),
    ),
  }
}

/** Clone admission's retained-`.git` allowance (`github-repo-sync-clone.ts` pre-/post-checkout measures). */
const GIT_DIR_FILE_ALLOWANCE = 1000
const GIT_DIR_MIN_DEPTH = 16

/**
 * Measure a mounted checkout under the exact caps clone admission accepted it with: the `.git` store
 * first (its own allowance), then the whole tree at `maxRepoFiles + min(gitFiles, allowance)`.
 */
async function measureMountedRepoBytes(
  repoDir: string,
  fullName: string,
  caps: { maxRepoFiles: number; maxRepoDepth: number },
): Promise<number> {
  const gitUsage = await measureDirectoryUsage(join(repoDir, '.git'), {
    maxDepth: Math.max(caps.maxRepoDepth, GIT_DIR_MIN_DEPTH),
    maxFiles: Math.max(caps.maxRepoFiles, GIT_DIR_FILE_ALLOWANCE),
    targetLabel: fullName,
  })
  const usage = await measureDirectoryUsage(repoDir, {
    maxDepth: caps.maxRepoDepth,
    maxFiles: caps.maxRepoFiles + Math.min(gitUsage.fileCount, GIT_DIR_FILE_ALLOWANCE),
    targetLabel: fullName,
  })
  return usage.bytes
}

const execFileAsync = promisify(execFile)

/** Best-effort `git rev-parse` read: an unborn/corrupt HEAD renders as `null` metadata in the listing. */
async function readGitRevParse(
  baseArgs: readonly string[],
  args: readonly string[],
): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync('git', [...baseArgs, 'rev-parse', ...args], {
      encoding: 'utf8',
      timeout: 3_000,
    })
    return stdout.trim() || null
  } catch {
    return null
  }
}

async function readRepoGitHeadInfo(
  repoDir: string,
): Promise<{ branch: string | null; commitSha: string | null }> {
  const gitPath = join(repoDir, '.git')
  try {
    if (lstatSync(gitPath).isSymbolicLink()) return { branch: null, commitSha: null }
  } catch {
    return { branch: null, commitSha: null }
  }
  const baseArgs = [
    '-C',
    repoDir,
    '-c',
    'safe.directory=*',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.symlinks=false',
    '-c',
    'protocol.file.allow=never',
    '-c',
    'protocol.ext.allow=never',
  ]
  const [rawBranch, commitSha] = await Promise.all([
    readGitRevParse(baseArgs, ['--abbrev-ref', 'HEAD']),
    readGitRevParse(baseArgs, ['--short', 'HEAD']),
  ])
  return { branch: rawBranch === 'HEAD' ? null : rawBranch, commitSha }
}

/**
 * List mounted repositories for a project with git metadata, byte size, and mtime. Sizes are measured
 * under the same operator caps + `.git` allowance clone admission used, so a synced repo never fails listing.
 */
export async function listProjectMountedRepos(
  dataDir: string,
  projectId: string,
): Promise<ProjectMountedRepo[]> {
  const reposDir = projectReposDir(dataDir, projectId)
  const caps = resolveRepoTreeCaps()
  const out: ProjectMountedRepo[] = []
  for (const mountPath of listMountedRepos(reposDir)) {
    const fullName = mountPath.slice('/repos/'.length)
    const { owner, repo } = parseRepoFullName(fullName)
    const repoDir = join(reposDir, owner, repo)
    let updatedAt: number
    try {
      updatedAt = Math.round((await fsp.lstat(repoDir)).mtimeMs)
    } catch (err) {
      // Concurrently unlinked between enumeration and stat: drop it; any other failure surfaces.
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') continue
      throw err
    }
    const [{ branch, commitSha }, sizeBytes] = await Promise.all([
      readRepoGitHeadInfo(repoDir),
      measureMountedRepoBytes(repoDir, fullName, caps),
    ])
    out.push({ fullName, mountPath, branch, commitSha, sizeBytes, updatedAt })
  }
  return out
}

export function unlinkProjectMountedRepoUnlocked(
  dataDir: string,
  projectId: string,
  repoSlug: string,
  _options: UnlinkMountedRepoOptions = {},
): UnlinkMountedRepoResult {
  const reposDir = projectReposDir(dataDir, projectId)
  const { fullName, owner, repo } = parseRepoFullName(repoSlug)

  if (!existsSync(reposDir)) {
    return { unlinked: false, fullName }
  }
  const rootStat = lstatSync(reposDir)
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new Error('Invalid project repository root directory.')
  }
  const resolvedRoot = realpathSync(reposDir)
  const ownerDir = join(resolvedRoot, owner)
  const targetDir = join(ownerDir, repo)

  if (
    !resolve(ownerDir).startsWith(resolvedRoot + sep) ||
    !resolve(targetDir).startsWith(resolvedRoot + sep) ||
    relative(resolvedRoot, targetDir) !== join(owner, repo)
  ) {
    throw new Error(`Repository path escapes project root: "${repoSlug}".`)
  }

  let ownerStat
  try {
    ownerStat = lstatSync(ownerDir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return { unlinked: false, fullName }
    }
    throw err
  }
  if (ownerStat.isSymbolicLink() || !ownerStat.isDirectory()) {
    throw new Error(`Refusing to unlink inside invalid owner path: "${owner}".`)
  }
  const realOwner = realpathSync(ownerDir)
  if (!realOwner.startsWith(resolvedRoot + sep)) {
    throw new Error(`Repository owner path escapes project root: "${owner}".`)
  }

  let targetStat
  try {
    targetStat = lstatSync(targetDir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return { unlinked: false, fullName }
    }
    throw err
  }
  if (targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
    throw new Error(`Refusing to unlink non-directory or symlinked repository path: "${fullName}".`)
  }
  const realTarget = realpathSync(targetDir)
  if (
    !realTarget.startsWith(resolvedRoot + sep) ||
    relative(resolvedRoot, realTarget) !== join(owner, repo)
  ) {
    throw new Error(`Resolved repository path escapes project root: "${fullName}".`)
  }

  // The staging and backup folders of this repo go first: without its checkout, a backup is kept as the last copy.
  for (const name of readdirSync(ownerDir)) {
    const orphanPath = join(ownerDir, name)
    if (
      (name.startsWith('.tmp-') || name.startsWith('.old-')) &&
      repoOfStagingDir(name) === repo &&
      !activeStagingDirs.has(resolve(orphanPath))
    ) {
      rmSync(orphanPath, { recursive: true, force: true })
    }
  }
  rmSync(targetDir, { recursive: true, force: true })
  try {
    if (readdirSync(ownerDir).length === 0) {
      rmdirSync(ownerDir)
    }
  } catch {
    // Best-effort cleanup of an empty owner directory.
  }
  return { unlinked: true, fullName }
}

/**
 * Unlink (delete) a single mounted repository checkout under `repos/<projectId>/<owner>/<repo>`.
 * Strictly enforces path containment and rejects unlink while a concurrent sync holds the per-repo lock.
 * Safe during active runs because worker containers mount immutable per-run snapshots.
 */
export function unlinkProjectMountedRepo(
  dataDir: string,
  projectId: string,
  repoSlug: string,
  options: UnlinkMountedRepoOptions = {},
): UnlinkMountedRepoResult {
  const reposDir = projectReposDir(dataDir, projectId)
  const { fullName } = parseRepoFullName(repoSlug)
  if (isRepoOperationLocked(reposDir, fullName)) {
    throw new RepoWorkspaceBusyError(
      'REPO_SYNC_IN_PROGRESS',
      `Repository "${fullName}" currently has a sync or unlink operation in progress. Wait for it to finish and try again.`,
    )
  }
  return unlinkProjectMountedRepoUnlocked(dataDir, projectId, repoSlug, options)
}

/**
 * Async locked variant of `unlinkProjectMountedRepo` that serializes cleanly against concurrent clones/resyncs.
 */
export async function unlinkProjectMountedRepoLocked(
  dataDir: string,
  projectId: string,
  repoSlug: string,
  options: UnlinkMountedRepoOptions & { signal?: AbortSignal } = {},
): Promise<UnlinkMountedRepoResult> {
  const reposDir = projectReposDir(dataDir, projectId)
  return await withRepoOperationLock(
    reposDir,
    repoSlug,
    () => unlinkProjectMountedRepoUnlocked(dataDir, projectId, repoSlug, options),
    options.signal ? { signal: options.signal } : {},
  )
}
