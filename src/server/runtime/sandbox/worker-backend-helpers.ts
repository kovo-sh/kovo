/**
 * Worker backend host helpers (Council 15 split of `worker-backend.ts`): bounded read-only `/repos` staging
 * (quota-enforced, secret-stripping snapshot copies). Config-free: callers pass `env` / `WorkerHost` explicitly
 * (the facade binds the host environment and live-resource ledger).
 */
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
} from 'node:fs'
import { isAbsolute, join, posix, relative, sep } from 'node:path'
import { tmpdir } from 'node:os'
import { isSensitiveRepoPath } from '../../core/repo-sensitive-filter.ts'
import { REPO_STAGE_BYTES_ENV_CEILING_BYTES } from '../../run-safety-budgets.ts'
import { stagedRepoModes } from './mount-manifest.ts'
import type { StageReposLimits, WorkerHost } from './worker-backend-types.ts'

export const DEFAULT_MAX_STAGE_BYTES = 1024 * 1024 * 1024
const MAX_STAGE_BYTES_ENV_CEILING = REPO_STAGE_BYTES_ENV_CEILING_BYTES
// kovo-cap: physical:REPO_STAGING_INODE_GUARD — staged file count bounds scratch-disk inodes per snapshot.
export const DEFAULT_MAX_STAGE_FILES = 50_000

export class RepoStagingQuotaExceededError extends Error {
  readonly code: 'REPO_STAGING_BYTES_EXCEEDED' | 'REPO_STAGING_FILES_EXCEEDED'
  readonly status = 413
  readonly limitKind: 'bytes' | 'files'
  readonly actual: number
  readonly limit: number
  readonly offendingPath: string | undefined

  constructor(
    limitKind: 'bytes' | 'files',
    actual: number,
    limit: number,
    offendingPath?: string,
  ) {
    const code =
      limitKind === 'bytes' ? 'REPO_STAGING_BYTES_EXCEEDED' : 'REPO_STAGING_FILES_EXCEEDED'
    const label = limitKind === 'bytes' ? 'staging byte cap' : 'staging file/inode cap'
    super(
      `Repository staging exceeded the ${label} (${actual} > ${limit} limit${offendingPath ? ` at "${offendingPath}"` : ''}).`,
    )
    this.name = 'RepoStagingQuotaExceededError'
    this.code = code
    this.limitKind = limitKind
    this.actual = actual
    this.limit = limit
    this.offendingPath = offendingPath
  }
}

function parsePositiveStageEnvInt(env: NodeJS.ProcessEnv, name: string): number | undefined {
  const raw = env[name]?.trim()
  if (!raw) return undefined
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.floor(parsed)
}

export function resolveStageLimits(options: StageReposLimits & { env: NodeJS.ProcessEnv }): {
  maxBytes: number
  maxFiles: number
  maxInodes: number
} {
  const env = options.env
  const envMaxBytes = parsePositiveStageEnvInt(env, 'KOVO_MAX_STAGE_REPO_BYTES')
  const cappedEnvMaxBytes =
    envMaxBytes !== undefined ? Math.min(envMaxBytes, MAX_STAGE_BYTES_ENV_CEILING) : undefined
  const maxBytes = Math.max(
    1,
    Math.floor(options.maxBytes ?? cappedEnvMaxBytes ?? DEFAULT_MAX_STAGE_BYTES),
  )
  const maxFiles = Math.max(
    1,
    Math.floor(
      options.maxFiles ??
        parsePositiveStageEnvInt(env, 'KOVO_MAX_STAGE_REPO_FILES') ??
        DEFAULT_MAX_STAGE_FILES,
    ),
  )
  const maxInodes = Math.max(maxFiles, Math.floor(options.maxInodes ?? maxFiles * 2))
  return { maxBytes, maxFiles, maxInodes }
}

function resolveStageReposBaseDir(stageDirMode: number, env: NodeJS.ProcessEnv): string {
  const containerScratch = env.KOVO_CONTAINER_SCRATCH_DIR?.trim()
  if (
    containerScratch &&
    isAbsolute(containerScratch) &&
    !/[\0,\r\n]/.test(containerScratch) &&
    posix.resolve(containerScratch) !== '/'
  ) {
    mkdirSync(containerScratch, { recursive: true, mode: stageDirMode })
    return containerScratch
  }
  const dataDir = env.KOVO_DATA_DIR?.trim()
  if (dataDir && !/[\0,\r\n]/.test(dataDir)) {
    const scratchBase = join(dataDir, 'scratch')
    mkdirSync(scratchBase, { recursive: true, mode: stageDirMode })
    return scratchBase
  }
  return tmpdir()
}

export function stageReadableReposTree(
  host: WorkerHost,
  resolvedRoot: string,
  targetDir?: string,
  options?: StageReposLimits & {
    env?: NodeJS.ProcessEnv
    onTargetResolved?: (mountDir: string) => void
  },
): { mountDir: string; stagedBytes: number; stagedFiles: number } {
  const { dir: stageDirMode, file: stageFileMode } = stagedRepoModes()
  const env = options?.env ?? host.env
  const { maxBytes, maxFiles, maxInodes } = resolveStageLimits({ ...options, env })
  let mountDir: string
  let createdTargetDir = false
  if (targetDir) {
    if (existsSync(targetDir)) {
      const targetStat = lstatSync(targetDir)
      if (targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
        throw new Error('Staging target path must be a directory.')
      }
      if (readdirSync(targetDir).length > 0) {
        throw new Error('Refusing to stage repository into non-empty target directory.')
      }
      mountDir = realpathSync(targetDir)
      createdTargetDir = false
    } else {
      mkdirSync(targetDir, { recursive: false, mode: stageDirMode })
      chmodSync(targetDir, stageDirMode)
      mountDir = realpathSync(targetDir)
      createdTargetDir = true
    }
  } else {
    const stageBase = resolveStageReposBaseDir(stageDirMode, env)
    const rawStageDir = mkdtempSync(join(stageBase, 'kovo-repos-'))
    chmodSync(rawStageDir, stageDirMode)
    mountDir = realpathSync(rawStageDir)
    createdTargetDir = true
  }

  options?.onTargetResolved?.(mountDir)
  let stagedBytes = 0
  let stagedFiles = 0
  let stagedInodes = 0
  const createdChildren: string[] = []

  const copyDir = (srcDir: string, dstDir: string) => {
    for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
      const srcChild = join(srcDir, entry.name)
      const st = lstatSync(srcChild)
      if (st.isSymbolicLink()) continue
      const relPosix = relative(resolvedRoot, srcChild).split(sep).join('/')
      if (st.isDirectory()) {
        const nameLower = entry.name.toLowerCase()
        // Skip `.git` directories so multi-hundred-MB git object stores never exhaust scratch disk/inodes.
        if (nameLower === 'node_modules' || nameLower === '.git') continue
        if (isSensitiveRepoPath(relPosix)) continue
        stagedInodes += 1
        if (stagedInodes > maxInodes) {
          throw new RepoStagingQuotaExceededError('files', stagedInodes, maxInodes, relPosix)
        }
        const dstChild = join(dstDir, entry.name)
        mkdirSync(dstChild)
        if (dstDir === mountDir) createdChildren.push(dstChild)
        chmodSync(dstChild, stageDirMode)
        copyDir(srcChild, dstChild)
      } else if (st.isFile()) {
        if (isSensitiveRepoPath(relPosix)) continue
        if (stagedFiles + 1 > maxFiles) {
          throw new RepoStagingQuotaExceededError('files', stagedFiles + 1, maxFiles, relPosix)
        }
        if (stagedInodes + 1 > maxInodes) {
          throw new RepoStagingQuotaExceededError('files', stagedInodes + 1, maxInodes, relPosix)
        }
        if (stagedBytes + st.size > maxBytes) {
          throw new RepoStagingQuotaExceededError(
            'bytes',
            stagedBytes + st.size,
            maxBytes,
            relPosix,
          )
        }
        const dstChild = join(dstDir, entry.name)
        if (dstDir === mountDir) createdChildren.push(dstChild)
        copyFileSync(srcChild, dstChild)
        chmodSync(dstChild, stageFileMode)
        const copiedStat = lstatSync(dstChild)
        stagedFiles += 1
        stagedInodes += 1
        stagedBytes += copiedStat.size
        if (stagedBytes > maxBytes) {
          throw new RepoStagingQuotaExceededError('bytes', stagedBytes, maxBytes, relPosix)
        }
      }
    }
  }

  try {
    copyDir(resolvedRoot, mountDir)
  } catch (error) {
    if (createdTargetDir) {
      host.liveStagedRepoDirs.delete(mountDir)
      try {
        rmSync(mountDir, { recursive: true, force: true })
      } catch {
        /* ignore */
      }
    } else {
      // Never delete a pre-existing directory this call did not create; clean only our partial children.
      for (const child of createdChildren) {
        try {
          rmSync(child, { recursive: true, force: true })
        } catch {
          /* ignore */
        }
      }
    }
    throw error
  }
  return { mountDir, stagedBytes, stagedFiles }
}
