/**
 * Pre-filtered repository tree staged for a read-only (`:ro`) `/repos` bind mount, so container `rg --json` / `jq` /
 * `ast-grep` and the host `search_repo` scanner only ever see a secret-free tree:
 *   - every path matching the canonical `isSensitiveRepoPath` filter (`.env*`, private keys, `.netrc`, credential
 *     files, `.git/` incl. `.git/config`) is excluded — never copied, never linked to;
 *   - a symlink is recreated only when its target resolves INSIDE `srcDir` to a non-sensitive path (as a relative
 *     link into the staged tree); escaping, dangling, and secret-targeting links are excluded;
 *   - files are copied from a descriptor opened `O_NOFOLLOW` and checked with `fstat` (`openRegularFile`), so a file
 *     swapped for a symlink or FIFO mid-walk is never followed or blocked on;
 *   - modes are pinned with an explicit `chmod` (`stagedRepoModes`), so a `umask 077` host still yields a tree
 *     container UID 10001 can read;
 *   - the registered repo-staging budgets (`resolveStageLimits`: bytes / files / inodes / depth) fail closed with
 *     `RepoStagingQuotaExceededError`, and a failed stage leaves no partial tree behind.
 * Emits `sandbox.repo_mount.staged` (counts only — never paths or content).
 */
import { channel } from 'node:diagnostics_channel'
import { closeSync, createReadStream, createWriteStream } from 'node:fs'
import { chmod, lstat, mkdir, readdir, realpath, rm, symlink, writeFile } from 'node:fs/promises'
import { dirname, isAbsolute, join, relative, sep } from 'node:path'
import { pipeline } from 'node:stream/promises'
import { openRegularFile } from '../../core/fs/read-regular-file.ts'
import { isSensitiveRepoPath } from '../../core/repo-sensitive-filter.ts'
import { stagedRepoModes } from './mount-manifest.ts'
import { RepoStagingQuotaExceededError, resolveStageLimits } from './worker-backend-helpers.ts'
import type { StageReposLimits } from './worker-backend-types.ts'

const repoMountStaged = channel('sandbox.repo_mount.staged')
/** Dependency trees are noise, not secrets: never staged (the container stager and scanner skip them too). */
const DEPENDENCY_DIR = 'node_modules'

/** `mkdir` / `open` modes are masked by the host umask (`077` -> `0700` / `0600`): always pin them explicitly. */
async function mkdirPinned(path: string): Promise<void> {
  const { dir } = stagedRepoModes()
  await mkdir(path, { mode: dir })
  await chmod(path, dir)
}

export interface FilteredRepoMountStage {
  /** Real path of the staged tree, ready to bind-mount read-only at `/repos`. */
  readonly mountDir: string
  readonly stagedFiles: number
  readonly stagedBytes: number
  readonly stagedSymlinks: number
  /** Paths (or symlinks targeting paths) matching `isSensitiveRepoPath`. */
  readonly excludedSensitive: number
  /** Symlinks escaping `srcDir` or dangling. */
  readonly excludedSymlinks: number
  /** Dependency dirs and non-regular entries (FIFOs, sockets, devices). */
  readonly excludedOther: number
}

export type FilteredRepoMountOptions = StageReposLimits & { readonly env?: NodeJS.ProcessEnv }

function isInTree(rel: string): boolean {
  return rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`))
}

async function prepareDest(destDir: string): Promise<{ mountDir: string; created: boolean }> {
  const existing = await lstat(destDir).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return null
    throw error
  })
  if (existing) {
    if (existing.isSymbolicLink() || !existing.isDirectory()) {
      throw new Error('Repo mount staging target must be a directory.')
    }
    if ((await readdir(destDir)).length > 0) {
      throw new Error('Refusing to stage a repo mount into a non-empty directory.')
    }
    await chmod(destDir, stagedRepoModes().dir)
    return { mountDir: await realpath(destDir), created: false }
  }
  await mkdirPinned(destDir)
  return { mountDir: await realpath(destDir), created: true }
}

/** Stage `srcDir` into `destDir` (absent or empty) as a filtered tree for a read-only bind mount. */
export async function stageFilteredRepoMount(
  srcDir: string,
  destDir: string,
  options: FilteredRepoMountOptions = {},
): Promise<FilteredRepoMountStage> {
  const { maxBytes, maxFiles, maxInodes, maxDepth } = resolveStageLimits({
    ...options,
    env: options.env ?? {},
  })
  const fileMode = stagedRepoModes().file
  const root = await realpath(srcDir)
  if (!(await lstat(root)).isDirectory()) throw new Error('Repo mount source must be a directory.')
  const { mountDir, created } = await prepareDest(destDir)
  const counts = {
    stagedFiles: 0,
    stagedBytes: 0,
    stagedSymlinks: 0,
    excludedSensitive: 0,
    excludedSymlinks: 0,
    excludedOther: 0,
  }
  let inodes = 0
  const takeInode = (rel: string): void => {
    inodes += 1
    if (inodes > maxInodes) throw new RepoStagingQuotaExceededError('files', inodes, maxInodes, rel)
  }

  const stageSymlink = async (srcChild: string, rel: string, dstChild: string): Promise<void> => {
    let target: string
    try {
      target = await realpath(srcChild)
    } catch (error) {
      // Dangling or looping link: nothing in-tree to point at, so it is excluded (and counted), never followed.
      if (!['ENOENT', 'ELOOP', 'ENOTDIR'].includes((error as NodeJS.ErrnoException).code ?? '')) {
        throw error
      }
      counts.excludedSymlinks += 1
      return
    }
    const targetRel = relative(root, target)
    if (!isInTree(targetRel)) {
      counts.excludedSymlinks += 1
      return
    }
    const targetPosix = targetRel.split(sep).join('/')
    if (isSensitiveRepoPath(targetPosix)) {
      counts.excludedSensitive += 1
      return
    }
    takeInode(rel)
    await symlink(relative(dirname(dstChild), join(mountDir, targetRel)) || '.', dstChild)
    counts.stagedSymlinks += 1
  }

  const stageFile = async (srcChild: string, rel: string, dstChild: string): Promise<void> => {
    if (counts.stagedFiles + 1 > maxFiles) {
      throw new RepoStagingQuotaExceededError('files', counts.stagedFiles + 1, maxFiles, rel)
    }
    const opened = openRegularFile(srcChild, {
      admit: size => counts.stagedBytes + size <= maxBytes,
    })
    if (!opened.ok) {
      if (opened.reason === 'budget_denied') {
        throw new RepoStagingQuotaExceededError(
          'bytes',
          counts.stagedBytes + (opened.size ?? 0),
          maxBytes,
          rel,
        )
      }
      if (opened.reason === 'symlink') counts.excludedSymlinks += 1
      else if (opened.reason === 'not_regular' || opened.reason === 'not_found')
        counts.excludedOther += 1
      else
        throw new Error(
          `Repo mount staging could not read '${rel}' (${opened.reason}: ${opened.code ?? ''}).`,
        )
      return
    }
    takeInode(rel)
    if (opened.size === 0) {
      closeSync(opened.fd)
      await writeFile(dstChild, '', { flag: 'wx', mode: fileMode })
    } else {
      // Copy exactly the fstat'd size from the opened descriptor: a file growing mid-copy cannot exceed the budget.
      await pipeline(
        createReadStream('', { fd: opened.fd, start: 0, end: opened.size - 1 }),
        createWriteStream(dstChild, { flags: 'wx', mode: fileMode }),
      )
    }
    await chmod(dstChild, fileMode)
    counts.stagedFiles += 1
    counts.stagedBytes += (await lstat(dstChild)).size
  }

  const stageDir = async (srcAbs: string, relPrefix: string, dstAbs: string, depth: number) => {
    const entries = (await readdir(srcAbs, { withFileTypes: true })).sort((a, b) =>
      a.name.localeCompare(b.name),
    )
    for (const entry of entries) {
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name
      if (isSensitiveRepoPath(rel)) {
        counts.excludedSensitive += 1
        continue
      }
      const srcChild = join(srcAbs, entry.name)
      const dstChild = join(dstAbs, entry.name)
      const st = await lstat(srcChild)
      if (st.isSymbolicLink()) await stageSymlink(srcChild, rel, dstChild)
      else if (st.isDirectory()) {
        if (entry.name.toLowerCase() === DEPENDENCY_DIR) {
          counts.excludedOther += 1
          continue
        }
        if (depth + 1 > maxDepth) {
          throw new RepoStagingQuotaExceededError('depth', depth + 1, maxDepth, rel)
        }
        takeInode(rel)
        await mkdirPinned(dstChild)
        await stageDir(srcChild, rel, dstChild, depth + 1)
      } else if (st.isFile()) await stageFile(srcChild, rel, dstChild)
      else counts.excludedOther += 1
    }
  }

  try {
    await stageDir(root, '', mountDir, 0)
  } catch (error) {
    // Fail closed with no partial tree: drop what this call created (the whole dir, or the children it added).
    const targets = created
      ? [mountDir]
      : (await readdir(mountDir)).map(name => join(mountDir, name))
    await Promise.all(targets.map(t => rm(t, { recursive: true, force: true })))
    throw error
  }
  repoMountStaged.publish({ ...counts })
  return { mountDir, ...counts }
}
