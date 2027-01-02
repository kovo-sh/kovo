/** `--repo` read-only mount staging + `--diff-base` scope (used by `scripts/lib/cli-scan.ts`). */
import { execFileSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
} from 'node:fs'
import { basename, join } from 'node:path'
import { err, ok, type Result } from '../../src/server/core/fx/result.ts'
import { composeSafeCpFilter } from '../../src/server/core/safe-cp-filter.ts'

export function computeGitDiffScope(
  repoPath: string,
  diffBase: string,
): { diffBase: string; changedFiles: string[] } {
  if (!/^[a-zA-Z0-9._/@^~-]+$/.test(diffBase) || diffBase.startsWith('-')) {
    throw new Error(`Invalid --diff-base git ref: "${diffBase}"`)
  }
  if (!existsSync(repoPath) || !statSync(repoPath).isDirectory()) {
    throw new Error(`Repository path does not exist: ${repoPath}`)
  }
  const stdout = execFileSync('git', ['diff', '--name-only', `${diffBase}...HEAD`], {
    cwd: repoPath,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 15_000,
  })
  const changedFiles = stdout
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
  return { diffBase, changedFiles }
}

/**
 * Skip symlinks when copying a repository into the project's read-only mount. A repository can
 * contain a link to /etc/passwd or to a directory outside the tree; following it would make the
 * host read/write through the link when the copy later serves scans or patch checks.
 */
function isNonSymlinkCopyEntry(src: string): boolean {
  try {
    return !lstatSync(src).isSymbolicLink()
  } catch {
    return false
  }
}

/** Defense in depth: the name of a link that slipped through the copy filter (e.g. a race). */
function symlinkUnder(root: string): string | null {
  const stack: string[] = [root]
  while (stack.length > 0) {
    const dir = stack.pop()!
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      const st = lstatSync(full)
      if (st.isSymbolicLink()) {
        return entry.name
      }
      if (st.isDirectory()) stack.push(full)
    }
  }
  return null
}

/** Owner segment for CLI `--repo` mounts: `listMountedRepos()` expects `<owner>/<repo>` (2 levels deep). */
export const CLI_LOCAL_REPO_OWNER = 'local'

/** Sanitize a source directory basename into a `listMountedRepos()`-safe segment (`[a-zA-Z0-9._-]{1,128}`, no dot prefix). */
export function cliLocalRepoName(repoPath: string): string {
  const name = basename(repoPath)
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 120)
  return name || 'repo'
}

/** An error of the file system (`EACCES`, `ENOSPC`, ...) or of `cpSync`'s own look at the two folders; else it is a bug. */
function isFileSystemRefusal(error: unknown): error is NodeJS.ErrnoException {
  if (!(error instanceof Error)) return false
  const { code, syscall } = error as NodeJS.ErrnoException
  return syscall !== undefined || code?.startsWith('ERR_FS_CP_') === true
}

/** A `--repo` folder that was not copied: it is not there, the file system refused it, or its copy holds a link. */
export interface RepoNotCopied {
  readonly message: string
  /** What the file system said, if it was that. */
  readonly cause?: Error
}

/**
 * Stage each `--repo <dir>` as a read-only copy at `<destReposDir>/local/<safeName>` (two levels deep, matching
 * the `<owner>/<repo>` layout `listMountedRepos()` / `resolveV9RepoDir()` read). Returns `local/<safeName>` per repo.
 * A `destReposDir` that cannot be made is no fault of a repo, and is thrown.
 */
export function mountLocalReposReadOnlyCopy(
  repos: readonly string[],
  destReposDir: string,
): Result<string[], RepoNotCopied> {
  const ownerDir = join(destReposDir, CLI_LOCAL_REPO_OWNER)
  mkdirSync(ownerDir, { recursive: true, mode: 0o700 })
  const mountedNames: string[] = []
  const used = new Set<string>()
  for (const repoPath of repos) {
    try {
      if (!existsSync(repoPath) || !statSync(repoPath).isDirectory())
        return err({ message: `Repository directory does not exist: ${repoPath}` })
      const repoReal = realpathSync(repoPath)
      const base = cliLocalRepoName(repoReal)
      let name = base
      for (let n = 2; used.has(name.toLowerCase()); n += 1) name = `${base}-${n}`
      used.add(name.toLowerCase())
      const target = join(ownerDir, name)
      cpSync(repoReal, target, {
        recursive: true,
        dereference: false,
        verbatimSymlinks: false,
        filter: composeSafeCpFilter(repoReal, src => {
          const base = basename(src)
          if (base === '.git' || base === 'node_modules' || /^\.env(?:\..+)?$/i.test(base))
            return false
          return isNonSymlinkCopyEntry(src)
        }),
      })
      const link = symlinkUnder(target)
      if (link !== null) {
        rmSync(target, { recursive: true, force: true })
        return err({ message: `Refusing to mount repository copy containing a symlink: ${link}` })
      }
      mountedNames.push(`${CLI_LOCAL_REPO_OWNER}/${name}`)
    } catch (error) {
      if (!isFileSystemRefusal(error)) throw error
      return err({ message: error.message, cause: error })
    }
  }
  return ok(mountedNames)
}
