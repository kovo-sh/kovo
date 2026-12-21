import {
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  openSync,
  readFileSync,
  readdirSync,
  realpathSync,
} from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'
import { isSecretWorkspacePath } from '../../../core/fs/secret-workspace-path.ts'
import { isTextFile } from '../../repo-topology.ts'
import {
  listMountedRepos,
  type StaticWorkspaceSnapshot,
} from '../../../static-workspace-snapshot.ts'

const SKIP_DIRS: Readonly<Record<string, true>> = {
  'node_modules': true,
  '.git': true,
  '.next': true,
  'dist': true,
  'build': true,
  'out': true,
  'coverage': true,
  'vendor': true,
  '__pycache__': true,
  '.venv': true,
  'venv': true,
  'target': true,
  '.gradle': true,
  '.idea': true,
}

const NO_FOLLOW = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0

/**
 * True when `candidate` resolves inside `rootReal`. Repo trees may contain directories replaced
 * by links between the lstat and the read; canonicalising each directory keeps the walker contained.
 */
function isRealPathUnder(rootReal: string, candidate: string): boolean {
  try {
    const real = realpathSync(candidate)
    const rel = relative(rootReal, real)
    return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
  } catch {
    return false
  }
}

/**
 * Read a repo file only when it is a regular file that is not a symlink. `O_NOFOLLOW` closes the
 * lstat/read race, so a manifest-shaped link to /etc/passwd is never dereferenced.
 */
export function readRepoRegularFile(path: string, maxBytes = 256 * 1024): string | null {
  let fd: number | undefined
  try {
    const st = lstatSync(path)
    if (!st.isFile() || st.size > maxBytes) return null
    fd = openSync(path, fsConstants.O_RDONLY | NO_FOLLOW)
    return readFileSync(fd, 'utf8')
  } catch {
    return null
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd)
      } catch {
        /* already closed */
      }
    }
  }
}

/**
 * Language-agnostic file admission: any non-secret text file (no NUL byte in the sniff window), whatever its stack. A
 * file that vanishes or becomes unreadable between `lstat` and the sniff is skipped like any other unreadable entry.
 */
function isRepoTextFile(rootReal: string, full: string): boolean {
  if (isSecretWorkspacePath(relative(rootReal, full).split(sep).join('/'))) return false
  try {
    return isTextFile(full)
  } catch {
    return false // unreadable entry: same skip as an unlistable dir / failed lstat above
  }
}

// Wall-clock / OOM ceiling on the phase-0 repo walk (large TS monorepos exceed 20k files); never a recall cap.
// kovo-cap: physical:PHASE0_REPO_WALK_OOM_GUARD
const PHASE0_REPO_WALK_MAX_FILES = 100_000

export function walkRepoFiles(rootDir: string, maxFiles = PHASE0_REPO_WALK_MAX_FILES): string[] {
  const out: string[] = []
  let rootReal: string
  try {
    rootReal = realpathSync(rootDir)
  } catch {
    return out
  }
  const stack: string[] = [rootReal]
  while (stack.length > 0 && out.length < maxFiles) {
    const dir = stack.pop()!
    let entries: string[]
    try {
      entries = readdirSync(dir)
    } catch {
      continue
    }
    for (const name of entries) {
      if (out.length >= maxFiles) break
      if (Object.hasOwn(SKIP_DIRS, name) || name.startsWith('.git')) continue
      const full = join(dir, name)
      let st
      try {
        st = lstatSync(full)
      } catch {
        continue
      }
      // Never traverse or read through a symlink: it can point at host files outside /repos.
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (isRealPathUnder(rootReal, full)) stack.push(full)
      } else if (st.isFile() && st.size <= 256 * 1024 && isRepoTextFile(rootReal, full)) {
        out.push(full)
      }
    }
  }
  return out
}

/** Mounted repos as `owner/repo` (snapshot list when present, else the repos-dir listing without the `/repos/` mount root). */
export function phase0MountedRepos(
  reposDir: string | undefined,
  snapshot: StaticWorkspaceSnapshot | undefined,
): readonly string[] {
  return (
    snapshot?.mountedRepos ??
    (reposDir ? listMountedRepos(reposDir).map(mounted => mounted.replace(/^\/repos\//, '')) : [])
  ) // `owner/repo`
}
