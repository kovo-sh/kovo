/**
 * The R3-05 review lane's repo reads (kovo-dispatch-kernel-review.mjs): the kernel manifest and what a branch changed,
 * trailed and points at since `main`. Every git or manifest failure is null or a throw (fail closed).
 */
import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'
import { KERNEL_MANIFEST_REL } from './kernel-lane.mts'
import type { SpawnFn } from './kovo-dispatch-review-commit.mts'

export const KERNEL_REVIEW_BASE = 'main'
type BranchReadOptions = { base?: string; spawnSync?: SpawnFn }

/** Kernel file set from a manifest JSON text; throws (fail closed) when missing/corrupt/empty. */
export function parseKernelManifest(text: string): Set<string> {
  const files: unknown = JSON.parse(text)?.files
  if (!Array.isArray(files) || files.length === 0 || files.some(f => typeof f !== 'string')) {
    throw new Error(`${KERNEL_MANIFEST_REL}: "files" must be a non-empty string array`)
  }
  return new Set(files)
}

export function loadKernelManifest(
  root: string,
  readFile: (path: string) => string = p => readFileSync(p, 'utf8'),
): Set<string> {
  return parseKernelManifest(readFile(join(root, KERNEL_MANIFEST_REL)))
}

/** Sorted changed paths that are confirmation-kernel files. */
export function kernelFilesTouched(
  changed: readonly string[],
  kernel: ReadonlySet<string>,
): string[] {
  return [...new Set(changed.map(p => p.trim()).filter(p => p && kernel.has(p)))].sort()
}

/**
 * Paths changed on `branch` since its merge-base with `base` (null when git fails). `--no-renames` reports a move as
 * delete + add, so a kernel file moved out of the kernel tree still names its old kernel path and needs review.
 */
export function branchChangedFiles(
  repoRoot: string,
  branch: string,
  { base = KERNEL_REVIEW_BASE, spawnSync = nodeSpawnSync }: BranchReadOptions = {},
): string[] | null {
  const r = spawnSync(
    'git',
    ['-C', repoRoot, 'diff', '--no-renames', '--name-only', `${base}...${branch}`],
    {
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    },
  )
  if (r.status !== 0) return null
  return String(r.stdout ?? '')
    .split('\n')
    .filter(Boolean)
}

/**
 * Distinct `Fixes:` trailer values on `branch` commits since `base` (log order, verbatim), parsed with the one
 * trailer grammar (`git-commit-trailers.mts`). null when git fails or the log is unparseable (fail closed).
 */
export function branchFixesTrailers(
  repoRoot: string,
  branch: string,
  { base = KERNEL_REVIEW_BASE, spawnSync = nodeSpawnSync }: BranchReadOptions = {},
): string[] | null {
  return branchTrailerValues(repoRoot, branch, 'Fixes', { base, spawnSync })
}

/** Distinct `<trailer>:` values on `branch` commits since `base`; null when git fails or the log is unparseable. */
export function branchTrailerValues(
  repoRoot: string,
  branch: string,
  trailer: string,
  { base = KERNEL_REVIEW_BASE, spawnSync }: { base?: string; spawnSync: SpawnFn },
): string[] | null {
  const r = spawnSync(
    'git',
    ['-C', repoRoot, 'log', ...COMMIT_BODY_LOG_ARGS, `${base}..${branch}`],
    {
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    },
  )
  if (r.status !== 0) return null
  const commits = parseCommitTrailerLog(String(r.stdout ?? ''), trailer)
  if (!commits) return null
  return [...new Set(commits.flatMap(c => c.values).filter(Boolean))]
}

/** Commit SHA of `refs/heads/<branch>`, or null when git fails. */
export function branchHeadSha(repoRoot: string, branch: string, spawnSync: SpawnFn): string | null {
  const args = ['-C', repoRoot, 'rev-parse', '--verify', `refs/heads/${branch}^{commit}`]
  const r = spawnSync('git', args, { encoding: 'utf8' })
  const sha = String(r.stdout ?? '').trim()
  return r.status === 0 && sha ? sha : null
}
