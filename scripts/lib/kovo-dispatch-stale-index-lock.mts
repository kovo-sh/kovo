/**
 * Stale `index.lock` preflight for the kovo-dispatch auto-repair rebase (`rebaseStreamOntoMain`).
 *
 * A crashed or SIGKILLed git leaves an empty `<gitdir>/index.lock` behind; every later index-writing git command in
 * that worktree (the repair `git rebase main`) then fails. Before the rebase, the lock is classified:
 *
 *   absent       nothing to do.
 *   stale        no live git process works in the worktree / git dir AND the lock is older than
 *                `STALE_INDEX_LOCK_MIN_AGE_MS`: removed and logged `STALE_INDEX_LOCK_CLEARED path=... age_ms=...`.
 *   blocking     a live git process holds it, it is too young to call stale, or liveness cannot be verified
 *                (no `/proc`): the caller must stop with the returned reason, never rebase around it.
 */
import { readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync } from 'node:fs'
import { sep } from 'node:path'

/** A lock younger than this may belong to a git that is just starting or exiting; never removed. */
export const STALE_INDEX_LOCK_MIN_AGE_MS = 5 * 60_000

export type GitRunner = (
  cwd: string,
  args: readonly string[],
) => { readonly code: number; readonly stdout: string; readonly stderr?: string }

export type IndexLockPreflight =
  | {
      readonly ok: true
      readonly cleared: { readonly path: string; readonly ageMs: number } | null
    }
  | { readonly ok: false; readonly reason: string }

export interface IndexLockPreflightInput {
  readonly worktree: string
  readonly git: GitRunner
  readonly say: (line: string) => void
}

const isWithin = (path: string, root: string): boolean =>
  path === root || path.startsWith(root.endsWith(sep) ? root : `${root}${sep}`)

function errnoOf(err: unknown): string | undefined {
  return err instanceof Error && 'code' in err ? String(err.code) : undefined
}

/**
 * PIDs of live `git` processes whose cwd is inside `roots` (`git -C <dir>` chdirs, so the cwd is the worktree).
 * Processes that vanish mid-scan or belong to another user (unreadable cwd) are skipped; an absent `/proc` throws.
 */
function liveGitPidsUnder(roots: readonly string[]): number[] {
  const procRoot = '/proc'
  const pids: number[] = []
  for (const entry of readdirSync(procRoot)) {
    if (!/^\d+$/.test(entry)) continue
    try {
      if (readFileSync(`${procRoot}/${entry}/comm`, 'utf8').trim() !== 'git') continue
      const cwd = readlinkSync(`${procRoot}/${entry}/cwd`)
      if (roots.some(r => isWithin(cwd, r))) pids.push(Number(entry))
    } catch (err) {
      const code = errnoOf(err)
      if (code === 'ENOENT' || code === 'ESRCH' || code === 'EACCES' || code === 'EPERM') continue
      throw err
    }
  }
  return pids
}

/** Classify (and, when provably stale, remove) the worktree's `index.lock` before an auto-repair rebase/merge. */
export function preflightIndexLock(input: IndexLockPreflightInput): IndexLockPreflight {
  const { worktree, git, say } = input
  const gitDirRun = git(worktree, ['rev-parse', '--absolute-git-dir'])
  if (gitDirRun.code !== 0)
    return { ok: false, reason: `git dir unresolvable: ${gitDirRun.stderr ?? ''}`.trim() }
  const gitDir = gitDirRun.stdout.trim()
  const path = `${gitDir}/index.lock`
  let mtimeMs: number
  try {
    mtimeMs = statSync(path).mtimeMs
  } catch (err) {
    if (errnoOf(err) === 'ENOENT') return { ok: true, cleared: null }
    throw err
  }
  const ageMs = Math.max(0, Math.round(Date.now() - mtimeMs))
  let pids: number[]
  try {
    pids = liveGitPidsUnder([realpathSync(worktree), realpathSync(gitDir)])
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    return { ok: false, reason: `index.lock ${path} liveness unverifiable (${why})` }
  }
  if (pids.length > 0)
    return {
      ok: false,
      reason: `index.lock ${path} held by live git pid=${pids.join(',')} age_ms=${ageMs}`,
    }
  if (ageMs < STALE_INDEX_LOCK_MIN_AGE_MS)
    return {
      ok: false,
      reason: `index.lock ${path} too young to clear (age_ms=${ageMs} < ${STALE_INDEX_LOCK_MIN_AGE_MS})`,
    }
  rmSync(path)
  say(`[kovo-dispatch] STALE_INDEX_LOCK_CLEARED path=${path} age_ms=${ageMs}`)
  return { ok: true, cleared: { path, ageMs } }
}
