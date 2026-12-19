/**
 * Single-owner pid-file claim (shared by scripts/ci-auto-heal.mjs and scripts/lib/post-merge-p0-dispatch.mts).
 *
 * Built on the one lock-file primitive (scripts/lib/file-lock.mts): the claim `<pid>\n` is published create-only
 * (temp file + hard link, never observable empty), and every removal or replacement — dead-holder reclaim, release,
 * transfer — re-judges the claim on disk under the shared reclaim guard. Two reclaimers of one dead holder can never
 * both win, and nothing ever puts back a claim it took. Callers decide what "alive" means through `isAlive`
 * (default: `kill(pid, 0)` liveness).
 */
import { mkdirSync } from 'node:fs'
import { createLockFile, readLockFile, removeLockIf, replaceLockIf } from './file-lock.mts'

export interface PidLockPaths {
  readonly stateDir: string
  readonly pidFile: string
}
export type IsAlive = (pid: number) => boolean

/** `kill(pid, 0)` liveness: EPERM means the process exists under another uid (alive). */
export function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === 'EPERM'
  }
}

const parseHolder = (text: string | null): number =>
  text === null ? Number.NaN : Number(text.trim())

/** Current holder pid, or NaN when the pid file is missing or unparsable. */
export function readPidLockHolder(pidFile: string): number {
  return parseHolder(readLockFile(pidFile)?.text ?? null)
}

export function acquirePidLock(
  paths: PidLockPaths,
  { pid = process.pid, isAlive = pidAlive }: { pid?: number; isAlive?: IsAlive } = {},
): boolean {
  mkdirSync(paths.stateDir, { recursive: true })
  const live = (holder: number) => Number.isInteger(holder) && holder > 0 && isAlive(holder)
  for (let attempt = 0; attempt < 2; attempt++) {
    if (createLockFile(paths.pidFile, `${pid}\n`)) return true
    const holder = readPidLockHolder(paths.pidFile)
    if (holder === pid) return true
    if (live(holder)) return false
    // Dead or unparsable holder: reclaim it only if it is still a dead foreign claim under the guard.
    removeLockIf(paths.pidFile, cur => {
      const h = parseHolder(cur.text)
      return h !== pid && !live(h)
    })
  }
  return false
}

/** Hand a held claim to another process (e.g. the detached worker the claimant just spawned); atomic replace. */
export function transferPidLock(
  paths: PidLockPaths,
  { from, to }: { from: number; to: number },
): boolean {
  return replaceLockIf(paths.pidFile, cur => parseHolder(cur.text) === from, `${to}\n`)
}

/** Release the claim only when `pid` still owns it. */
export function releasePidLock(paths: PidLockPaths, { pid = process.pid } = {}): void {
  removeLockIf(paths.pidFile, cur => parseHolder(cur.text) === pid)
}
