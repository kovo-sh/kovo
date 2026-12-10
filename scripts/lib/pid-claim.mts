/**
 * Single-owner pid-file claim (shared by scripts/ci-auto-heal.mjs and scripts/lib/post-merge-p0-dispatch.mts).
 *
 * `acquirePidLock` takes an atomic `openSync(pidFile, 'wx')` claim. A live foreign holder -> false; a dead or
 * unreadable holder is reclaimed once per call (then `wx` again, so two concurrent reclaimers cannot both win).
 * Callers decide what "alive" means through `isAlive` (default: `kill(pid, 0)` liveness).
 */
import { closeSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs'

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

/** Current holder pid, or NaN when the pid file is missing or torn. */
export function readPidLockHolder(pidFile: string): number {
  try {
    return Number(readFileSync(pidFile, 'utf8').trim())
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err
    return Number.NaN
  }
}

export function acquirePidLock(
  paths: PidLockPaths,
  { pid = process.pid, isAlive = pidAlive }: { pid?: number; isAlive?: IsAlive } = {},
): boolean {
  mkdirSync(paths.stateDir, { recursive: true })
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = openSync(paths.pidFile, 'wx', 0o600)
      try {
        writeFileSync(fd, `${pid}\n`)
      } finally {
        closeSync(fd)
      }
      return true
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') throw err
    }
    const holder = readPidLockHolder(paths.pidFile)
    if (holder === pid) return true
    if (Number.isInteger(holder) && holder > 0 && isAlive(holder)) return false
    rmSync(paths.pidFile, { force: true }) // dead / torn holder: reclaim once
  }
  return false
}

/** Hand a held claim to another process (e.g. the detached worker the claimant just spawned). */
export function transferPidLock(
  paths: PidLockPaths,
  { from, to }: { from: number; to: number },
): boolean {
  if (readPidLockHolder(paths.pidFile) !== from) return false
  writeFileSync(paths.pidFile, `${to}\n`, { mode: 0o600 })
  return true
}

/** Release the claim only when `pid` still owns it. */
export function releasePidLock(paths: PidLockPaths, { pid = process.pid } = {}): void {
  if (readPidLockHolder(paths.pidFile) === pid) rmSync(paths.pidFile, { force: true })
}
