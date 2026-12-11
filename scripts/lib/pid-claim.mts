/**
 * Single-owner pid-file claim (shared by scripts/ci-auto-heal.mjs and scripts/lib/post-merge-p0-dispatch.mts).
 *
 * A claim file is never observable empty or half-written: `publishClaim` writes `<pidFile>.<pid>.<nonce>.tmp`, then
 * `linkSync(tmp, pidFile)` (atomic, fails on EEXIST), then unlinks the tmp. `acquirePidLock` publishes; a live foreign
 * holder -> false. A dead or unparsable holder is reclaimed by `renameSync(pidFile, tombstone)` and the tombstone is
 * checked to hold exactly the content read: anything else means another reclaimer already replaced the dead claim, so
 * the stolen claim is restored (link, never overwrite) and the lock is busy. Two reclaimers of one dead holder can
 * therefore never both win. Callers decide what "alive" means through `isAlive` (default: `kill(pid, 0)` liveness).
 */
import { randomBytes } from 'node:crypto'
import { linkSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'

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

/** Raw pid-file text, or null when the pid file is missing. */
function readClaimText(pidFile: string): string | null {
  try {
    return readFileSync(pidFile, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err
    return null
  }
}
const parseHolder = (text: string | null): number =>
  text === null ? Number.NaN : Number(text.trim())

/** Current holder pid, or NaN when the pid file is missing or unparsable. */
export function readPidLockHolder(pidFile: string): number {
  return parseHolder(readClaimText(pidFile))
}

const sidePath = (pidFile: string, pid: number, kind: string) =>
  `${pidFile}.${pid}.${randomBytes(6).toString('hex')}.${kind}`

/** Fully written tmp file next to the pid file (same directory, so link/rename stay on one filesystem). */
function writeClaimTmp(pidFile: string, pid: number): string {
  const tmp = sidePath(pidFile, pid, 'tmp')
  writeFileSync(tmp, `${pid}\n`, { mode: 0o600, flag: 'wx' })
  return tmp
}

/** Atomically publish `pid` as the claim; false when a claim file already exists. */
function publishClaim(pidFile: string, pid: number): boolean {
  const tmp = writeClaimTmp(pidFile, pid)
  try {
    linkSync(tmp, pidFile)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') throw err
    return false
  } finally {
    rmSync(tmp, { force: true })
  }
}

/**
 * Move a dead / unparsable claim (`seen` = the exact text read) out of the way. Returns false when the file moved
 * aside was not that claim (another reclaimer already replaced it): it is linked back and the lock stays busy.
 * If a third claimant published in that instant the link fails and the restore is skipped (that claimant owns it).
 */
function reclaimDeadClaim(pidFile: string, pid: number, seen: string | null): boolean {
  const tomb = sidePath(pidFile, pid, 'reclaim')
  try {
    renameSync(pidFile, tomb)
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err
    return true // released or reclaimed meanwhile: publish again
  }
  try {
    if (readClaimText(tomb) === seen) return true
    try {
      linkSync(tomb, pidFile)
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') throw err
    }
    return false
  } finally {
    rmSync(tomb, { force: true })
  }
}

export function acquirePidLock(
  paths: PidLockPaths,
  { pid = process.pid, isAlive = pidAlive }: { pid?: number; isAlive?: IsAlive } = {},
): boolean {
  mkdirSync(paths.stateDir, { recursive: true })
  for (let attempt = 0; attempt < 2; attempt++) {
    if (publishClaim(paths.pidFile, pid)) return true
    const seen = readClaimText(paths.pidFile)
    const holder = parseHolder(seen)
    if (holder === pid) return true
    if (Number.isInteger(holder) && holder > 0 && isAlive(holder)) return false
    if (!reclaimDeadClaim(paths.pidFile, pid, seen)) return false
  }
  return false
}

/** Hand a held claim to another process (e.g. the detached worker the claimant just spawned); atomic replace. */
export function transferPidLock(
  paths: PidLockPaths,
  { from, to }: { from: number; to: number },
): boolean {
  if (readPidLockHolder(paths.pidFile) !== from) return false
  renameSync(writeClaimTmp(paths.pidFile, to), paths.pidFile)
  return true
}

/** Release the claim only when `pid` still owns it. */
export function releasePidLock(paths: PidLockPaths, { pid = process.pid } = {}): void {
  if (readPidLockHolder(paths.pidFile) === pid) rmSync(paths.pidFile, { force: true })
}
