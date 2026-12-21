/**
 * Single-owner pid-file claim (shared by scripts/ci-auto-heal.mjs and scripts/lib/post-merge-p0-dispatch.mts).
 *
 * Built on the one lock-file primitive (scripts/lib/file-lock.mts): the claim `{"pid":…,"owner":…}\n` is published
 * create-only (temp file + hard link, never observable empty), and every removal or replacement — dead-holder reclaim,
 * release, transfer — re-judges the claim on disk under the shared reclaim guard. Two reclaimers of one dead holder can
 * never both win, and nothing ever puts back a claim it took. Callers decide whether the PID is alive through
 * `isAlive` (default: `kill(pid, 0)` liveness); the claim's boot-safe `owner` (scripts/lib/boot-safe-lock.mts) then
 * proves a live PID dead when it was reused after a reboot or on this boot. A bare `<pid>\n` claim (written before
 * the owner identity) is judged by `isAlive` alone.
 */
import { mkdirSync } from 'node:fs'
import { type BootIdentity, bootIdentity, parseBootIdentity, sameOwner } from './boot-safe-lock.mts'
import {
  createLockFile,
  pidSignalable,
  readLockFile,
  removeLockIf,
  replaceLockIf,
} from './file-lock.mts'

export interface PidLockPaths {
  readonly stateDir: string
  readonly pidFile: string
}
export type IsAlive = (pid: number) => boolean

/** `kill(pid, 0)` liveness of a positive pid: EPERM means the process exists under another uid (alive). */
export function pidAlive(pid: number): boolean {
  return Number.isSafeInteger(pid) && pid > 0 && pidSignalable(pid)
}

interface Holder {
  readonly pid: number
  readonly owner: BootIdentity | null
}

/** The claim text of `pid` with its boot-safe owner identity. */
const claimText = (pid: number): string => `${JSON.stringify({ pid, owner: bootIdentity(pid) })}\n`

/** A claim's holder (pid NaN when missing or unparsable); a bare `<pid>` claim carries no owner identity. */
function parseHolder(text: string | null): Holder {
  const t = text?.trim() ?? ''
  if (!t.startsWith('{')) return { pid: t === '' ? Number.NaN : Number(t), owner: null }
  let rec: unknown
  try {
    rec = JSON.parse(t)
  } catch (err) {
    if (err instanceof SyntaxError) return { pid: Number.NaN, owner: null }
    throw err
  }
  const r = (typeof rec === 'object' && rec !== null ? rec : {}) as Record<string, unknown>
  return {
    pid: typeof r.pid === 'number' ? r.pid : Number.NaN,
    owner: parseBootIdentity(r.owner),
  }
}

/** Current holder pid, or NaN when the pid file is missing or unparsable. */
export function readPidLockHolder(pidFile: string): number {
  return parseHolder(readLockFile(pidFile)?.text ?? null).pid
}

/** The holder still names the live process that claimed it (`isAlive` probe + boot-safe owner when recorded). */
const holderLive = (h: Holder, isAlive: IsAlive): boolean =>
  Number.isInteger(h.pid) && h.pid > 0 && isAlive(h.pid) && sameOwner(h.pid, h.owner)

/**
 * The current holder pid when it is still the live process that claimed it, else null (missing, unparsable, dead,
 * or a pid reused after a reboot / on this boot): the same liveness `acquirePidLock` reclaims by.
 */
export function readLivePidLockHolder(pidFile: string, isAlive: IsAlive = pidAlive): number | null {
  const holder = parseHolder(readLockFile(pidFile)?.text ?? null)
  return holderLive(holder, isAlive) ? holder.pid : null
}

export function acquirePidLock(
  paths: PidLockPaths,
  { pid = process.pid, isAlive = pidAlive }: { pid?: number; isAlive?: IsAlive } = {},
): boolean {
  mkdirSync(paths.stateDir, { recursive: true })
  const live = (h: Holder) => holderLive(h, isAlive)
  for (let attempt = 0; attempt < 2; attempt++) {
    if (createLockFile(paths.pidFile, claimText(pid))) return true
    const holder = parseHolder(readLockFile(paths.pidFile)?.text ?? null)
    if (holder.pid === pid) return true
    if (live(holder)) return false
    // Dead (gone or reused) or unparsable holder: reclaim it only if it is still a dead foreign claim under the guard.
    removeLockIf(paths.pidFile, cur => {
      const h = parseHolder(cur.text)
      return h.pid !== pid && !live(h)
    })
  }
  return false
}

/** Hand a held claim to another process (e.g. the detached worker the claimant just spawned); atomic replace. */
export function transferPidLock(
  paths: PidLockPaths,
  { from, to }: { from: number; to: number },
): boolean {
  return replaceLockIf(paths.pidFile, cur => parseHolder(cur.text).pid === from, claimText(to))
}

/** Release the claim only when `pid` still owns it. */
export function releasePidLock(paths: PidLockPaths, { pid = process.pid } = {}): void {
  removeLockIf(paths.pidFile, cur => parseHolder(cur.text).pid === pid)
}
