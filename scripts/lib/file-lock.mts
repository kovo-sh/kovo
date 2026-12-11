/**
 * Owner-checked exclusive lock file for synchronous read-modify-write of shared JSON state files
 * (shared by scripts/lib/pool-leases.mjs and scripts/lib/worker-registry.mjs).
 *
 * `withFileLockSync(path, fn)` creates `<path>.lock` with O_EXCL holding `pid:nonce`, runs `fn()`, and
 * releases in `finally` only if the lock still holds our own token. A lock whose holder PID is dead, or
 * whose mtime is older than `staleMs`, is reclaimed by atomic rename to a tombstone: only one reclaimer
 * wins the rename, and a fresh lock re-created between our read and the rename is linked back. A token-less
 * lock (holder between O_EXCL create and token write) is only broken once stale by mtime. Waiting past
 * `timeoutMs` throws a coded error (`busyCode`); every other fs error propagates.
 */
import { randomBytes } from 'node:crypto'
import {
  closeSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname } from 'node:path'

export interface FileLockOptions {
  /** A lock untouched for longer than this is reclaimed even when its holder PID looks alive. */
  readonly staleMs: number
  /** Total wait budget before throwing `busyCode`. */
  readonly timeoutMs: number
  /** Sleep between O_EXCL attempts. */
  readonly retryMs: number
  /** Error-message prefix naming the caller (e.g. `pool-leases`). */
  readonly label: string
  /** `code` of the error thrown when the lock stays busy past `timeoutMs`. */
  readonly busyCode: string
}

const SLEEP_CELL = new Int32Array(new SharedArrayBuffer(4))
const sleepSync = (ms: number): void => void Atomics.wait(SLEEP_CELL, 0, 0, ms)

const errCode = (err: unknown): string | undefined => (err as NodeJS.ErrnoException)?.code

/** `process.kill(pid, 0)` succeeds or reports EPERM (alive, owned by someone else). */
function signalable(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return errCode(err) !== 'ESRCH'
  }
}

interface SeenLock {
  readonly text: string
  readonly mtimeMs: number
}

function readLock(lock: string): SeenLock | null {
  try {
    return { text: readFileSync(lock, 'utf8'), mtimeMs: statSync(lock).mtimeMs }
  } catch (err) {
    if (errCode(err) === 'ENOENT') return null // vanished between EEXIST and read: retry the O_EXCL create
    throw err
  }
}

/** Reclaim a stale lock (dead holder PID, or older than `staleMs`) by atomic rename. */
function reclaimStaleLock(lock: string, staleMs: number): void {
  const seen = readLock(lock)
  if (!seen) return
  const holder = Number.parseInt(seen.text.split(':')[0] ?? '', 10)
  const deadHolder = seen.text !== '' && !(holder > 0 && signalable(holder))
  if (!deadHolder && Date.now() - seen.mtimeMs <= staleMs) return
  const tomb = `${lock}.${process.pid}.${randomBytes(4).toString('hex')}.stale`
  try {
    renameSync(lock, tomb)
  } catch (err) {
    if (errCode(err) === 'ENOENT') return // another reclaimer (or the holder's release) won
    throw err
  }
  try {
    // Raced a fresh holder that re-created the lock after our read: put its lock back.
    if (readFileSync(tomb, 'utf8') !== seen.text) linkSync(tomb, lock)
  } catch (err) {
    if (errCode(err) !== 'EEXIST') throw err
  } finally {
    rmSync(tomb, { force: true })
  }
}

/** Run `fn()` while holding the owner-checked exclusive lock `<path>.lock`. */
export function withFileLockSync<T>(path: string, fn: () => T, opts: FileLockOptions): T {
  const lock = `${path}.lock`
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const token = `${process.pid}:${randomBytes(6).toString('hex')}`
  const deadline = Date.now() + opts.timeoutMs
  for (;;) {
    let fd: number
    try {
      fd = openSync(lock, 'wx', 0o600)
    } catch (err) {
      if (errCode(err) !== 'EEXIST') throw err
      reclaimStaleLock(lock, opts.staleMs)
      if (Date.now() > deadline)
        throw Object.assign(
          new Error(`${opts.label}: lock busy for ${opts.timeoutMs}ms (${lock})`),
          { code: opts.busyCode },
        )
      sleepSync(opts.retryMs)
      continue
    }
    try {
      writeFileSync(fd, token)
    } finally {
      closeSync(fd)
    }
    break
  }
  try {
    return fn()
  } finally {
    if (readLock(lock)?.text === token) rmSync(lock, { force: true })
  }
}
