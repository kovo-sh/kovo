/**
 * The one lock-file primitive for every script-side lock (pool-leases, worker-registry, ci-heal-state, wave-ledger,
 * coord-backlog and failure-classes through `withFileLockSync`; warm-gate slots, pid claims, the recall queue lock and
 * sync-remote host locks through the exported building blocks).
 *
 * - `createLockFile(lock, text)`: a lock is never observable empty or half-written — the text goes to a private temp
 *   file that is hard-linked as the lock (atomic, fails on EEXIST).
 * - `removeLockIf(lock, pred)` / `replaceLockIf(lock, pred, text)`: every removal or replacement of a lock path (stale
 *   reclaim, owner release, owner refresh/transfer) runs under the exclusive reclaim guard `<lock>.reclaim` and
 *   re-judges the lock as it is on disk under that guard before touching it. Creation is create-only, so while a guard
 *   holder has judged the lock nothing else can change that path: a reclaimer never removes a lock it did not judge,
 *   never has to put one back, and a third contender can never win in the middle of a reclaim.
 * - The guard is held across a few synchronous fs calls only. A guard whose same-host holder PID is gone is reaped
 *   with this same primitive one level up (`<lock>.reclaim.reclaim`), so the reap is serialized the same way.
 * - A guard wait is bounded by the protected lock's own budget when it has one: `withFileLockSync` gives up on a guard
 *   still held at its `timeoutMs` deadline (a frozen / SIGSTOPped holder, a reused PID, another host) exactly like
 *   on a busy lock — acquire throws `busyCode`; release leaves its own lock to the `staleMs` reclaim. The exported
 *   building blocks carry no wait budget, so they wait while the guard's holder is alive.
 *
 * `withFileLockSync(path, fn)` holds `<path>.lock` (`pid:nonce`) across `fn()` (`withFileLock`: until an async
 * `fn()` settles); a lock whose holder PID is dead, or
 * whose mtime is older than `staleMs`, is reclaimed. Waiting past `timeoutMs` throws a coded error (`busyCode`);
 * every other fs error propagates.
 */
import { randomBytes } from 'node:crypto'
import {
  linkSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { hostname } from 'node:os'
import { dirname } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

export interface FileLockOptions {
  /** A lock untouched for longer than this is reclaimed even when its holder PID looks alive. */
  readonly staleMs: number
  /** Total wait budget before throwing `busyCode`. */
  readonly timeoutMs: number
  /** Sleep between create attempts. */
  readonly retryMs: number
  /** Error-message prefix naming the caller (e.g. `pool-leases`). */
  readonly label: string
  /** `code` of the error thrown when the lock stays busy past `timeoutMs`. */
  readonly busyCode: string
}

/** A lock file as read from disk. */
export interface LockFileView {
  readonly text: string
  readonly mtimeMs: number
}

const SLEEP_CELL = new Int32Array(new SharedArrayBuffer(4))
const sleepSync = (ms: number): void => void Atomics.wait(SLEEP_CELL, 0, 0, ms)

/** Poll interval while another process holds a reclaim guard (held only across a few synchronous fs calls). */
const GUARD_RETRY_MS = 1

const HOST = hostname()

const errCode = (err: unknown): string | undefined => (err as NodeJS.ErrnoException)?.code

const nonce = (): string => randomBytes(6).toString('hex')

/**
 * `process.kill(pid, 0)` succeeds or reports EPERM (alive, owned by someone else). Module-private: it judges only this
 * module's own short-lived guard / token texts; every owner record elsewhere goes through boot-safe `ownerAlive`.
 */
function pidSignalable(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return errCode(err) !== 'ESRCH'
  }
}

/** The lock as it is on disk, or null when it is missing. */
export function readLockFile(lock: string): LockFileView | null {
  try {
    return { text: readFileSync(lock, 'utf8'), mtimeMs: statSync(lock).mtimeMs }
  } catch (err) {
    if (errCode(err) === 'ENOENT') return null
    throw err
  }
}

/**
 * One read of `path` as utf8 text, or null when it is missing (ENOENT). Every other error (EISDIR, EACCES, ...)
 * propagates. Use instead of `existsSync(path) ? readFileSync(path) : …`, which throws ENOENT when the file (a lock,
 * owner, pid or marker file) is removed between the two calls.
 */
export function readFileTextOrNull(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    if (errCode(err) === 'ENOENT') return null
    throw err
  }
}

/** Fully written private temp file next to `lock` (same directory, so link/rename stay on one filesystem). */
function writeSideFile(lock: string, text: string): string {
  const tmp = `${lock}.${process.pid}.${nonce()}.tmp`
  writeFileSync(tmp, text, { mode: 0o600, flag: 'wx' })
  return tmp
}

/** Create-only: publish `text` as `lock`; false when a lock already exists. */
export function createLockFile(lock: string, text: string): boolean {
  const tmp = writeSideFile(lock, text)
  try {
    linkSync(tmp, lock)
    return true
  } catch (err) {
    if (errCode(err) !== 'EEXIST') throw err
    return false
  } finally {
    rmSync(tmp, { force: true })
  }
}

/** A reclaim guard is dead only when its holder ran on this host and that PID is gone. */
function guardHolderDead(view: LockFileView): boolean {
  const [host, pidText] = view.text.split('\t')
  const pid = Number(pidText)
  return host === HOST && Number.isInteger(pid) && pid > 0 && !pidSignalable(pid)
}

/** How long a reclaim-guard wait may last: until the protected lock's wait deadline, or while the holder lives. */
type GuardWait =
  | { readonly kind: 'until'; readonly deadline: number }
  | { readonly kind: 'while_holder_alive' }

/** `fn`'s value, or `guard_busy`: a live holder still held the guard at the wait's deadline (nothing was touched). */
type Guarded<T> = { readonly kind: 'done'; readonly value: T } | { readonly kind: 'guard_busy' }

const WHILE_HOLDER_ALIVE: GuardWait = { kind: 'while_holder_alive' }

/** Run `fn` while holding `<lock>.reclaim`, the guard every removal/replacement of `lock` is serialized through. */
function withReclaimGuard<T>(lock: string, fn: () => T, wait: GuardWait): Guarded<T> {
  const guard = `${lock}.reclaim`
  while (!createLockFile(guard, `${HOST}\t${process.pid}\t${nonce()}`)) {
    const held = readLockFile(guard)
    if (held === null) continue
    if (guardHolderDead(held)) {
      if (removeWithin(guard, guardHolderDead, wait).kind === 'guard_busy')
        return { kind: 'guard_busy' }
      continue
    }
    if (wait.kind === 'until' && Date.now() > wait.deadline) return { kind: 'guard_busy' }
    sleepSync(GUARD_RETRY_MS)
  }
  try {
    return { kind: 'done', value: fn() }
  } finally {
    // Only a dead holder's guard is ever reaped, so the guard on disk is still ours.
    rmSync(guard, { force: true })
  }
}

function removeWithin(
  lock: string,
  pred: (cur: LockFileView) => boolean,
  wait: GuardWait,
): Guarded<LockFileView | null> {
  return withReclaimGuard(
    lock,
    () => {
      const cur = readLockFile(lock)
      if (cur === null || !pred(cur)) return null
      rmSync(lock)
      return cur
    },
    wait,
  )
}

/** A `while_holder_alive` wait only returns once the guard is taken. */
function heldValue<T>(r: Guarded<T>): T {
  if (r.kind === 'done') return r.value
  throw new Error('file-lock: a while_holder_alive reclaim-guard wait gave up')
}

/** Remove `lock` when `pred` accepts it as it is on disk under the reclaim guard; returns the removed lock. */
export function removeLockIf(
  lock: string,
  pred: (cur: LockFileView) => boolean,
): LockFileView | null {
  return heldValue(removeWithin(lock, pred, WHILE_HOLDER_ALIVE))
}

/** Atomically replace `lock` with `text` when `pred` accepts it as it is on disk under the reclaim guard. */
export function replaceLockIf(
  lock: string,
  pred: (cur: LockFileView) => boolean,
  text: string,
): boolean {
  const replace = () => {
    const cur = readLockFile(lock)
    if (cur === null || !pred(cur)) return false
    const tmp = writeSideFile(lock, text)
    try {
      renameSync(tmp, lock)
    } finally {
      rmSync(tmp, { force: true })
    }
    return true
  }
  return heldValue(withReclaimGuard(lock, replace, WHILE_HOLDER_ALIVE))
}

/** `pid:nonce` lock judged stale: dead holder PID, or untouched for longer than `staleMs` (an empty lock left by a
 * pre-link writer between create and token write is judged by mtime only). */
function staleTokenLock(cur: LockFileView, staleMs: number): boolean {
  const holder = Number.parseInt(cur.text.split(':')[0] ?? '', 10)
  const deadHolder = cur.text !== '' && !(holder > 0 && pidSignalable(holder))
  return deadHolder || Date.now() - cur.mtimeMs > staleMs
}

/** One held `<path>.lock`: the create-or-reclaim attempt and the owner-checked release shared by both holders. */
function lockSession(path: string, opts: FileLockOptions) {
  const lock = `${path}.lock`
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const token = `${process.pid}:${nonce()}`
  const deadline = Date.now() + opts.timeoutMs
  const busy = (what: string) =>
    Object.assign(new Error(`${opts.label}: ${what} busy for ${opts.timeoutMs}ms (${lock})`), {
      code: opts.busyCode,
    })
  const wait: GuardWait = { kind: 'until', deadline }
  return {
    /** `true` once the lock is ours; `false` means sleep `retryMs` and try again. Throws `busyCode` past the deadline. */
    tryAcquire(): boolean {
      for (;;) {
        if (createLockFile(lock, token)) return true
        const reclaimed = removeWithin(lock, cur => staleTokenLock(cur, opts.staleMs), wait)
        if (reclaimed.kind === 'guard_busy') throw busy('reclaim guard')
        if (reclaimed.value !== null) continue
        if (Date.now() > deadline) throw busy('lock')
        return false
      }
    },
    release(): void {
      // fn() already ran: a release whose guard stays busy never throws over its result. The lock (ours, still
      // fresh) is left to the staleMs reclaim, and waiters fail closed with busyCode meanwhile.
      const released = removeWithin(lock, cur => cur.text === token, {
        kind: 'until',
        deadline: Date.now() + opts.timeoutMs,
      })
      if (released.kind === 'guard_busy')
        process.stderr.write(
          `${opts.label}: release guard busy for ${opts.timeoutMs}ms; ${lock} left to its ${opts.staleMs}ms stale reclaim\n`,
        )
    },
  }
}

/** Run `fn()` while holding the owner-checked exclusive lock `<path>.lock`. */
export function withFileLockSync<T>(path: string, fn: () => T, opts: FileLockOptions): T {
  const session = lockSession(path, opts)
  while (!session.tryAcquire()) sleepSync(opts.retryMs)
  try {
    return fn()
  } finally {
    session.release()
  }
}

/** `withFileLockSync` for an async `fn`: the lock stays held until `fn()`'s promise settles; waits never block. */
export async function withFileLock<T>(
  path: string,
  fn: () => Promise<T>,
  opts: FileLockOptions,
): Promise<T> {
  const session = lockSession(path, opts)
  while (!session.tryAcquire()) await delay(opts.retryMs)
  try {
    return await fn()
  } finally {
    session.release()
  }
}
