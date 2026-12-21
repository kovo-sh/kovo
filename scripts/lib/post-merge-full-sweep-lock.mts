/**
 * The post-merge full-sweep runner's exclusive lock (`<state>/post-merge-full-sweep.lock`, content =
 * `{"pid":…,"owner":…}`: the holder pid and its boot-safe identity, scripts/lib/boot-safe-lock.mts).
 *
 * A live holder is never displaced, and the lock file exists for as long as any holder (live or dead) is recorded:
 *   - the lock appears atomically with its pid already written (a fully written temp file hard-linked into place, so
 *     no other runner ever reads an empty / partial lock and mistakes a live holder for a dead one);
 *   - only a lock whose holder is no longer alive (its pid is gone, or was reused after a reboot or on this boot: the
 *     recorded `owner` no longer matches; a bare-pid lock written before the owner identity is judged by the pid probe
 *     alone) is taken over. Takers serialize on a flock of
 *     the persistent `<lock>.takeover` mutex (released by the kernel if a taker dies), re-read the lock under it, and
 *     only while it still names the observed dead holder atomically `renameSync` their own fully written record over
 *     it: never a moment without a lock file (no third runner can create one in a gap), never two owners;
 *   - unparseable content (no pid) fails closed: treated as held, never taken over.
 */
import { spawnSync } from 'node:child_process'
import {
  closeSync,
  linkSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'

const errno = (err: unknown) => (err as NodeJS.ErrnoException).code

/** The lock's holder, or null when the content names no pid (fails closed: held). */
function parseHolder(content: string): { pid: number; owner: BootIdentity | null } | null {
  const text = content.trim()
  if (/^[1-9]\d*$/.test(text)) return { pid: Number(text), owner: null } // bare pid: written before `owner`
  let rec: unknown
  try {
    rec = JSON.parse(text)
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
  if (typeof rec !== 'object' || rec === null) return null
  const { pid, owner } = rec as Record<string, unknown>
  if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 0) return null
  return { pid, owner: parseBootIdentity(owner) }
}

/** Lock content, or null when there is no lock. */
function readLock(lock: string): string | null {
  try {
    return readFileSync(lock, 'utf8')
  } catch (err) {
    if (errno(err) === 'ENOENT') return null
    throw err
  }
}

/** The holder pid of `content` when it names a dead process (takeover-eligible), else null (live / unparseable). */
function deadHolder(content: string): number | null {
  const holder = parseHolder(content)
  return holder && !ownerAlive(holder.pid, holder.owner) ? holder.pid : null
}

/** A fully written record of this pid beside `lock` (the caller links / renames it into place, then removes it). */
function writeRecord(lock: string): string {
  const tmp = `${lock}.new-${process.pid}`
  writeFileSync(tmp, JSON.stringify({ pid: process.pid, owner: bootIdentity(process.pid) }))
  return tmp
}

/** Create `lock` holding this pid, atomically and already written; false when a lock exists. */
function createLock(lock: string): boolean {
  const tmp = writeRecord(lock)
  try {
    linkSync(tmp, lock)
    return true
  } catch (err) {
    if (errno(err) === 'EEXIST') return false
    throw err
  } finally {
    rmSync(tmp, { force: true })
  }
}

/** Run `fn` holding an exclusive flock(1) of the persistent `<lock>.takeover` mutex (never removed: stable inode). */
function withTakeoverMutex<T>(lock: string, fn: () => T): T {
  const mutex = `${lock}.takeover`
  const fd = openSync(mutex, 'a')
  try {
    // flock locks the open file description shared with the child's fd 3: held until closeSync / our death.
    const r = spawnSync('flock', ['-x', '3'], {
      stdio: ['ignore', 'ignore', 'pipe', fd],
      encoding: 'utf8',
    })
    if (r.error) throw r.error
    if (r.status !== 0)
      throw new Error(`flock ${mutex} failed (${r.signal ?? r.status}): ${r.stderr.trim()}`)
    return fn()
  } finally {
    closeSync(fd)
  }
}

/**
 * Compare-and-swap takeover of a dead holder's lock: under the takeover mutex, replace `lock` with this pid's record
 * only when its content is still exactly `observed` and still names a dead holder. Returns true when this process now
 * holds the lock; false when `observed` names no dead holder, or the lock changed since it was observed (another
 * taker or runner now holds it, or it was released): the caller re-evaluates. The lock file is never removed here.
 */
export function takeOverDeadLock(lock: string, observed: string): boolean {
  if (deadHolder(observed) === null) return false
  return withTakeoverMutex(lock, () => {
    const current = readLock(lock)
    if (current !== observed || deadHolder(current) === null) return false
    const tmp = writeRecord(lock)
    try {
      renameSync(tmp, lock) // atomic replace: the dead record is swapped for ours, the path never goes missing
    } finally {
      rmSync(tmp, { force: true })
    }
    return true
  })
}

/** Exclusive runner lock: true when held by this process; a live (or unparseable) holder => false. */
export function acquireSweepLock(lock: string): boolean {
  for (;;) {
    if (createLock(lock)) return true
    const content = readLock(lock)
    if (content === null) continue // released between our create and read: try again
    if (deadHolder(content) === null) return false
    if (takeOverDeadLock(lock, content)) return true
    // The dead lock changed under us (taken over / released): re-evaluate whatever is there now.
  }
}

/** Release `lock` only when this process holds it. */
export function releaseSweepLock(lock: string): void {
  const content = readLock(lock)
  if (content !== null && parseHolder(content)?.pid === process.pid) rmSync(lock, { force: true })
}
