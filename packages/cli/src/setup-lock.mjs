// One `kovo setup` at a time: `<kovoHome>/run/setup.lock` holds the owner pid, its boot/start-time identity and its
// current step. A lock whose owner is gone (the agent was killed, the computer restarted and the pid was recycled, or
// the pid now belongs to another user's process) is stale and is taken over.
//
// Publication and takeover are race-free:
// - a run writes its whole record to a private same-directory tmp file and hard-links it to `setup.lock`, so the
//   lock is never observable empty or half-written;
// - a stale lock is removed only inside `setup.lock.takeover-<inode>` (published the same way, one per stale inode),
//   and only after re-checking that `setup.lock` is still that very inode, so a takeover never deletes a lock another
//   run just took. A guard left by a run that died mid-takeover is itself stale and is taken over the same way.
// The step name in the record is only for display (`kovo status`): when it cannot be written, setup goes on and the lock
// still names its owner. On Windows any process that has a lock file open can make a call on it fail for a moment, so every
// call here is retried (`retryWhileOpen`).
// `acquireLockFile` is the one lock-file primitive: the setup lock and the background-job claims both use it.
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { uptime } from 'node:os'
import { join } from 'node:path'
import { runDir } from './openrouter-signin.mjs'
import { readPrivateFile, retryWhileOpen, writePrivateFile } from './private-file.mjs'
import { procIdentity } from './process-identity.mjs'
import { appendSetupLog } from './setup-log.mjs'

const lockPath = home => join(runDir(home), 'setup.lock')

/**
 * @typedef {{bootId:string, startTime:string}} OwnerIdentity
 * @typedef {{pid:number, step:string|null, startedAt:string, identity?:OwnerIdentity|null}} LockRecord
 * @typedef {{kind:'acquired', setStep:(step:string) => void, release:() => void}
 *   | {kind:'busy', owner:LockRecord}} LockResult
 * @typedef {{kind:'absent'} | {kind:'present', ino:string, text:string, mtimeMs:number}} FileSnapshot
 * @typedef {'stale' | 'held'} OwnLock what a lock naming the caller's own pid means: `stale` (a leftover the caller
 *   may take over) or `held` (a live hold of this very process, so the caller is busy)
 * @typedef {{kind:'acquired', release:() => void} | {kind:'busy', owner:LockRecord}} LockFileResult
 */

/** @returns {LockRecord | null} the parsed record, or null when `text` names no owner */
function parseRecord(text) {
  try {
    const parsed = JSON.parse(text)
    return Number.isSafeInteger(parsed?.pid) ? parsed : null
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
}

/** `path`'s inode, contents and mtime, read through one descriptor so all three describe the same file. */
function snapshot(path) {
  let fd
  try {
    fd = retryWhileOpen(() => openSync(path, 'r'))
  } catch (error) {
    if (error?.code === 'ENOENT') return /** @type {FileSnapshot} */ ({ kind: 'absent' })
    throw error
  }
  try {
    const stat = fstatSync(fd, { bigint: true })
    const text = readFileSync(fd, 'utf8')
    return /** @type {FileSnapshot} */ ({ kind: 'present', ino: String(stat.ino), text, mtimeMs: Number(stat.mtimeMs) })
  } finally {
    closeSync(fd)
  }
}

/** The lock record at `path`, or null when it is absent or names no owner. @returns {LockRecord | null} */
function readLock(path) {
  try {
    return parseRecord(readPrivateFile(path))
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/** Whether the lock's owner is still the very process that took it. @param {LockRecord} owner */
function ownerAlive(owner) {
  if (!Number.isSafeInteger(owner.pid) || owner.pid <= 0) return false
  try {
    process.kill(owner.pid, 0)
  } catch (error) {
    // ESRCH: gone. POSIX EPERM: another user's process, never this user's setup (the lock is a 0600 file in their
    // home). Windows EPERM can be this user's own elevated process, so there it still counts as alive.
    if (error?.code === 'ESRCH') return false
    if (error?.code === 'EPERM') return process.platform === 'win32'
    throw error
  }
  const recorded = owner.identity
  if (!recorded) return true // a lock written without `/proc` (or by an older CLI): the pid alone is all we have
  const current = procIdentity(owner.pid)
  return current !== null && current.bootId === recorded.bootId && current.startTime === recorded.startTime
}

/**
 * The live process holding a lock (or takeover guard) file with this text, or null when the file is stale.
 * @param {string} text @param {() => number | null} mtimeMs the file's mtime, null once it is gone
 * @param {number} pid the caller @param {OwnLock} own what a lock naming `pid` means @returns {LockRecord | null}
 */
function liveHolder(text, mtimeMs, pid, own) {
  const record = parseRecord(text)
  if (record) return (record.pid !== pid || own === 'held') && ownerAlive(record) ? record : null
  // This CLI only ever publishes whole records, so an unreadable lock names no owner we can judge (an older CLI's
  // create still in flight, or damage): only a file older than this boot is provably stale.
  const modified = mtimeMs()
  if (modified === null || modified < Date.now() - uptime() * 1000) return null
  return { pid: 0, step: null, startedAt: new Date(modified).toISOString() }
}

/** The mtime of `path`, or null once it is gone. */
function mtimeOrNull(path) {
  try {
    return statSync(path).mtimeMs
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/** The live setup run, or null when no other process holds the lock. @returns {LockRecord | null} */
export function activeSetupRun(home, pid = process.pid) {
  const path = lockPath(home)
  let text
  try {
    text = readPrivateFile(path)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
  return liveHolder(text, () => mtimeOrNull(path), pid, 'stale')
}

/**
 * Remove the stale file `path` (inode `ino`) under its takeover guard, linked from `tmp` (the caller's whole record).
 * @returns {LockRecord | null} the live run already taking it over (the caller is busy), or null to retry the create
 */
function takeOver(path, ino, tmp, pid, own) {
  const guard = `${path}.takeover-${ino}`
  for (;;) {
    try {
      retryWhileOpen(() => linkSync(tmp, guard))
      break
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error
    }
    const held = snapshot(guard)
    if (held.kind === 'absent') continue
    const holder = liveHolder(held.text, () => held.mtimeMs, pid, own) ?? takeOver(guard, held.ino, tmp, pid, own)
    if (holder) return holder
  }
  try {
    // Compare before unlink: only the very stale inode goes, never a lock another run published meanwhile.
    const current = snapshot(path)
    if (current.kind === 'present' && current.ino === ino) retryWhileOpen(() => unlinkSync(path))
  } finally {
    retryWhileOpen(() => unlinkSync(guard))
  }
  return null
}

/** The owner-checked release of the lock at `path` taken by `pid`: it never removes a lock another run holds. */
function releaser(path, pid) {
  let released = false
  const release = () => {
    if (released) return
    released = true
    if (readLock(path)?.pid === pid) retryWhileOpen(() => rmSync(path, { force: true }))
    process.off('exit', release)
  }
  process.on('exit', release)
  return release
}

/**
 * Take the lock file `path` for `record` (its directory must exist): publish the whole record by an exclusive hard
 * link; a stale holder is taken over under its takeover guard and the link retried.
 * @param {string} path @param {LockRecord} record @param {OwnLock} own @returns {LockFileResult}
 */
export function acquireLockFile(path, record, own) {
  const tmp = `${path}.${randomUUID()}`
  writeFileSync(tmp, `${JSON.stringify(record)}\n`, { mode: 0o600, flag: 'wx' })
  try {
    for (;;) {
      try {
        retryWhileOpen(() => linkSync(tmp, path))
        return { kind: 'acquired', release: releaser(path, record.pid) }
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error
      }
      const lock = snapshot(path)
      if (lock.kind === 'absent') continue
      const owner = liveHolder(lock.text, () => lock.mtimeMs, record.pid, own) ?? takeOver(path, lock.ino, tmp, record.pid, own)
      if (owner) return { kind: 'busy', owner }
    }
  } finally {
    rmSync(tmp, { force: true })
  }
}

/** A fresh lock record for `pid`, with its boot/start-time identity. @returns {LockRecord} */
export function lockRecord(pid, nowMs) {
  return { pid, step: null, startedAt: new Date(nowMs).toISOString(), identity: procIdentity(pid) }
}

/**
 * Take the setup lock (see {@link acquireLockFile}). Neither `setStep` nor `release` throws: setup's own result must not
 * depend on them. A lock that could not be removed names a process that is about to end, so the next run takes it over.
 * @param {string} home @param {number} nowMs @param {number} [pid]
 * @returns {LockResult}
 */
export function acquireSetupLock(home, nowMs, pid = process.pid) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  const path = lockPath(home)
  let current = lockRecord(pid, nowMs)
  const lock = acquireLockFile(path, current, 'stale')
  if (lock.kind === 'busy') return lock
  let released = false
  /** @param {string} what @param {() => void} change */
  const attempt = (what, change) => {
    try {
      change()
    } catch (error) {
      appendSetupLog(home, `setup.lock ${what} failed: ${JSON.stringify(String(error?.message ?? error))}`)
    }
  }
  const release = () => {
    released = true
    attempt('release', lock.release)
  }
  return {
    kind: 'acquired',
    setStep: step => {
      current = { ...current, step }
      if (!released) attempt(`step=${step}`, () => writePrivateFile(path, `${JSON.stringify(current)}\n`))
    },
    release,
  }
}
