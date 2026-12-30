// One `kovo setup` at a time: `<kovoHome>/run/setup.lock` holds the owner pid, which process instance that is
// (`process-identity.mjs`) and its current step. A lock whose owner is gone (the agent was killed, the computer restarted
// and the pid was recycled, or the pid now belongs to another user's process) is stale and is taken over.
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
// `acquireLockFile` is the one lock-file primitive: the setup lock, the background-job claims and `takeTurn` use it.
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { runDir } from './openrouter-signin.mjs'
import { readPrivateFile, retryWhileOpen, writePrivateFile } from './private-file.mjs'
import { HOST_PROCESSES, isSameProcess, processMark } from './process-identity.mjs'
import { clock } from './runtime/stop-wait.mjs'
import { appendSetupLog } from './setup-log.mjs'

const TURN_POLL_MS = 1_000

const lockPath = home => join(runDir(home), 'setup.lock')

/**
 * @typedef {import('./process-identity.mjs').IdentityPort} IdentityPort
 * @typedef {import('./process-identity.mjs').ProcessMark & {pid:number, step:string|null, stepStartedAt?:string,
 *   startedAt:string}} LockRecord `stepStartedAt`: when setup came to `step`
 * @typedef {{kind:'acquired', setStep:(step:string, nowMs?:number) => void, release:() => void}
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

/**
 * The live process holding a lock (or takeover guard) file with this text, or null when the file is stale.
 * @param {string} text @param {() => number | null} mtimeMs the file's mtime, null once it is gone
 * @param {number} pid the caller @param {OwnLock} own what a lock naming `pid` means @param {IdentityPort} port
 * @returns {LockRecord | null}
 */
function liveHolder(text, mtimeMs, pid, own, port) {
  const record = parseRecord(text)
  if (record) {
    const mayHold = record.pid !== pid || own === 'held'
    return mayHold && isSameProcess(record, () => Date.parse(record.startedAt), port) ? record : null
  }
  // This CLI only ever publishes whole records, so an unreadable lock names no owner we can judge (an older CLI's
  // create still in flight, or damage): one that was there before this process began and is still unreadable is damage.
  const modified = mtimeMs()
  if (modified === null || modified < performance.timeOrigin) return null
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

/**
 * The live process that holds the lock file `path`, or null when none does. It takes and changes nothing.
 * @param {string} path @param {number} pid the caller @param {OwnLock} own @param {IdentityPort} [port] @returns {LockRecord | null}
 */
export function lockHolder(path, pid, own, port = HOST_PROCESSES) {
  let text
  try {
    text = readPrivateFile(path)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
  return liveHolder(text, () => mtimeOrNull(path), pid, own, port)
}

/** The live setup run, or null when no other process holds the lock. @returns {LockRecord | null} */
export const activeSetupRun = (home, pid = process.pid) => lockHolder(lockPath(home), pid, 'stale')

/**
 * Remove the stale file `path` (inode `ino`) under its takeover guard, linked from `tmp` (the caller's whole record).
 * @returns {LockRecord | null} the live run already taking it over (the caller is busy), or null to retry the create
 */
function takeOver(path, ino, tmp, pid, own, port) {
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
    const holder = liveHolder(held.text, () => held.mtimeMs, pid, own, port) ?? takeOver(guard, held.ino, tmp, pid, own, port)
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
 * @param {string} path @param {LockRecord} record @param {OwnLock} own @param {IdentityPort} [port]
 * @returns {LockFileResult}
 */
export function acquireLockFile(path, record, own, port = HOST_PROCESSES) {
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
      const owner = liveHolder(lock.text, () => lock.mtimeMs, record.pid, own, port)
        ?? takeOver(path, lock.ino, tmp, record.pid, own, port)
      if (owner) return { kind: 'busy', owner }
    }
  } finally {
    rmSync(tmp, { force: true })
  }
}

/**
 * A fresh lock record for `pid`, which says which process instance that is.
 * @param {number} pid @param {number} nowMs @param {IdentityPort} [port] @returns {LockRecord}
 */
export function lockRecord(pid, nowMs, port = HOST_PROCESSES) {
  return { pid, step: null, startedAt: new Date(nowMs).toISOString(), ...processMark(pid, port) }
}

/** Remove `folder` and its parents up to `first`, as far as they are empty. */
function removeEmptyFolders(folder, first) {
  for (let path = folder; ; path = dirname(path)) {
    try {
      rmdirSync(path)
    } catch (error) {
      if (['ENOTEMPTY', 'EEXIST', 'ENOENT'].includes(error?.code)) return
      throw error
    }
    if (path === first) return
  }
}

/**
 * Wait for the lock file `path` and take it: one at a time, also within this process. A holder that died is taken over. The
 * folders made for the lock go with it when nothing else is in them: a setup that only refuses leaves nothing behind.
 * @param {string} path @param {(ms: number) => Promise<void>} sleep @param {(owner: LockRecord) => unknown} onWait called, and
 * waited for, at every try that finds another one holding it
 * @returns {Promise<() => void>} ends the turn
 */
export async function takeTurn(path, sleep, onWait) {
  const folder = dirname(path)
  /** @type {string | undefined} */
  let made
  for (;;) {
    made = mkdirSync(folder, { recursive: true, mode: 0o700 }) ?? made
    let lock
    try {
      lock = acquireLockFile(path, lockRecord(process.pid, Date.now()), 'held')
    } catch (error) {
      // The holder before this one just removed the folder it had made.
      if (error?.code === 'ENOENT') continue
      throw error
    }
    if (lock.kind === 'acquired') {
      const { release } = lock
      return () => {
        release()
        if (made !== undefined) removeEmptyFolders(folder, made)
      }
    }
    await onWait(lock.owner)
    await sleep(TURN_POLL_MS)
    // A virtual clock's sleep can end without the event loop turning, and a holder in this process needs it to go on.
    await new Promise(resolve => setImmediate(resolve))
  }
}

/**
 * Take the setup lock (see {@link acquireLockFile}). Neither `setStep` nor `release` throws: setup's own result must not
 * depend on them. A lock that could not be removed names a process that is about to end, so the next run takes it over.
 * @param {string} home @param {number} nowMs @param {number} [pid] @param {IdentityPort} [port]
 * @returns {LockResult}
 */
export function acquireSetupLock(home, nowMs, pid = process.pid, port = HOST_PROCESSES) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  const path = lockPath(home)
  let current = lockRecord(pid, nowMs, port)
  const lock = acquireLockFile(path, current, 'stale', port)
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
    setStep: (step, stepMs = Date.now()) => {
      if (step !== current.step) current = { ...current, step, stepStartedAt: new Date(stepMs).toISOString() }
      if (!released) attempt(`step=${step}`, () => writePrivateFile(path, `${JSON.stringify(current)}\n`))
    },
    release,
  }
}

/**
 * What a command says that finds another `kovo setup` at work: which one, and the way out when that one hangs.
 * @param {LockRecord} owner @param {string} step @param {{ platform: NodeJS.Platform, now: number }} at
 */
export function setupRunsText(owner, step, { platform, now }) {
  const wait = 'Wait a few seconds, then check progress.'
  // An unreadable lock names no process: that one is just starting, or the next command finds the lock to be damage.
  if (owner.pid === 0) return `Kovo setup is already running (it is just starting). ${wait}`
  const began = Date.parse(owner.startedAt)
  const since = Number.isNaN(began) ? '' : ` since ${clock(began, now)}`
  const end = platform === 'win32' ? `taskkill /PID ${owner.pid} /F` : `kill ${owner.pid}`
  return `Kovo setup is already running (step: ${step}) in process ${owner.pid}${since}. ${wait} If nothing moves, close the window ` +
    `it runs in, or end that process with \`${end}\`, and run \`kovo setup\` again.`
}
