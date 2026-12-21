// One `kovo setup` at a time: `<kovoHome>/run/setup.lock` holds the owner pid, its boot/start-time identity and its
// current step. A lock whose owner is gone (the agent was killed, the computer restarted and the pid was recycled, or
// the pid now belongs to another user's process) is stale and is taken over.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { runDir } from './openrouter-signin.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'

const lockPath = home => join(runDir(home), 'setup.lock')

/**
 * @typedef {{bootId:string, startTime:string}} OwnerIdentity
 * @typedef {{pid:number, step:string|null, startedAt:string, identity?:OwnerIdentity|null}} LockRecord
 * @typedef {{kind:'acquired', setStep:(step:string) => void, release:() => void}
 *   | {kind:'busy', owner:LockRecord}} LockResult
 */

/** @returns {LockRecord | null} */
function readLock(home) {
  try {
    const parsed = JSON.parse(readPrivateFile(lockPath(home)))
    return Number.isSafeInteger(parsed?.pid) ? parsed : { pid: 0, step: null, startedAt: '' }
  } catch (error) {
    // A half-written lock (crash between create and write) reads as stale.
    return error?.code === 'ENOENT' ? null : { pid: 0, step: null, startedAt: '' }
  }
}

/** `path`'s text, or null when the OS does not expose it (non-Linux `/proc`, or the process already exited). */
function readProcText(path) {
  try {
    return readFileSync(path, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ESRCH') return null
    throw error
  }
}

/**
 * The Linux boot id plus the process start time (`/proc/<pid>/stat` field 22, clock ticks since boot): together they
 * name one process instance, so a pid recycled after a reboot or a restart never matches. Null without `/proc`.
 * @returns {OwnerIdentity | null}
 */
function processIdentity(pid) {
  const bootId = readProcText('/proc/sys/kernel/random/boot_id')?.trim()
  const stat = readProcText(`/proc/${pid}/stat`)
  if (!bootId || stat === null) return null
  // `comm` (field 2) may hold spaces and parentheses: fields 3.. start after its last `)`.
  const startTime = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]
  return startTime ? { bootId, startTime } : null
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
  const current = processIdentity(owner.pid)
  return current !== null && current.bootId === recorded.bootId && current.startTime === recorded.startTime
}

/** The live setup run, or null when no other process holds the lock. @returns {LockRecord | null} */
export function activeSetupRun(home, pid = process.pid) {
  const owner = readLock(home)
  return owner && owner.pid !== pid && ownerAlive(owner) ? owner : null
}

/**
 * Take the setup lock. Exclusive create; a stale lock is removed and the create retried once.
 * @param {string} home @param {number} nowMs @param {number} [pid]
 * @returns {LockResult}
 */
export function acquireSetupLock(home, nowMs, pid = process.pid) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  const record = {
    pid,
    step: null,
    startedAt: new Date(nowMs).toISOString(),
    identity: processIdentity(pid),
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      writeFileSync(lockPath(home), `${JSON.stringify(record)}\n`, { mode: 0o600, flag: 'wx' })
      let released = false
      let current = record
      const write = next => {
        current = next
        if (!released) writePrivateFile(lockPath(home), `${JSON.stringify(current)}\n`)
      }
      const release = () => {
        if (released) return
        released = true
        if (readLock(home)?.pid === pid) rmSync(lockPath(home), { force: true })
        process.off('exit', release)
      }
      process.on('exit', release)
      return {
        kind: 'acquired',
        setStep: step => write({ ...current, step }),
        release,
      }
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error
      const owner = activeSetupRun(home, pid)
      if (owner) return { kind: 'busy', owner }
      rmSync(lockPath(home), { force: true })
    }
  }
  const owner = readLock(home)
  return { kind: 'busy', owner: owner ?? record }
}
