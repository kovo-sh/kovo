// One `kovo setup` at a time: `<kovoHome>/run/setup.lock` holds the owner pid and its current step. A lock whose pid
// is gone (the agent was killed, the computer restarted) is stale and is taken over.
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { isPidAlive, runDir } from './openrouter-signin.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'

const lockPath = home => join(runDir(home), 'setup.lock')

/**
 * @typedef {{pid:number, step:string|null, startedAt:string}} LockRecord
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

/** The live setup run, or null when no other process holds the lock. @returns {LockRecord | null} */
export function activeSetupRun(home, pid = process.pid) {
  const owner = readLock(home)
  return owner && owner.pid !== pid && isPidAlive(owner.pid) ? owner : null
}

/**
 * Take the setup lock. Exclusive create; a stale lock is removed and the create retried once.
 * @param {string} home @param {number} nowMs @param {number} [pid]
 * @returns {LockResult}
 */
export function acquireSetupLock(home, nowMs, pid = process.pid) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  const record = { pid, step: null, startedAt: new Date(nowMs).toISOString() }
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
