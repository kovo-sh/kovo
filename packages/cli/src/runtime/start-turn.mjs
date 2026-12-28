// One start at a time for each of Kovo's Linux sandboxes, the VM and the rootless Docker: two `kovo` commands may run at once.
import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { acquireLockFile, lockRecord } from '../setup-lock.mjs'

const TURN_POLL_MS = 1_000

/**
 * Take the turn that `lockFile` stands for: a second start waits for the first, then finds what it started. A holder that died is
 * taken over. The turn is not reentrant: a caller that holds it and asks again waits for itself.
 * @param {{ sleep(ms: number): Promise<void> }} ctx @param {string} lockFile its folder is made when it is not there
 * @param {() => void} onWait called once, when another start has the turn @returns {Promise<() => void>} ends the turn
 */
export async function startTurn(ctx, lockFile, onWait) {
  mkdirSync(dirname(lockFile), { recursive: true, mode: 0o700 })
  for (let waited = false; ; waited = true) {
    const lock = acquireLockFile(lockFile, lockRecord(process.pid, Date.now()), 'held')
    if (lock.kind === 'acquired') return lock.release
    if (!waited) onWait()
    await ctx.sleep(TURN_POLL_MS)
  }
}
