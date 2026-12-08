/**
 * Repo-wide kovo-dispatch merge lock (`<git-common-dir>/kovo-dispatch-merge.lock`), extracted from
 * kovo-dispatch-results.mjs (re-exported there). mkdir-atomic, owner.json `{ pid, host, at }`, same-host
 * dead-owner and unreadable-owner orphan reclaim — byte-compatible with merge-stream.sh `acquire_merge_lock`.
 *
 * Invariant: the lock covers ONLY mechanical merge gates (merge-batch.mjs / merge-stream.sh), never an LLM
 * call. Ownership is tracked per async call chain (AsyncLocalStorage), so:
 *   - `withMergeLock` is re-entrant within ONE chain (a merge gate re-run under an outer holder never
 *     self-deadlocks), while concurrent chains in the same process still serialize on the mkdir;
 *   - `withMergeLockReleased` drops a lock the current chain holds for the duration of `fn` (an AUTO_REPAIR
 *     worker spawn) and re-acquires it before returning to the holder, so a multi-minute repair never
 *     starves other batches in MERGE_WAIT and its own merge-stream.sh never inherits an ancestor-held lock.
 */

import { AsyncLocalStorage } from 'node:async_hooks'
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'

export const MERGE_LOCK_NAME = 'kovo-dispatch-merge.lock'
export const MERGE_LOCK_POLL_MS = 2000
export const MERGE_LOCK_TIMEOUT_MS = 6 * 3600 * 1000
/** Stale lock without a readable owner file (crash between mkdir and write) is reclaimed after this. */
export const MERGE_LOCK_ORPHAN_MS = 60_000

/** Per async chain: lockDir -> { owned } tokens this chain holds (disposed with the chain's frames). */
const chainLocks = new AsyncLocalStorage()

function pidAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code === 'EPERM'
  }
}

const sleepMs = ms => new Promise(r => setTimeout(r, ms))

function lockIsStale(lockDir, ownerFile, isAlive, now) {
  try {
    const owner = JSON.parse(readFileSync(ownerFile, 'utf8'))
    return owner.host === hostname() && Number.isInteger(owner.pid) && !isAlive(owner.pid)
  } catch {
    try {
      return now() - statSync(lockDir).mtimeMs > MERGE_LOCK_ORPHAN_MS
    } catch {
      return false // vanished between mkdir and stat: just retry
    }
  }
}

async function acquireMergeLock(lockDir, deps = {}) {
  const { pollMs = MERGE_LOCK_POLL_MS, timeoutMs = MERGE_LOCK_TIMEOUT_MS } = deps
  const { isAlive = pidAlive, sleep = sleepMs, now = Date.now, onWait } = deps
  const ownerFile = join(lockDir, 'owner.json')
  const startedAt = now()
  let waited = false
  for (;;) {
    try {
      mkdirSync(lockDir)
      const owner = { pid: process.pid, host: hostname(), at: new Date(now()).toISOString() }
      writeFileSync(ownerFile, JSON.stringify(owner))
      return
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
    }
    if (lockIsStale(lockDir, ownerFile, isAlive, now)) {
      rmSync(lockDir, { recursive: true, force: true })
      continue
    }
    if (now() - startedAt > timeoutMs) {
      throw new Error(`merge lock ${lockDir} still held after ${Math.round(timeoutMs / 1000)}s`)
    }
    if (!waited) onWait?.()
    waited = true
    await sleep(pollMs)
  }
}

const heldToken = lockDir => {
  const token = chainLocks.getStore()?.get(lockDir)
  return token?.owned ? token : null
}

/** Run `fn` holding the repo-wide merge lock (re-entrant within the current async chain). */
export async function withMergeLock(lockDir, fn, deps = {}) {
  if (heldToken(lockDir)) return fn()
  await acquireMergeLock(lockDir, deps)
  const token = { owned: true }
  const scope = new Map(chainLocks.getStore() ?? [])
  scope.set(lockDir, token)
  try {
    return await chainLocks.run(scope, fn)
  } finally {
    if (token.owned) rmSync(lockDir, { recursive: true, force: true })
    token.owned = false
  }
}

/**
 * Run `fn` (an LLM repair worker spawn) with the merge lock NOT held by the current chain: when the chain
 * holds it, release it first (MERGE_LOCK_RELEASED_FOR_REPAIR) and re-acquire it before returning
 * (MERGE_LOCK_REACQUIRED) so the holder's next merge gate runs serialized again. A re-acquire failure
 * leaves the token unowned (the holder's frame never removes a lock another process now owns) and throws.
 */
export async function withMergeLockReleased(lockDir, fn, deps = {}) {
  const token = heldToken(lockDir)
  if (!token) return fn()
  const { say = () => {} } = deps
  rmSync(lockDir, { recursive: true, force: true })
  token.owned = false
  say(`[kovo-dispatch] MERGE_LOCK_RELEASED_FOR_REPAIR lock=${lockDir}`)
  const scope = new Map(chainLocks.getStore())
  scope.delete(lockDir)
  try {
    return await chainLocks.run(scope, fn)
  } finally {
    await acquireMergeLock(lockDir, deps)
    token.owned = true
    say(`[kovo-dispatch] MERGE_LOCK_REACQUIRED lock=${lockDir}`)
  }
}
