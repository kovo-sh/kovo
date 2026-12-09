/**
 * Repo-wide kovo-dispatch merge lock (`<git-common-dir>/kovo-dispatch-merge.lock`), extracted from
 * kovo-dispatch-results.mjs (re-exported there). The CLI below lets merge-stream.sh use the same
 * directory lock and owner.json format `{ pid, host, at, nonce }`.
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
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { hostname } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export const MERGE_LOCK_NAME = 'kovo-dispatch-merge.lock'
export const MERGE_LOCK_POLL_MS = 2000
export const MERGE_LOCK_TIMEOUT_MS = 6 * 3600 * 1000
/** Stale lock without a readable owner file (crash between mkdir and write) is reclaimed after this. */
export const MERGE_LOCK_ORPHAN_MS = 60_000

/** Per async chain: lockDir -> ownership tokens (disposed with the chain's frames). */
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

function readOwner(ownerFile) {
  try {
    const owner = JSON.parse(readFileSync(ownerFile, 'utf8'))
    if (Number.isSafeInteger(owner?.pid) && owner.pid > 0) return owner
  } catch (err) {
    if (!(err instanceof SyntaxError) && !['ENOENT', 'ENOTDIR', 'EACCES'].includes(err?.code))
      throw err
  }
  return null
}

function withReapLock(lockDir, fn) {
  // Keep this inode stable across acquisitions. flock locks the open file description
  // shared by the subprocess's fd 3 and our fd, so the lock stays held through fn().
  const fd = openSync(`${lockDir}.reap`, 'a')
  try {
    const result = spawnSync('flock', ['-x', '3'], { stdio: ['ignore', 'ignore', 'inherit', fd] })
    if (result.error) throw result.error
    if (result.status !== 0)
      throw new Error(`could not flock ${lockDir}.reap (${result.signal ?? result.status})`)
    return fn()
  } finally {
    closeSync(fd)
  }
}

function tryAcquire(lockDir, pid, { isAlive = pidAlive, now = Date.now } = {}) {
  return withReapLock(lockDir, () => {
    const ownerFile = join(lockDir, 'owner.json')
    const host = hostname()
    let reapedPid
    try {
      mkdirSync(lockDir)
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err
      const owner = readOwner(ownerFile)
      const sameHost = owner?.host === host
      const lock = statSync(lockDir, { throwIfNoEntry: false })
      const stale =
        lock?.isDirectory() &&
        (owner ? sameHost && !isAlive(owner.pid) : now() - lock.mtimeMs > MERGE_LOCK_ORPHAN_MS)
      if (!stale) return { state: sameHost ? 'local' : 'busy', pid: owner?.pid }
      reapedPid = owner?.pid ?? 'unknown'
      rmSync(lockDir, { recursive: true })
      mkdirSync(lockDir)
    }
    const nonce = randomUUID()
    try {
      writeFileSync(
        ownerFile,
        JSON.stringify({ pid, host, at: new Date(now()).toISOString(), nonce }),
      )
    } catch (err) {
      rmSync(lockDir, { recursive: true, force: true })
      throw err
    }
    return { state: 'owned', nonce, reapedPid }
  })
}

function releaseMergeLock(lockDir, pid, nonce) {
  if (!nonce) return
  withReapLock(lockDir, () => {
    const owner = readOwner(join(lockDir, 'owner.json'))
    if (owner?.pid === pid && owner.nonce === nonce) rmSync(lockDir, { recursive: true })
  })
}

async function acquireMergeLock(lockDir, deps = {}) {
  const { pollMs = MERGE_LOCK_POLL_MS, timeoutMs = MERGE_LOCK_TIMEOUT_MS } = deps
  const { sleep = sleepMs, now = Date.now, onWait } = deps
  const startedAt = now()
  let waited = false
  for (;;) {
    const result = tryAcquire(lockDir, process.pid, deps)
    if (result.state === 'owned') return result.nonce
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
  return token?.nonce ? token : null
}

/** Run `fn` holding the repo-wide merge lock (re-entrant within the current async chain). */
export async function withMergeLock(lockDir, fn, deps = {}) {
  if (heldToken(lockDir)) return fn()
  const token = { nonce: await acquireMergeLock(lockDir, deps) }
  const scope = new Map(chainLocks.getStore() ?? [])
  scope.set(lockDir, token)
  try {
    return await chainLocks.run(scope, fn)
  } finally {
    releaseMergeLock(lockDir, process.pid, token.nonce)
    token.nonce = null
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
  releaseMergeLock(lockDir, process.pid, token.nonce)
  token.nonce = null
  say(`[kovo-dispatch] MERGE_LOCK_RELEASED_FOR_REPAIR lock=${lockDir}`)
  const scope = new Map(chainLocks.getStore())
  scope.delete(lockDir)
  try {
    return await chainLocks.run(scope, fn)
  } finally {
    token.nonce = await acquireMergeLock(lockDir, deps)
    say(`[kovo-dispatch] MERGE_LOCK_REACQUIRED lock=${lockDir}`)
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const [command, lockDir, ownerPid, nonce] = process.argv.slice(2)
  const pid = Number(ownerPid)
  if (!lockDir || !Number.isSafeInteger(pid) || pid <= 0)
    throw new Error('expected a lock path and owner PID')
  if (command === 'acquire') {
    const result = tryAcquire(lockDir, pid)
    console.log([result.state, result.nonce ?? result.pid, result.reapedPid].join(' '))
  } else if (command === 'release') {
    releaseMergeLock(lockDir, pid, nonce)
  } else {
    throw new Error(`unknown merge-lock command: ${command}`)
  }
}
