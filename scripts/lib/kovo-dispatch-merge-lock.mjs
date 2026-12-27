/**
 * Repo-wide kovo-dispatch merge lock (`<git-common-dir>/kovo-dispatch-merge.lock`), extracted from
 * kovo-dispatch-results.mjs (re-exported there). The CLI below lets merge-stream.sh use the same
 * directory lock and owner.json format `{ pid, host, at, nonce, bootId, pidStart }` (boot-safe-lock.mts).
 *
 * Invariant: the lock covers ONLY mechanical merge gates (merge-batch.mjs / merge-stream.sh), never an LLM
 * call. Ownership is tracked per async call chain (AsyncLocalStorage), so:
 *   - `withMergeLock` is re-entrant within ONE chain (a merge gate re-run under an outer holder never
 *     self-deadlocks), while concurrent chains in the same process still serialize on the mkdir;
 *   - `withMergeLockReleased` drops a lock the current chain holds for the duration of `fn` (an AUTO_REPAIR
 *     worker spawn) and re-acquires it before returning to the holder, so a multi-minute repair never
 *     starves other batches in MERGE_WAIT and its own merge-stream.sh never inherits an ancestor-held lock.
 * A subprocess may act under the lock ONLY when handed the acquisition's exact `{ pid, nonce }` lease token
 * (`mergeLockTokenEnv` -> `holdsMergeLockToken`): process ancestry never confers ownership, because one
 * dispatcher process runs many sibling job chains and only the holding chain may publish.
 */

import { AsyncLocalStorage } from 'node:async_hooks'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { hostname } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
  parseBootIdentityText,
} from './boot-safe-lock.mts'
import { readFileTextOrNull } from './file-lock.mts'

export const MERGE_LOCK_NAME = 'kovo-dispatch-merge.lock'
export const MERGE_LOCK_POLL_MS = 2000
export const MERGE_LOCK_TIMEOUT_MS = 6 * 3600 * 1000
/** Stale lock without a readable owner file (crash between mkdir and write) is reclaimed after this. */
export const MERGE_LOCK_ORPHAN_MS = 60_000

/** Per async chain: lockDir -> ownership tokens (disposed with the chain's frames). */
const chainLocks = new AsyncLocalStorage()

/** The owner record's PID still runs on the boot it recorded with the same start time (boot-safe-lock.mts): a PID
 *  recycled after a reboot never holds the lock. */
const ownerLive = (pid, owner) => ownerAlive(pid, parseBootIdentity(owner))

export const MERGE_LOCK_TOKEN_ENV = 'KOVO_MERGE_LOCK_TOKEN'

const sleepMs = ms => new Promise(r => setTimeout(r, ms))

/** `realpathSync(path)`, or null when the lock is gone (released between the token check and the resolve). */
function realpathOrNull(path) {
  try {
    return realpathSync(path)
  } catch (err) {
    if (err?.code === 'ENOENT') return null
    throw err
  }
}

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

/**
 * flock(1) `file` on an fd this process owns and run `fn` while it is held. flock locks the open file description
 * shared by the subprocess's fd 3 and our fd, so the lock stays held through fn() and is released by closeSync (or
 * this process dying). Keep `file` a stable inode across acquisitions (never remove it). `wait: false` probes only:
 * returns `{ busy: true }` without running `fn` when another open file description holds the lock.
 */
function withFlock(file, fn, { wait = true } = {}) {
  const fd = openSync(file, 'a')
  try {
    const args = wait ? ['-x', '3'] : ['-x', '-n', '-E', '75', '3']
    const result = spawnSync('flock', args, { stdio: ['ignore', 'ignore', 'inherit', fd] })
    if (result.error) throw result.error
    if (!wait && result.status === 75) return { busy: true }
    if (result.status !== 0)
      throw new Error(`could not flock ${file} (${result.signal ?? result.status})`)
    return { busy: false, value: fn() }
  } finally {
    closeSync(fd)
  }
}

const withReapLock = (lockDir, fn) => withFlock(`${lockDir}.reap`, fn).value

function tryAcquire(lockDir, pid, { isAlive = ownerLive, now = Date.now } = {}) {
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
        (owner
          ? sameHost && !isAlive(owner.pid, owner)
          : now() - lock.mtimeMs > MERGE_LOCK_ORPHAN_MS)
      if (!stale) return { state: sameHost ? 'local' : 'busy', pid: owner?.pid }
      reapedPid = owner?.pid ?? 'unknown'
      rmSync(lockDir, { recursive: true })
      mkdirSync(lockDir)
    }
    const nonce = randomUUID()
    try {
      writeFileSync(
        ownerFile,
        JSON.stringify({
          ...bootIdentity(pid),
          pid,
          host,
          at: new Date(now()).toISOString(),
          nonce,
        }),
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

/**
 * A live process of this host holds the lock right now: a waiter's poll needs one file read, never the flock(1) child
 * `tryAcquire` starts. Anything else (free, dead owner, no readable owner, another host) goes through `tryAcquire`.
 */
function heldByLiveOwner(lockDir, { isAlive = ownerLive } = {}) {
  const owner = readOwner(join(lockDir, 'owner.json'))
  return owner?.host === hostname() && isAlive(owner.pid, owner)
}

async function acquireMergeLock(lockDir, deps = {}) {
  const { pollMs = MERGE_LOCK_POLL_MS, timeoutMs = MERGE_LOCK_TIMEOUT_MS } = deps
  const { sleep = sleepMs, now = Date.now, onWait } = deps
  const startedAt = now()
  let waited = false
  for (;;) {
    if (!waited || !heldByLiveOwner(lockDir, deps)) {
      const result = tryAcquire(lockDir, process.pid, deps)
      if (result.state === 'owned') return result.nonce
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
  return token?.nonce ? token : null
}

/**
 * Run `fn(lease)` holding the repo-wide merge lock (re-entrant within the current async chain). `lease` is this
 * acquisition's live owner token `{ lockDir, pid, nonce }` (nonce null while released for a repair); hand it to a
 * subprocess that must act under the lock via `mergeLockTokenEnv(lease)`.
 */
export async function withMergeLock(lockDir, fn, deps = {}) {
  const held = heldToken(lockDir)
  if (held) return fn(held)
  const token = { lockDir: null, pid: process.pid, nonce: null }
  token.nonce = await acquireMergeLock(lockDir, deps)
  token.lockDir = realpathSync(lockDir) // owned (exists) now; canonical so any spelling of the path matches
  const scope = new Map(chainLocks.getStore() ?? [])
  scope.set(lockDir, token)
  try {
    return await chainLocks.run(scope, () => fn(token))
  } finally {
    // The work's outcome (value or error) stands: a failed release is logged, never swapped in for it.
    try {
      releaseMergeLock(lockDir, process.pid, token.nonce)
    } catch (err) {
      const say = deps.say ?? (line => process.stderr.write(`${line}\n`))
      say(
        `[kovo-dispatch] MERGE_LOCK_RELEASE_FAILED lock=${lockDir} error=${JSON.stringify(String(err?.message ?? err))}`,
      )
    }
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

/** Env carrying `lease` (a currently-owned `withMergeLock` token) to exactly one subprocess acting under it. */
export function mergeLockTokenEnv(lease) {
  if (!lease?.nonce) throw new Error('merge lock lease is not currently owned; nothing to hand off')
  const { lockDir, pid, nonce } = lease
  return { [MERGE_LOCK_TOKEN_ENV]: JSON.stringify({ lockDir, pid, nonce }) }
}

/**
 * Does the encoded lease token (MERGE_LOCK_TOKEN_ENV) name the CURRENT live owner of `lockDir`? Exact
 * `{ lockDir, host, pid, nonce }` match only; a dead owner pid is stale (the caller acquires and reaps it).
 */
export function holdsMergeLockToken(lockDir, encoded, { isAlive = ownerLive } = {}) {
  if (!encoded) return false
  const token = JSON.parse(encoded)
  if (typeof token?.nonce !== 'string' || !token.nonce) return false
  if (token.lockDir !== realpathOrNull(lockDir)) return false
  const owner = readOwner(join(lockDir, 'owner.json'))
  return (
    owner?.host === hostname() &&
    owner.pid === token.pid &&
    owner.nonce === token.nonce &&
    isAlive(owner.pid, owner)
  )
}

/** `env` minus any merge / queue lock lease: a fan-out spawner never passes its own lease on to every child. */
export function withoutMergeLockLease(env) {
  const { [MERGE_LOCK_TOKEN_ENV]: _lease, [QUEUE_LOCK_TOKEN_ENV]: _queueLease, ...rest } = env
  return rest
}

/**
 * The merge-train queue lock (`<state>/merge-queue.lock` flock + `.owner` record, merge-train-queue-store.mts
 * `acquireQueueLock`) is handed off the same way: its holder passes the acquisition's `{ lockPath, pid, nonce }`
 * lease to exactly one child in QUEUE_LOCK_TOKEN_ENV; process ancestry never confers ownership.
 */
export const QUEUE_LOCK_TOKEN_ENV = 'KOVO_QUEUE_LOCK_TOKEN'

/**
 * `<lockPath>.owner` (`pid=` / `nonce=` / boot-safe `owner=` lines), or null when absent / without a pid. `owner` is
 * null for a record written before boot identities (judged by the PID probe, the nonce and the flock probe).
 */
function readQueueOwner(lockPath) {
  const text = readFileTextOrNull(`${lockPath}.owner`)
  if (text === null) return null
  const field = name =>
    text
      .split('\n')
      .find(l => l.startsWith(`${name}=`))
      ?.slice(name.length + 1)
  const pid = Number(field('pid'))
  if (!Number.isSafeInteger(pid) || pid <= 0) return null
  return { pid, nonce: field('nonce') ?? '', owner: parseBootIdentityText(field('owner')) }
}

/**
 * Does the encoded queue lock lease (QUEUE_LOCK_TOKEN_ENV) name the CURRENT live holder of `lockPath`? Exact
 * `{ lockPath, pid, nonce }` match against the `.owner` record, a live owner pid, AND the flock really held (a
 * non-blocking probe from a fresh open file description finds it busy), so a stale `.owner` never grants it.
 */
export function holdsQueueLockToken(lockPath, encoded, { isAlive = ownerLive } = {}) {
  if (!encoded) return false
  const token = JSON.parse(encoded)
  if (typeof token?.nonce !== 'string' || !token.nonce) return false
  if (token.lockPath !== realpathOrNull(lockPath)) return false
  const owner = readQueueOwner(lockPath)
  if (owner?.pid !== token.pid || owner.nonce !== token.nonce || !isAlive(owner.pid, owner.owner))
    return false
  return withFlock(lockPath, () => {}, { wait: false }).busy
}

/**
 * CLI for merge-stream.sh: `acquire|release <lockDir> <ownerPid> [nonce]`; `holds <lockDir>` / `holds-queue
 * <lockPath>` read the merge / queue lock lease from MERGE_LOCK_TOKEN_ENV / QUEUE_LOCK_TOKEN_ENV (never argv) and
 * print `held <ownerPid>` only when it names the live owner exactly.
 */
function runCli([command, lockDir, ownerPid, nonce]) {
  if (!lockDir) throw new Error('expected a lock path')
  if (command === 'holds' || command === 'holds-queue') {
    const queue = command === 'holds-queue'
    const encoded = process.env[queue ? QUEUE_LOCK_TOKEN_ENV : MERGE_LOCK_TOKEN_ENV]
    try {
      if ((queue ? holdsQueueLockToken : holdsMergeLockToken)(lockDir, encoded))
        return console.log(`held ${JSON.parse(encoded).pid}`)
      console.log('not-held lease does not name the live owner')
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err
      console.log('not-held unreadable lease token')
    }
    return
  }
  const pid = Number(ownerPid)
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error('expected an owner PID')
  if (command === 'acquire') {
    const result = tryAcquire(lockDir, pid)
    console.log([result.state, result.nonce ?? result.pid, result.reapedPid].join(' '))
  } else if (command === 'release') {
    releaseMergeLock(lockDir, pid, nonce)
  } else {
    throw new Error(`unknown merge-lock command: ${command}`)
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  runCli(process.argv.slice(2))
}
