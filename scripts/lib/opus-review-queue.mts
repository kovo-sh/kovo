/**
 * The shared review queue file (`{ version: 1, entries: [...], waves: [...] }`): the audit log of degraded reviews, P1
 * findings and overrides written by scripts/opus-diff-review.mjs and the post-merge review, plus the legacy `waves`
 * history. One locked read-modify-write path; a corrupt file is never overwritten.
 */
import { spawnSync } from 'node:child_process'
import { closeSync, mkdirSync, openSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'

/** The canonical queue; other top-level keys of the file are preserved. */
export interface ReviewQueue {
  version: number
  entries: unknown[]
  waves: unknown[]
}

/** Bounded audit history kept in the queue file (`entries` from this gate, legacy `waves` history). */
export const QUEUE_MAX_ENTRIES = 500
export const QUEUE_MAX_WAVES = 200
export const QUEUE_VERSION = 1
/** flock(1) wait on `<queue>.lock`; past it the write is refused (never unlocked). Holders only do a short RMW. */
const QUEUE_LOCK_WAIT_SEC = 10

export const defaultQueueFile = (env: NodeJS.ProcessEnv = process.env): string =>
  env.KOVO_REVIEW_QUEUE_FILE || join(env.HOME || homedir(), '.config', 'kovo', 'review-queue.json')

/** A review queue file that is not JSON / not a queue object: callers must refuse to overwrite it. */
export class ReviewQueueFormatError extends Error {}
export class ReviewQueueLockError extends Error {} // lock busy past QUEUE_LOCK_WAIT_SEC / flock failed: write refused

/**
 * Normalize any on-disk review-queue value to the canonical `{ version: 1, entries, waves }` shape shared by
 * opus-diff-review (`entries`) and the legacy `waves` history. Legacy bare arrays are `entries`; a partial
 * `{ entries }` / `{ waves }` gains the missing array. Throws ReviewQueueFormatError for non-object values or
 * non-array `entries` / `waves` (never guessed into an empty history).
 */
export function normalizeReviewQueue(value: unknown): ReviewQueue {
  if (Array.isArray(value)) return { version: QUEUE_VERSION, entries: value, waves: [] }
  if (!value || typeof value !== 'object')
    throw new ReviewQueueFormatError(
      `expected a JSON object, got ${value === null ? 'null' : typeof value}`,
    )
  const { entries = [], waves = [] } = value as { entries?: unknown; waves?: unknown }
  if (!Array.isArray(entries)) throw new ReviewQueueFormatError('"entries" is not an array')
  if (!Array.isArray(waves)) throw new ReviewQueueFormatError('"waves" is not an array')
  return { ...value, version: QUEUE_VERSION, entries, waves }
}

/** Read + normalize a queue file; a missing or blank file is an empty queue. */
export function readReviewQueue(queueFile: string): ReviewQueue {
  let raw = ''
  try {
    raw = readFileSync(queueFile, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err
  }
  if (!raw.trim()) return normalizeReviewQueue({})
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch (err) {
    throw new ReviewQueueFormatError(`not valid JSON (${(err as Error).message})`)
  }
  return normalizeReviewQueue(value)
}

/** Exclusive flock(1) on `lock` held by the returned fd: the kernel releases it on close/death (no stale-lock takeover). */
function acquireQueueLock(lock: string): number {
  const fd = openSync(lock, 'a')
  const r = spawnSync('flock', ['-w', `${QUEUE_LOCK_WAIT_SEC}`, '-E', '75', '3'], {
    stdio: ['ignore', 'ignore', 'pipe', fd],
  })
  if (r.status === 0) return fd
  closeSync(fd)
  const why =
    r.status === 75
      ? `busy for ${QUEUE_LOCK_WAIT_SEC}s`
      : `flock failed: ${r.error?.message ?? String(r.stderr).trim()}`
  throw new ReviewQueueLockError(`lock ${lock} ${why}`)
}

/**
 * The ONE read-modify-write path for the shared review queue: short flock, read + normalize (preserving
 * BOTH `entries` and `waves`), `mutate(queue)` in place, bound history (QUEUE_MAX_ENTRIES / QUEUE_MAX_WAVES),
 * atomic rename. Throws ReviewQueueFormatError / ReviewQueueLockError (file untouched): corrupt file / lock busy.
 */
export function updateReviewQueue(
  queueFile: string,
  mutate: (queue: ReviewQueue) => void,
): ReviewQueue {
  mkdirSync(dirname(queueFile), { recursive: true, mode: 0o700 })
  const lock = `${queueFile}.lock`
  const fd = acquireQueueLock(lock)
  try {
    const queue = readReviewQueue(queueFile)
    mutate(queue)
    queue.entries = queue.entries.slice(-QUEUE_MAX_ENTRIES)
    queue.waves = queue.waves.slice(-QUEUE_MAX_WAVES)
    writeFileAtomic(queueFile, `${JSON.stringify(queue, null, 2)}\n`)
    return queue
  } finally {
    closeSync(fd) // keep the lock inode: unlinking it would let a waiter on the old inode and a new opener both hold it
  }
}

/**
 * Append gate entries (keeps the last QUEUE_MAX_ENTRIES, preserves `waves`). Never throws for a corrupt queue
 * file (the merge path must not crash on audit bookkeeping): it refuses to overwrite and warns on stderr.
 */
export function appendQueue(queueFile: string, entries: readonly unknown[]): ReviewQueue | null {
  if (!entries.length) return null
  try {
    return updateReviewQueue(queueFile, q => {
      q.entries.push(...entries)
    })
  } catch (err) {
    if (!(err instanceof ReviewQueueFormatError) && !(err instanceof ReviewQueueLockError))
      throw err
    const why =
      err instanceof ReviewQueueLockError
        ? err.message
        : `is not a valid queue file (${err.message})`
    const msg = `review queue ${queueFile} ${why}; refusing to overwrite`
    process.stderr.write(
      `opus-diff-review: ${msg}, ${entries.length} audit entr${entries.length === 1 ? 'y' : 'ies'} not recorded\n`,
    )
    return null
  }
}
