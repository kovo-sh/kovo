/**
 * O(1) disk-ceiling accounting for the shared `check-unwired` parse cache (`unwired-parse-cache.ts`).
 *
 * Every cache-version directory carries a tracked byte counter (`.tracked-bytes`, atomic tmp + rename). A run that
 * wrote entries adds exactly the bytes it wrote to its own version's counter and sums the other versions' counters
 * (one `readdir` of the cache root + one tiny read per version), instead of stat-walking every entry on each write.
 * A version directory without a readable counter (first run of a version, a pre-counter legacy version, or a
 * deleted counter) is measured ONCE by a walk and the measurement becomes its counter: an unknown size is never
 * trusted as zero.
 *
 * Over the physical ceiling, stale cache-version directories (any version other than the running one — this code
 * can never hit their entries) are removed first; only when the running version alone still exceeds the ceiling is
 * it reset too. Below the ceiling nothing is deleted, so worktrees on different cache versions never thrash.
 *
 * Accounting error is one-sided and bounded: overwrites (re-parsed discarded entries, concurrent same-key writers)
 * over-count; two runs finishing concurrently can lose one run's delta (an under-count bounded by that run's writes).
 */
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'

const COUNTER_FILE = '.tracked-bytes'

export interface ParseCacheCeilingOutcome {
  /** Stale cache-version directories removed because the root exceeded the ceiling. */
  staleVersionsRemoved: number
  /** Tracked root bytes when the running version itself was reset (null = not reset). */
  resetAtBytes: number | null
}

const isEnoent = (err: unknown): boolean => (err as NodeJS.ErrnoException).code === 'ENOENT'

function readCounter(versionDir: string): number | null {
  let raw: string
  try {
    raw = readFileSync(join(versionDir, COUNTER_FILE), 'utf8')
  } catch (err) {
    if (isEnoent(err)) return null
    throw err
  }
  const n = Number(raw.trim())
  return Number.isSafeInteger(n) && n >= 0 ? n : null
}

function writeCounter(versionDir: string, bytes: number): void {
  mkdirSync(versionDir, { recursive: true })
  const tmp = join(
    versionDir,
    `${COUNTER_FILE}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`,
  )
  try {
    writeFileSync(tmp, `${bytes}\n`)
    renameSync(tmp, join(versionDir, COUNTER_FILE))
  } finally {
    rmSync(tmp, { force: true })
  }
}

/** One-time walk seeding a version's counter (a vanished directory measures 0). */
function measureBytes(abs: string): number {
  let entries
  try {
    entries = readdirSync(abs, { withFileTypes: true })
  } catch (err) {
    if (isEnoent(err)) return 0
    throw err
  }
  let total = 0
  for (const entry of entries) {
    const full = join(abs, entry.name)
    if (entry.isDirectory()) total += measureBytes(full)
    else if (entry.isFile()) total += statSync(full, { throwIfNoEntry: false })?.size ?? 0
  }
  return total
}

function trackedVersionBytes(versionDir: string): number {
  const counted = readCounter(versionDir)
  if (counted !== null) return counted
  const measured = measureBytes(versionDir)
  writeCounter(versionDir, measured)
  return measured
}

/** Move a version directory out of the cache root, then delete it (a concurrent remover winning is fine). */
function removeVersionDir(cacheRoot: string, versionDir: string, name: string): void {
  const doomed = `${cacheRoot}.reset-${process.pid}-${Date.now()}-${name}`
  try {
    renameSync(versionDir, doomed)
  } catch (err) {
    if (isEnoent(err)) return
    throw err
  }
  rmSync(doomed, { recursive: true, force: true })
}

/**
 * Account `writtenBytes` (bytes this run wrote under `<cacheRoot>/<version>/`) and enforce `maxBytes` over the
 * whole cache root without walking it.
 */
export function enforceParseCacheCeiling(
  cacheRoot: string,
  version: string,
  writtenBytes: number,
  maxBytes: number,
): ParseCacheCeilingOutcome {
  const currentDir = join(cacheRoot, version)
  const prior = readCounter(currentDir)
  // A missing counter is seeded by one measurement, which already includes this run's entries.
  const currentBytes = prior === null ? measureBytes(currentDir) : prior + writtenBytes
  writeCounter(currentDir, currentBytes)
  const stale = readdirSync(cacheRoot, { withFileTypes: true })
    .filter(entry => entry.isDirectory() && entry.name !== version)
    .map(entry => entry.name)
  let trackedBytes = currentBytes
  for (const name of stale) trackedBytes += trackedVersionBytes(join(cacheRoot, name))
  if (trackedBytes <= maxBytes) return { staleVersionsRemoved: 0, resetAtBytes: null }
  for (const name of stale) removeVersionDir(cacheRoot, join(cacheRoot, name), name)
  if (currentBytes <= maxBytes) {
    return { staleVersionsRemoved: stale.length, resetAtBytes: null }
  }
  removeVersionDir(cacheRoot, currentDir, version)
  return { staleVersionsRemoved: stale.length, resetAtBytes: trackedBytes }
}
