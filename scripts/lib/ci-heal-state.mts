/**
 * ci-heal-state.json persistence for scripts/ci-auto-heal.mjs: the ONE write path.
 *
 * `--check` runs lock-free (no ci-heal.pid) next to a `--heal` that is dispatching / landing, and both hold a
 * snapshot loaded before slow `gh` round-trips. A blind `saveState(snapshot)` from the slower process would roll a
 * landed heal back (`merged` -> `dispatching`). So every write goes through `commitHealState` /
 * `updateHealState`: under the owner-checked `ci-heal-state.json.lock` (withFileLockSync) it re-reads the file
 * and applies this process's changes on top, forward-only:
 *   - attempts are keyed by `n@at`; an attempt's outcome only moves forward (dispatching -> any terminal outcome;
 *     `merged` is terminal and never overwritten);
 *   - `rerunCount` is a max; `firstSeenAt` / `escalatedAt` keep the earliest stamp;
 *   - `classification` + `localVerify` travel together and the newer `classification.at` wins;
 *   - `consecutive` applies this process's delta since its last load/commit (a green reset landed meanwhile stays).
 */
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { withFileLockSync } from './file-lock.mts'

export interface HealStatePaths {
  readonly stateDir: string
  readonly stateFile: string
}
interface Stamped {
  readonly at?: string
}
export interface HealAttempt {
  n: number
  at: string
  outcome: string
  [k: string]: unknown
}
export interface HealRun {
  attempts: HealAttempt[]
  rerunCount: number
  firstSeenAt?: string
  escalatedAt?: string
  classification?: Stamped
  localVerify?: Stamped
  [k: string]: unknown
}
export interface HealState {
  version: 1
  consecutive: number
  runs: Record<string, HealRun>
  lastGreen: unknown
}

/** Newest runs kept in the state file. */
const MAX_PERSISTED_RUNS = 50
// Same short read-modify-write lock budget as the pool-leases / worker-registry ledgers.
const STATE_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'ci-heal-state',
  busyCode: 'ECIHEALSTATELOCKBUSY',
})

const emptyState = (): HealState => ({ version: 1, consecutive: 0, runs: {}, lastGreen: null })

export function loadState(paths: HealStatePaths): HealState {
  let text: string
  try {
    text = readFileSync(paths.stateFile, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return emptyState()
    throw err
  }
  let s: Partial<HealState> | null
  try {
    s = JSON.parse(text) as Partial<HealState> | null
  } catch {
    return emptyState() // torn/corrupt legacy file: start fresh (writes are atomic since)
  }
  if (!s || typeof s !== 'object' || !s.runs || typeof s.runs !== 'object') return emptyState()
  return {
    version: 1,
    consecutive: Number(s.consecutive) || 0,
    runs: s.runs,
    lastGreen: s.lastGreen ?? null,
  }
}

/** Atomic write: temp file in the same dir + rename, so a crash/concurrent reader never sees a torn file. */
export function writeFileAtomic(file: string, text: string, mode = 0o600): void {
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.tmp.${process.pid}.${Math.random().toString(36).slice(2, 10)}`
  try {
    writeFileSync(tmp, text, { mode })
    renameSync(tmp, file)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/** Raw atomic save (keeps the newest MAX_PERSISTED_RUNS runs). Callers outside this module use commit/update. */
export function saveState(paths: HealStatePaths, state: HealState): void {
  mkdirSync(paths.stateDir, { recursive: true })
  const ids = Object.keys(state.runs)
  for (const id of ids.slice(0, Math.max(0, ids.length - MAX_PERSISTED_RUNS))) delete state.runs[id]
  writeFileAtomic(paths.stateFile, `${JSON.stringify(state, null, 2)}\n`)
}

/** Forward-only outcome order: an in-flight attempt yields to any terminal outcome; `merged` never yields. */
function outcomeRank(outcome: string): number {
  if (outcome === 'merged') return 2
  return outcome === 'dispatching' ? 0 : 1
}

const attemptList = (v: unknown): HealAttempt[] => (Array.isArray(v) ? (v as HealAttempt[]) : [])
const attemptKey = (a: HealAttempt) => `${a.n}@${a.at}`
const earliest = (a?: string, b?: string) => (a && b ? (a <= b ? a : b) : (a ?? b))

function mergeAttempts(disk: HealAttempt[], mine: HealAttempt[]): HealAttempt[] {
  const out = new Map<string, HealAttempt>()
  for (const a of disk) out.set(attemptKey(a), a)
  for (const a of mine) {
    const prev = out.get(attemptKey(a))
    if (!prev || outcomeRank(a.outcome) >= outcomeRank(prev.outcome))
      out.set(attemptKey(a), { ...a })
  }
  return [...out.values()].sort((x, y) => x.n - y.n || x.at.localeCompare(y.at))
}

/** Forward-only merge of one run record (`mine` = this process's view). Pure. */
export function mergeRunRecord(disk: HealRun | undefined, mine: HealRun): HealRun {
  if (!disk) return { ...mine, attempts: attemptList(mine.attempts).map(a => ({ ...a })) }
  const mineNewer = String(mine.classification?.at ?? '') >= String(disk.classification?.at ?? '')
  const out: HealRun = { ...disk, ...mine }
  out.attempts = mergeAttempts(attemptList(disk.attempts), attemptList(mine.attempts))
  out.rerunCount = Math.max(Number(disk.rerunCount) || 0, Number(mine.rerunCount) || 0)
  const firstSeenAt = earliest(disk.firstSeenAt, mine.firstSeenAt)
  const escalatedAt = earliest(disk.escalatedAt, mine.escalatedAt)
  if (firstSeenAt) out.firstSeenAt = firstSeenAt
  if (escalatedAt) out.escalatedAt = escalatedAt
  const fresher = mineNewer ? mine : disk
  out.classification = fresher.classification
  out.localVerify = fresher.localVerify
  if (!out.classification) delete out.classification
  if (!out.localVerify) delete out.localVerify
  return out
}

/** Run `fn(fresh)` on the on-disk state under the state lock and persist the result. Returns what was written. */
export function updateHealState(paths: HealStatePaths, fn: (fresh: HealState) => void): HealState {
  mkdirSync(paths.stateDir, { recursive: true })
  return withFileLockSync(
    paths.stateFile,
    () => {
      const fresh = loadState(paths)
      fn(fresh)
      saveState(paths, fresh)
      return fresh
    },
    STATE_LOCK,
  )
}

/**
 * Commit this process's in-memory `mine` (loaded at `baseConsecutive`) onto the current file under the lock:
 * run records merge forward-only and `consecutive` moves by this process's delta. Returns the new consecutive
 * baseline (callers keep `mine.consecutive` and their baseline in sync with it).
 */
export function commitHealState(
  paths: HealStatePaths,
  mine: HealState,
  baseConsecutive: number,
): number {
  const written = updateHealState(paths, fresh => {
    for (const [id, run] of Object.entries(mine.runs))
      fresh.runs[id] = mergeRunRecord(fresh.runs[id], run)
    fresh.consecutive = Math.max(0, fresh.consecutive + (mine.consecutive - baseConsecutive))
  })
  return written.consecutive
}
