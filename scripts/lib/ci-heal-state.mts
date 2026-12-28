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
 *   - `ownedFix` (the one owned fix job after exhaustion) is forward-only too (`mergeOwnedFix`);
 *   - `consecutive` applies this process's delta since its last load/commit (a green reset landed meanwhile stays).
 */
import { mkdirSync, readFileSync } from 'node:fs'
import { writeFileAtomic } from './atomic-write.mts'
import { type BootIdentity, type OwnerAlive, parseBootIdentity } from './boot-safe-lock.mts'
import { withFileLockSync } from './file-lock.mts'

export interface HealStatePaths {
  readonly stateDir: string
  readonly stateFile: string
}
/** A heal attempt's outcome when the dispatcher proved a main commit after the failed head already fixed the red. */
export const HEAL_ALREADY_ON_MAIN = 'already_on_main'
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
  ownedFix?: OwnedFix
  [k: string]: unknown
}

/**
 * The ONE owned fix job a red run gets once its heal attempts are exhausted. `running` names its owner (the
 * ci-auto-heal process that dispatches and lands it): while that owner is alive nothing escalates. `deferred` never ran
 * (dispatch infra unavailable: the next tick starts it again); `failed` escalates; `merged` healed the run (or main already held the fix); `enqueued`
 * handed it to the merge train (which lands and pushes it).
 */
interface OwnedFixOwner {
  readonly stream: string
  readonly host: string
  readonly pid: number
  /** `pid`'s boot-safe identity (`currentOwner()`); null in a state file written before it existed. */
  readonly owner: BootIdentity | null
  readonly startedAt: string
}
export type OwnedFix =
  | (OwnedFixOwner & { readonly status: 'running' })
  | (OwnedFixOwner & {
      readonly status: 'merged' | 'failed' | 'deferred'
      readonly endedAt: string
      readonly detail: string
    })
  | (OwnedFixOwner & {
      readonly status: 'enqueued'
      readonly endedAt: string
      readonly detail: string
      /** The head handed to the train (ci-heal-train-fate.mts reads its ticket back); absent in pre-fix state files. */
      readonly sha?: string
    })

/** Forward-only: a later start wins; for the same start a settled outcome never reverts to `running`. Pure. */
export function mergeOwnedFix(disk?: OwnedFix, mine?: OwnedFix): OwnedFix | undefined {
  if (!disk || !mine) return mine ?? disk
  if (disk.startedAt !== mine.startedAt) return disk.startedAt > mine.startedAt ? disk : mine
  return mine.status === 'running' && disk.status !== 'running' ? disk : mine
}

/**
 * Whether a `running` owned fix still has a live owner. An owner on another host cannot be probed: it is never
 * presumed dead (no escalation over a job that may still land).
 */
export function ownedFixOwnerAlive(
  fix: OwnedFix,
  { host, isAlive }: { host: string; isAlive: OwnerAlive },
): boolean {
  if (fix.status !== 'running') return false
  // A state file written before the boot identity carries no `owner`: parsed to null (PID probe only).
  return fix.host !== host || isAlive(fix.pid, parseBootIdentity(fix.owner))
}
export interface HealState {
  version: 1
  consecutive: number
  runs: Record<string, HealRun>
  lastGreen: unknown
}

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

// Atomic writes go through the shared leaf (`./atomic-write.mts`); re-exported for existing callers.
export { writeFileAtomic }

/** Raw atomic save (keeps the newest 50 runs). Callers outside this module use commit/update. */
export function saveState(paths: HealStatePaths, state: HealState): void {
  mkdirSync(paths.stateDir, { recursive: true })
  const ids = Object.keys(state.runs)
  for (const id of ids.slice(0, Math.max(0, ids.length - 50))) delete state.runs[id]
  writeFileAtomic(paths.stateFile, `${JSON.stringify(state, null, 2)}\n`)
}

/**
 * Forward-only outcome order: an in-flight attempt yields to any terminal outcome; `merged` / `enqueued` never yield.
 * `enqueued` is only a hand-off: ci-heal-train-fate.mts reads the train ticket back to decide whether it landed.
 */
function outcomeRank(outcome: string): number {
  if (outcome === 'merged' || outcome === 'enqueued' || outcome === HEAL_ALREADY_ON_MAIN) return 2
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
  const ownedFix = mergeOwnedFix(disk.ownedFix, mine.ownedFix)
  if (ownedFix) out.ownedFix = ownedFix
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
