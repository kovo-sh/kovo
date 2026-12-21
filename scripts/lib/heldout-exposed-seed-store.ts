/**
 * Host-wide held-out seed exposure store (QA c60-332eff833e).
 *
 * Exposure history must outlive any single checkout: a per-checkout registry restarts empty in every
 * fresh worktree, so the deterministic HMAC draw would re-issue already-run held-out seeds as
 * certifying. The default store therefore lives beside the held-out salt, outside every checkout:
 * `$KOVO_BENCH_STATE_DIR/exposed-heldout-seeds.json`, defaulting to
 * `~/.config/guardian-bench/exposed-heldout-seeds.json`.
 *
 * - Writes run under an exclusive `withFileLockSync` lock and publish with an atomic same-directory
 *   rename, so concurrent worktrees never race or drop each other's records.
 * - Reads of the default store union in the legacy per-checkout registry
 *   (`benchmarks/realistic-bench/EXPOSED_SEEDS.json`) and every held-out seed in the checkout's
 *   local bench ledgers (`benchmarks/results/ledger.jsonl`, `benchmarks/results/runs/*.jsonl`); the
 *   first write migrates legacy records into the store so no history is lost.
 * - An explicit registry path (`--exposed-seeds`) receives the writes, but its reads ADD to the
 *   host-wide history above (never replace it), so a fresh path cannot un-expose a seed. Hermetic
 *   tests isolate the host store with `KOVO_BENCH_STATE_DIR`.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { HELDOUT_MIN, type SeedDomain } from '../../benchmarks/realistic-bench/generator/seeds.ts'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { withFileLockSync } from './file-lock.mts'

/** Pre-c60 per-checkout registry, now read (and migrated) as legacy history only. */
const LEGACY_EXPOSED_SEEDS_PATH = 'benchmarks/realistic-bench/EXPOSED_SEEDS.json'
const LEGACY_LEDGER_PATH = 'benchmarks/results/ledger.jsonl'
const LEGACY_PER_RUN_LEDGER_DIR = 'benchmarks/results/runs'
const EXPOSED_SEEDS_FILE_NAME = 'exposed-heldout-seeds.json'

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))

const LOCK_OPTIONS = {
  staleMs: 60_000,
  timeoutMs: 30_000,
  retryMs: 25,
  label: 'heldout-exposed-seed-store',
  busyCode: 'EXPOSED_SEEDS_LOCK_BUSY',
} as const

export interface ExposedSeedRecord {
  certificateId: string
  recordedAt: string
  domain: SeedDomain
  /** HMAC draw index bounds; `-1` when the certifying seeds were supplied explicitly (`--seeds`). */
  startIndex: number
  endIndex: number
  seeds: number[]
  gitSha?: string
}

export interface ExposedSeedState {
  schemaVersion: 1
  highestIndex: number
  exposedSeeds: Set<number>
  records: ExposedSeedRecord[]
}

/** Persistent host-wide exposure store path (`$KOVO_BENCH_STATE_DIR` or `~/.config/guardian-bench`). */
export function defaultExposedSeedsPath(env: NodeJS.ProcessEnv = process.env): string {
  const stateDir = env.KOVO_BENCH_STATE_DIR?.trim()
  return join(
    stateDir ? resolve(stateDir) : join(homedir(), '.config', 'guardian-bench'),
    EXPOSED_SEEDS_FILE_NAME,
  )
}

function resolveRepoPath(p: string, repoRoot: string): string {
  return isAbsolute(p) ? p : resolve(repoRoot, p)
}

function readRegistryRecords(abs: string): { highestIndex: number; records: ExposedSeedRecord[] } {
  if (!existsSync(abs)) return { highestIndex: -1, records: [] }
  const parsed = JSON.parse(readFileSync(abs, 'utf8')) as {
    highestIndex?: unknown
    records?: unknown
  }
  const records: ExposedSeedRecord[] = Array.isArray(parsed.records)
    ? parsed.records.filter(
        (r): r is ExposedSeedRecord =>
          typeof r === 'object' && r !== null && Array.isArray((r as ExposedSeedRecord).seeds),
      )
    : []
  const highestIndex =
    typeof parsed.highestIndex === 'number' && Number.isInteger(parsed.highestIndex)
      ? parsed.highestIndex
      : -1
  return { highestIndex, records }
}

/** Every held-out seed a checkout's local JSONL ledgers recorded (a ledger row means the world ran). */
function readLedgerHeldoutSeeds(repoRoot: string): Set<number> {
  const files = [resolve(repoRoot, LEGACY_LEDGER_PATH)]
  const runsDir = resolve(repoRoot, LEGACY_PER_RUN_LEDGER_DIR)
  if (existsSync(runsDir)) {
    for (const name of readdirSync(runsDir).sort()) {
      if (name.endsWith('.jsonl')) files.push(join(runsDir, name))
    }
  }
  const seeds = new Set<number>()
  for (const file of files) {
    if (!existsSync(file)) continue
    const lines = readFileSync(file, 'utf8').split(/\r?\n/)
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!.trim()
      if (!line || line.startsWith('#')) continue
      let row: unknown
      try {
        row = JSON.parse(line)
      } catch (err) {
        throw new Error(`Invalid JSON on line ${i + 1} of ${file}: ${(err as Error).message}`)
      }
      const seed =
        typeof row === 'object' && row !== null ? (row as { seed?: unknown }).seed : undefined
      if (typeof seed === 'number' && Number.isInteger(seed) && seed >= HELDOUT_MIN) seeds.add(seed)
    }
  }
  return seeds
}

const recordKey = (r: ExposedSeedRecord): string =>
  JSON.stringify([r.certificateId, r.domain, r.startIndex, r.endIndex, r.seeds])

function foldState(
  highestFloor: number,
  records: ExposedSeedRecord[],
  extraSeeds: Iterable<number>,
): ExposedSeedState {
  let highestIndex = highestFloor
  const exposedSeeds = new Set<number>(extraSeeds)
  for (const rec of records) {
    if (
      rec.domain === 'certify' &&
      typeof rec.endIndex === 'number' &&
      Number.isInteger(rec.endIndex)
    ) {
      if (rec.endIndex > highestIndex) highestIndex = rec.endIndex
    }
    // A seed executed in ANY HMAC domain is exposed: only the certify index cursor is per-domain.
    for (const s of rec.seeds) {
      if (typeof s === 'number' && Number.isInteger(s)) exposedSeeds.add(s)
    }
  }
  return { schemaVersion: 1, highestIndex, exposedSeeds, records }
}

interface StoreView {
  storePath: string
  /** Exposure view: the store's own history unioned with every other recorded source. */
  state: ExposedSeedState
  /** Records (and cursor) that belong in `storePath` itself; a write appends here only. */
  persisted: { highestIndex: number; records: ExposedSeedRecord[] }
}

/** Host-wide store unioned with the checkout's legacy registry and local bench ledgers. */
function readHostHistory(repoRoot: string): {
  highestIndex: number
  records: ExposedSeedRecord[]
  ledgerSeeds: Set<number>
} {
  const own = readRegistryRecords(defaultExposedSeedsPath())
  const legacy = readRegistryRecords(resolve(repoRoot, LEGACY_EXPOSED_SEEDS_PATH))
  return {
    highestIndex: Math.max(own.highestIndex, legacy.highestIndex),
    records: unionRecords(own.records, legacy.records),
    ledgerSeeds: readLedgerHeldoutSeeds(repoRoot),
  }
}

function unionRecords(a: ExposedSeedRecord[], b: ExposedSeedRecord[]): ExposedSeedRecord[] {
  const seen = new Set(a.map(recordKey))
  return [...a, ...b.filter(r => !seen.has(recordKey(r)))]
}

/**
 * An explicit registry path ADDS to the host-wide history, never replaces it: exposure is
 * monotonic, so pointing `--exposed-seeds` at a fresh file can never un-expose a held-out seed.
 */
function readStore(exposedPath: string | undefined, repoRoot: string): StoreView {
  const host = readHostHistory(repoRoot)
  if (exposedPath !== undefined) {
    const storePath = resolveRepoPath(exposedPath, repoRoot)
    const own = readRegistryRecords(storePath)
    const highest = Math.max(own.highestIndex, host.highestIndex)
    const records = unionRecords(own.records, host.records)
    return {
      storePath,
      state: foldState(highest, records, host.ledgerSeeds),
      persisted: { highestIndex: own.highestIndex, records: [...own.records] },
    }
  }
  return {
    storePath: defaultExposedSeedsPath(),
    state: foldState(host.highestIndex, host.records, host.ledgerSeeds),
    persisted: { highestIndex: host.highestIndex, records: [...host.records] },
  }
}

/**
 * Load recorded held-out seed exposure history (`highestIndex = -1` when no record exists yet).
 * The host-wide store unioned with the checkout's legacy history, plus `exposedPath` when given.
 */
export function loadExposedSeedState(
  exposedPath?: string,
  repoRoot: string = REPO_ROOT,
): ExposedSeedState {
  return readStore(exposedPath, repoRoot).state
}

/**
 * What a write does with entry seeds the registry already holds, decided under the store lock:
 * - `'refuse'`: a fresh certify draw claims its seeds; any already-exposed seed means a concurrent run
 *   drew (and will score) the same held-out worlds, so the write throws and records nothing.
 * - `'dedupe'`: explicit `--seeds` and smoke re-records drop already-exposed seeds (no duplicate record).
 */
export type ExposureOverlap = 'refuse' | 'dedupe'

/** Thrown by a `'refuse'` write whose seeds another run already exposed (nothing is written). */
export class HeldoutSeedOverlapError extends Error {
  override name = 'HeldoutSeedOverlapError'
  constructor(seeds: readonly number[]) {
    super(
      `held-out seed(s) ${seeds.join(',')} were already exposed by another run (concurrent draw); ` +
        'refusing to score them twice: re-run to draw fresh seeds',
    )
  }
}

/** Persist exposed held-out seeds and their highest HMAC index per certificate (locked, atomic). */
export function recordExposedHeldoutSeeds(
  entry: Omit<ExposedSeedRecord, 'recordedAt'> & { recordedAt?: string; overlap: ExposureOverlap },
  exposedPath?: string,
  repoRoot: string = REPO_ROOT,
): ExposedSeedState {
  const storePath =
    exposedPath !== undefined ? resolveRepoPath(exposedPath, repoRoot) : defaultExposedSeedsPath()
  return withFileLockSync(
    storePath,
    () => {
      const { state, persisted } = readStore(exposedPath, repoRoot)
      // Check and append under one lock: an unlocked read before the write lets two runs claim one seed.
      const overlapping = entry.seeds.filter(s => state.exposedSeeds.has(s))
      if (overlapping.length > 0 && entry.overlap === 'refuse')
        throw new HeldoutSeedOverlapError(overlapping)
      const seeds = entry.seeds.filter(s => !state.exposedSeeds.has(s))
      if (seeds.length === 0) return state
      const recordedAt = entry.recordedAt ?? new Date().toISOString()
      // Ledger-only legacy exposures migrate into the host store as a cursor-neutral record so they
      // survive the checkout (an explicit registry keeps only its own records; the union re-reads them).
      if (exposedPath === undefined) {
        const recorded = new Set(state.records.flatMap(r => r.seeds))
        const ledgerOnly = [...state.exposedSeeds]
          .filter(s => !recorded.has(s))
          .sort((a, b) => a - b)
        if (ledgerOnly.length > 0) {
          const migration: ExposedSeedRecord = {
            certificateId: 'legacy-ledger-migration',
            recordedAt,
            domain: 'certify',
            startIndex: -1,
            endIndex: -1,
            seeds: ledgerOnly,
          }
          persisted.records.push(migration)
          state.records.push(migration)
        }
      }
      const record: ExposedSeedRecord = {
        certificateId: entry.certificateId,
        recordedAt,
        domain: entry.domain,
        startIndex: entry.startIndex,
        endIndex: entry.endIndex,
        seeds,
        ...(entry.gitSha ? { gitSha: entry.gitSha } : {}),
      }
      persisted.records.push(record)
      state.records.push(record)
      if (record.domain === 'certify') {
        if (record.endIndex > persisted.highestIndex) persisted.highestIndex = record.endIndex
        if (record.endIndex > state.highestIndex) state.highestIndex = record.endIndex
      }
      for (const s of record.seeds) state.exposedSeeds.add(s)
      atomicWriteJsonSync(storePath, {
        schemaVersion: 1,
        highestIndex: persisted.highestIndex,
        records: persisted.records,
      })
      return state
    },
    LOCK_OPTIONS,
  )
}
