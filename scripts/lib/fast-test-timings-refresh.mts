/**
 * Fast-test timing seed refresh: the one authoritative writer of `scripts/fast-test-timings.json`.
 *
 * Every fast-test run prints `GATE_FILE_MS {...}` (measured per-file wall ms). This tool takes the N most
 * recent passing merge-gate logs, computes the per-file median, and merges it into the checked-in seed:
 * measured files are updated or added, entries for test files that no longer exist are pruned, and all
 * other entries are kept. The write is atomic (same-directory temp file + rename) and keeps the seed
 * schema `{ version: 1, files }` at 100ms granularity. Timings only steer scheduling, never pass/fail.
 *
 * No branch edits the seed by hand: ci-heal-timings-refresh.mts runs the same merge (`refreshStaleSeedText`) over
 * GitHub's own shard logs once the seed on main is stale and a Verify run is green, and lands it through the merge train.
 *
 * `run-fast-tests.sh --update-timings-seed` reuses `mergeTimingsSeed` + `writeTimingsSeedAtomic`.
 *
 * Incremental backfill (`--backfill --log <path>...`): seeds only test files the seed does not yet hold, from
 * explicit logs of any scoped run (e.g. `run-fast-tests.sh --suites-only --files-from <unseeded.txt>`), so new
 * test files get measured weights without a full blocking run. Existing entries are never overwritten; files
 * the producer reported as `  FAIL <file> (` are skipped (a log need not be fully passing); deleted files are
 * still pruned. Output keys are sorted by UTF-16 code unit (locale-independent, byte-stable across hosts).
 *
 * Drift (`--check`, `--if-stale`): `seedDrift` compares the seed with the tree: dead keys (test file gone) plus
 * missing keys (a discovered `.test.ts` under `tests/` the seed lacks) over the discovered count. Above
 * SEED_DRIFT_MAX_RATIO (10%) the seed is stale: `--check` exits 1 (read-only); `--if-stale` runs the requested
 * refresh only then (a fresh seed is left byte-identical), so a periodic regen never churns a healthy seed.
 *
 * CLI: node scripts/lib/fast-test-timings-refresh.mts [--log-dir <dir>] --last <n> [--seed <path>] [--repo <root>]
 *      node scripts/lib/fast-test-timings-refresh.mts --backfill --log <path> [--log <path>...] [--seed] [--repo]
 *      node scripts/lib/fast-test-timings-refresh.mts --check [--seed <path>] [--repo <root>]
 *      append --if-stale to either refresh form to refresh only a stale seed
 *   --log-dir  default $KOVO_MERGE_LOG_DIR, else <kovo gate state dir>/merge-logs (~/.config/kovo/merge-logs)
 *   --last     number of most recent passing logs to use (required; operator-chosen window)
 * Exits 1 when no usable log with GATE_FILE_MS data is found (nothing is written).
 */
import { randomUUID } from 'node:crypto'
import {
  existsSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { TIMINGS_SEED_REL } from './fast-test-timings-live.mts'
import { harvestGateFileMs } from './gate-shard-balance.mts'
import { discoverTestFiles } from '../test-tiers.ts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

export { TIMINGS_SEED_REL }
const SEED_GRANULARITY_MS = 100
const SUMMARY_RE = /^Fast-test summary \([^)]*\): \d+\/\d+ files passed, (\d+) failed/gm
// Per-file failure line printed by run-fast-tests.sh after the summary: `  FAIL tests/x.test.ts (N unlisted / ...`.
const FAILED_FILE_RE = /^ {2}FAIL (\S+) \(\d+ unlisted \//gm

/** Locale-independent key order (UTF-16 code units): the seed's bytes never depend on the host's ICU locale. */
const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Seed entry value: 100ms granularity, never below 100ms (keeps diffs small, avoids 0-weight files). */
export function seedMs(ms: number): number {
  return Math.max(SEED_GRANULARITY_MS, Math.round(ms / SEED_GRANULARITY_MS) * SEED_GRANULARITY_MS)
}

/** Read a seed's `files` map; a missing or malformed seed yields an empty map. */
export function readTimingsSeed(path: string): Map<string, number> {
  if (!existsSync(path)) return new Map()
  return parseTimingsSeed(readFileSync(path, 'utf8'), path)
}

/** A seed text's `files` map (`label` names it in the error); throws on non-JSON or a seed without `files`. */
export function parseTimingsSeed(text: string, label: string): Map<string, number> {
  const raw: unknown = JSON.parse(text)
  const files = raw && typeof raw === 'object' ? (raw as { files?: unknown }).files : undefined
  if (!files || typeof files !== 'object') throw new Error(`${label}: seed lacks a \`files\` map`)
  return new Map(
    Object.entries(files).filter(
      (e): e is [string, number] => typeof e[1] === 'number' && Number.isFinite(e[1]) && e[1] >= 0,
    ),
  )
}

/** A log passes when it holds at least one fast-test summary and every summary reports 0 failed files. */
export function isPassingGateLog(log: string): boolean {
  const failed = [...log.matchAll(SUMMARY_RE)].map(m => Number(m[1]))
  return failed.length > 0 && failed.every(n => n === 0)
}

/** Test files a fast-test log reports as failed (their GATE_FILE_MS sample is not used for backfill). */
function failedGateFiles(log: string): Set<string> {
  return new Set([...log.matchAll(FAILED_FILE_RE)].map(m => m[1]))
}

/** Backfill samples: each explicit log's GATE_FILE_MS minus its reported-failed files; empty logs are skipped. */
function harvestBackfillLogs(paths: readonly string[]): {
  logs: string[]
  samples: Map<string, number>[]
} {
  const logs: string[] = []
  const samples: Map<string, number>[] = []
  for (const path of paths) {
    const text = readFileSync(path, 'utf8')
    const failed = failedGateFiles(text)
    const ms = new Map([...harvestGateFileMs(text)].filter(([f]) => !failed.has(f)))
    if (ms.size === 0) continue
    logs.push(path)
    samples.push(ms)
  }
  return { logs, samples }
}

/** GATE_FILE_MS maps of the `last` most recent passing `*.log` files in `dir` (newest first). */
export function harvestRecentPassingLogs(
  dir: string,
  last: number,
): { logs: string[]; samples: Map<string, number>[] } {
  const entries = (existsSync(dir) ? readdirSync(dir) : [])
    .filter(name => name.endsWith('.log'))
    .map(name => ({ path: join(dir, name), mtime: statSync(join(dir, name)).mtimeMs }))
    .sort((a, b) => b.mtime - a.mtime || a.path.localeCompare(b.path))
  const logs: string[] = []
  const samples: Map<string, number>[] = []
  for (const { path } of entries) {
    if (samples.length >= last) break
    const text = readFileSync(path, 'utf8')
    if (!isPassingGateLog(text)) continue
    const ms = harvestGateFileMs(text)
    if (ms.size === 0) continue
    logs.push(path)
    samples.push(ms)
  }
  return { logs, samples }
}

/** Per-file median across samples (even counts average the middle pair). */
export function medianTimings(
  samples: readonly ReadonlyMap<string, number>[],
): Map<string, number> {
  const per = new Map<string, number[]>()
  for (const s of samples) for (const [f, ms] of s) per.set(f, [...(per.get(f) ?? []), ms])
  const out = new Map<string, number>()
  for (const [f, xs] of per) {
    const sorted = [...xs].sort((a, b) => a - b)
    const mid = sorted.length >> 1
    out.set(f, sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2)
  }
  return out
}

/**
 * Merge fresh measurements into an existing seed: fresh entries win (rounded via `seedMs`); kept and fresh
 * entries are dropped when `fileExists` says the test file is gone. Result is key-sorted.
 */
export function mergeTimingsSeed(
  existing: ReadonlyMap<string, number>,
  fresh: ReadonlyMap<string, number>,
  fileExists: (file: string) => boolean,
): { files: Record<string, number>; measured: number; kept: number; pruned: number } {
  const merged = new Map<string, number>()
  let kept = 0
  let pruned = 0
  for (const [f, ms] of existing) {
    if (fresh.has(f)) continue
    if (fileExists(f)) {
      merged.set(f, ms)
      kept += 1
    } else pruned += 1
  }
  let measured = 0
  for (const [f, ms] of fresh) {
    if (!fileExists(f)) continue
    merged.set(f, seedMs(ms))
    measured += 1
  }
  const files = Object.fromEntries([...merged].sort(([a], [b]) => byCodeUnit(a, b)))
  return { files, measured, kept, pruned }
}

/** Atomically publish the seed in its canonical `{ version: 1, files }` form. */
/** The seed's on-disk bytes (`{ version: 1, files }`): the one serializer every writer shares. */
export function formatTimingsSeed(files: Record<string, number>): string {
  return `${JSON.stringify({ version: 1, files }, null, 1)}\n`
}

export function writeTimingsSeedAtomic(path: string, files: Record<string, number>): void {
  const tmp = join(dirname(path), `.${basename(path)}.${randomUUID()}.tmp`)
  try {
    writeFileSync(tmp, formatTimingsSeed(files), { flag: 'wx' })
    renameSync(tmp, path)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
}

/** Above this share of (dead + missing) keys per discovered test file the seed is stale (`--check`, `--if-stale`). */
export const SEED_DRIFT_MAX_RATIO = 0.1 // kovo-cap: render:lane=seed-drift-report

export interface SeedDrift {
  /** Seed keys whose test file no longer exists. */
  readonly dead: readonly string[]
  /** Discovered test files the seed has no entry for. */
  readonly missing: readonly string[]
  /** (dead + missing) / discovered test files. */
  readonly ratio: number
  readonly stale: boolean
}

/** The seed's drift from the tree (`discovered` = every test file there, `fileExists` = repo-relative probe). */
export function seedDrift(
  seed: ReadonlyMap<string, number>,
  discovered: readonly string[],
  fileExists: (file: string) => boolean,
): SeedDrift {
  const dead = [...seed.keys()].filter(f => !fileExists(f)).sort(byCodeUnit)
  const missing = discovered.filter(f => !seed.has(f)).sort(byCodeUnit)
  const ratio = (dead.length + missing.length) / Math.max(1, discovered.length)
  return { dead, missing, ratio, stale: ratio > SEED_DRIFT_MAX_RATIO }
}

function treeSeedDrift(seedPath: string, repoRoot: string): SeedDrift {
  return seedDrift(readTimingsSeed(seedPath), discoverTestFiles(join(repoRoot, 'tests')), f =>
    existsSync(join(repoRoot, f)),
  )
}

const driftLine = (d: SeedDrift): string =>
  `${d.dead.length} dead, ${d.missing.length} missing (${(100 * d.ratio).toFixed(1)}% drift, ` +
  `stale above ${100 * SEED_DRIFT_MAX_RATIO}%)`

export interface RefreshResult {
  logs: string[]
  measured: number
  kept: number
  pruned: number
}

/** Where fresh samples come from: the newest passing gate logs (full refresh) or explicit logs (backfill). */
type RefreshSource =
  | { kind: 'recent'; logDir: string; last: number }
  | { kind: 'backfill'; logPaths: readonly string[] }

/**
 * Refresh `seedPath` from `source`; throws when no data is found. `recent` re-measures every sampled file;
 * `backfill` only adds files the seed lacks (existing weights stay put). Both prune deleted test files.
 */
export function refreshTimingsSeed(opts: {
  source: RefreshSource
  seedPath: string
  repoRoot: string
}): RefreshResult {
  const { source } = opts
  const existing = readTimingsSeed(opts.seedPath)
  let harvested: { logs: string[]; samples: Map<string, number>[] }
  let fresh: Map<string, number>
  switch (source.kind) {
    case 'recent':
      harvested = harvestRecentPassingLogs(source.logDir, source.last)
      if (harvested.samples.length === 0)
        throw new Error(`no passing merge-gate log with GATE_FILE_MS lines in ${source.logDir}`)
      fresh = medianTimings(harvested.samples)
      break
    case 'backfill':
      harvested = harvestBackfillLogs(source.logPaths)
      if (harvested.samples.length === 0)
        throw new Error(
          `no GATE_FILE_MS data for non-failed files in ${source.logPaths.join(', ')}`,
        )
      fresh = new Map([...medianTimings(harvested.samples)].filter(([f]) => !existing.has(f)))
      break
    default:
      return assertNever(source)
  }
  const r = mergeTimingsSeed(existing, fresh, f => existsSync(join(opts.repoRoot, f)))
  writeTimingsSeedAtomic(opts.seedPath, r.files)
  return { logs: harvested.logs, measured: r.measured, kept: r.kept, pruned: r.pruned }
}

/**
 * The refreshed bytes of a stale seed `text` over a tree's test files, from the fast-test logs `readLogs` returns (read
 * only when the seed is stale; `null`: leave it for now). Null when the seed is fresh. Throws when a log is not from a
 * passing run, or when the logs do not cover the tree well enough to make the seed fresh.
 */
export function refreshStaleSeedText(
  text: string,
  treeFiles: readonly string[],
  readLogs: () => readonly string[] | null,
): { readonly text: string; readonly summary: string } | null {
  const existing = parseTimingsSeed(text, TIMINGS_SEED_REL)
  const tree = new Set(treeFiles)
  const tests = treeFiles.filter(f => f.endsWith('.test.ts'))
  const inTree = (f: string) => tree.has(f)
  const before = seedDrift(existing, tests, inTree)
  if (!before.stale) return null
  const logs = readLogs()
  if (logs === null) return null
  if (!logs.every(isPassingGateLog)) throw new Error('a fast-test log is not from a passing run')
  const r = mergeTimingsSeed(existing, medianTimings(logs.map(harvestGateFileMs)), inTree)
  const after = seedDrift(new Map(Object.entries(r.files)), tests, inTree)
  if (after.stale) throw new Error(`the logs leave the seed stale: ${driftLine(after)}`)
  const counts = `${r.measured} measured, ${r.kept} kept, ${r.pruned} pruned`
  return { text: formatTimingsSeed(r.files), summary: `${counts}; was ${driftLine(before)}` }
}

function assertNever(x: never): never {
  throw new Error(`unhandled refresh source: ${JSON.stringify(x)}`)
}

function resolveSource(argv: string[], arg: (name: string) => string | undefined): RefreshSource {
  if (argv.includes('--backfill')) {
    const logPaths = argv.flatMap((a, i) => (a === '--log' ? [argv[i + 1]] : []))
    if (logPaths.length === 0 || logPaths.some(p => p === undefined || p.startsWith('--')))
      throw new Error('--backfill requires one or more --log <path>')
    return { kind: 'backfill', logPaths: logPaths.map(p => resolve(p)) }
  }
  const logDir = resolve(
    arg('--log-dir') ??
      (process.env.KOVO_MERGE_LOG_DIR?.trim() ||
        join(resolveKovoStatePath('gate', process.env), 'merge-logs')),
  )
  const last = Number(arg('--last'))
  if (!Number.isInteger(last) || last < 1) throw new Error('--last must be a positive integer')
  return { kind: 'recent', logDir, last }
}

function main(argv: string[]): number {
  const arg = (name: string): string | undefined => {
    const i = argv.indexOf(name)
    if (i < 0) return undefined
    const v = argv[i + 1]
    if (v === undefined) throw new Error(`${name} requires a value`)
    return v
  }
  try {
    const repoRoot = resolve(arg('--repo') ?? process.cwd())
    const seedPath = resolve(arg('--seed') ?? join(repoRoot, TIMINGS_SEED_REL))
    if (argv.includes('--check')) {
      const drift = treeSeedDrift(seedPath, repoRoot)
      console.log(`${drift.stale ? 'STALE' : 'FRESH'}: ${seedPath}: ${driftLine(drift)}`)
      return drift.stale ? 1 : 0
    }
    const source = resolveSource(argv, arg)
    if (argv.includes('--if-stale')) {
      const drift = treeSeedDrift(seedPath, repoRoot)
      if (!drift.stale) {
        console.log(`FRESH: ${seedPath} left as is: ${driftLine(drift)}`)
        return 0
      }
      console.log(`STALE: refreshing ${seedPath}: ${driftLine(drift)}`)
    }
    const r = refreshTimingsSeed({ source, seedPath, repoRoot })
    console.log(
      `Updated ${seedPath} from ${r.logs.length} log(s): ${r.measured} measured, ${r.kept} kept, ${r.pruned} pruned`,
    )
    return 0
  } catch (error) {
    console.error(`FAIL: ${(error as Error).message}`)
    return 1
  }
}

if (import.meta.main) {
  process.exitCode = main(process.argv.slice(2))
}
