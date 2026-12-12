/**
 * Fast-test timing seed refresh: the one authoritative writer of `scripts/fast-test-timings.json`.
 *
 * Every fast-test run prints `GATE_FILE_MS {...}` (measured per-file wall ms). This tool takes the N most
 * recent passing merge-gate logs, computes the per-file median, and merges it into the checked-in seed:
 * measured files are updated or added, entries for test files that no longer exist are pruned, and all
 * other entries are kept. The write is atomic (same-directory temp file + rename) and keeps the seed
 * schema `{ version: 1, files }` at 100ms granularity. Timings only steer scheduling, never pass/fail.
 *
 * `run-fast-tests.sh --update-timings-seed` reuses `mergeTimingsSeed` + `writeTimingsSeedAtomic`.
 *
 * CLI: node scripts/lib/fast-test-timings-refresh.mts [--log-dir <dir>] [--last <n>] [--seed <path>] [--repo <root>]
 *   --log-dir  default $KOVO_MERGE_LOG_DIR, else <kovo gate state dir>/merge-logs (~/.config/kovo/merge-logs)
 *   --last     number of most recent passing logs to use (default 10)
 * Exits 1 when no passing log with GATE_FILE_MS data is found (nothing is written).
 */
import { randomUUID } from 'node:crypto'
import {
  existsSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { harvestGateFileMs } from './gate-shard-balance.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

export const TIMINGS_SEED_REL = 'scripts/fast-test-timings.json'
const SEED_GRANULARITY_MS = 100
const DEFAULT_LAST_LOGS = 10
const SUMMARY_RE = /^Fast-test summary \([^)]*\): \d+\/\d+ files passed, (\d+) failed/gm

/** Seed entry value: 100ms granularity, never below 100ms (keeps diffs small, avoids 0-weight files). */
export function seedMs(ms: number): number {
  return Math.max(SEED_GRANULARITY_MS, Math.round(ms / SEED_GRANULARITY_MS) * SEED_GRANULARITY_MS)
}

/** Read a seed's `files` map; a missing or malformed seed yields an empty map. */
export function readTimingsSeed(path: string): Map<string, number> {
  if (!existsSync(path)) return new Map()
  const raw: unknown = JSON.parse(readFileSync(path, 'utf8'))
  const files = raw && typeof raw === 'object' ? (raw as { files?: unknown }).files : undefined
  if (!files || typeof files !== 'object') throw new Error(`${path}: seed lacks a \`files\` map`)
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
  const files = Object.fromEntries([...merged].sort(([a], [b]) => a.localeCompare(b)))
  return { files, measured, kept, pruned }
}

/** Atomically publish the seed in its canonical `{ version: 1, files }` form. */
export function writeTimingsSeedAtomic(path: string, files: Record<string, number>): void {
  const tmp = join(dirname(path), `.${basename(path)}.${randomUUID()}.tmp`)
  try {
    writeFileSync(tmp, `${JSON.stringify({ version: 1, files }, null, 1)}\n`, { flag: 'wx' })
    renameSync(tmp, path)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
}

export interface RefreshResult {
  logs: string[]
  measured: number
  kept: number
  pruned: number
}

/** Refresh `seedPath` from the `last` most recent passing logs in `logDir`; throws when no data is found. */
export function refreshTimingsSeed(opts: {
  logDir: string
  last: number
  seedPath: string
  repoRoot: string
}): RefreshResult {
  const { logs, samples } = harvestRecentPassingLogs(opts.logDir, opts.last)
  if (samples.length === 0)
    throw new Error(`no passing merge-gate log with GATE_FILE_MS lines in ${opts.logDir}`)
  const r = mergeTimingsSeed(readTimingsSeed(opts.seedPath), medianTimings(samples), f =>
    existsSync(join(opts.repoRoot, f)),
  )
  writeTimingsSeedAtomic(opts.seedPath, r.files)
  return { logs, measured: r.measured, kept: r.kept, pruned: r.pruned }
}

function main(argv: string[]): number {
  const arg = (name: string): string | undefined => {
    const i = argv.indexOf(name)
    if (i < 0) return undefined
    const v = argv[i + 1]
    if (v === undefined) throw new Error(`${name} requires a value`)
    return v
  }
  const repoRoot = resolve(arg('--repo') ?? process.cwd())
  const logDir = resolve(
    arg('--log-dir') ??
      (process.env.KOVO_MERGE_LOG_DIR?.trim() ||
        join(resolveKovoStatePath('gate', process.env), 'merge-logs')),
  )
  const last = Number(arg('--last') ?? DEFAULT_LAST_LOGS)
  if (!Number.isInteger(last) || last < 1) throw new Error('--last must be a positive integer')
  const seedPath = resolve(arg('--seed') ?? join(repoRoot, TIMINGS_SEED_REL))
  try {
    const r = refreshTimingsSeed({ logDir, last, seedPath, repoRoot })
    console.log(
      `Updated ${seedPath} from ${r.logs.length} log(s): ${r.measured} measured, ${r.kept} kept, ${r.pruned} pruned`,
    )
    return 0
  } catch (error) {
    console.error(`FAIL: ${(error as Error).message}`)
    return 1
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(realpathSync(resolve(process.argv[1]))).href
) {
  process.exitCode = main(process.argv.slice(2))
}
