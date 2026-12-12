/**
 * Merge-gate shard balancing over per-file gate timings (MERGE-SPEEDUP-5).
 *
 * The coordinator (remote-sharded-gate.mts) owns the partition: it packs the selected fast-test files onto K
 * shards, one per leased node, with a capacity-weighted longest-processing-time-first packer (each file, slowest
 * first, goes to the shard predicted to finish it earliest: (load + ms) / capacity) using the historical
 * per-file durations harvested from earlier gate logs and each node's probed free capacity, then hands every
 * shard its explicit file list (`worker-gate.sh --shard k/K --shard-files <csv>`), so shards on unequally busy
 * nodes finish together instead of the busiest node setting the gate time.
 *
 * Timings store: `<resolveKovoStatePath('gate')>/gate-test-timings.json` (`{ version: 1, files }`).
 * A missing or corrupt store is tolerated (every file then weighs the median: count balancing); files the
 * store does not know are estimated at the median of the known ones. Timings only steer placement, never
 * which files run: the partition is always an exact disjoint cover of the selection (checked by the caller).
 *
 * Harvest: run-fast-tests.sh prints one `GATE_FILE_MS {"tests/x.test.ts":123,...}` line per fast-test run;
 * merge-batch.mjs calls `harvestGateLogTimings(<gate log>, <store>)` after every gate (single-node or sharded:
 * shard logs are appended to the gate log), which merges them into the store atomically.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveKovoStatePath } from './kovo-state-dir.mts'

export const GATE_TIMINGS_FILE = 'gate-test-timings.json'
/** Estimate for every file when the store knows none (uniform weights: pure count balancing). */
const UNIFORM_FILE_MS = 1000
const GATE_FILE_MS_RE = /^GATE_FILE_MS (\{.*\})\s*$/gm
/** Fast-test UI-class suites form their own evenly split stratum (same rule as run-fast-tests.sh --shard). */
const PLAYWRIGHT_UI_RE = /^tests\/(?:ux|fix)-[^/]+\.test\.ts$/
/** Shard file lists travel inside a shell command: only plain repo-relative test paths are allowed. */
const SAFE_TEST_PATH_RE = /^tests\/[\w./-]+\.test\.ts$/

export interface BalancedShard {
  readonly files: string[]
  readonly expectedMs: number
}

export function gateTimingsPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(resolveKovoStatePath('gate', env), GATE_TIMINGS_FILE)
}

/** Known per-file wall times; a missing, unreadable, or malformed store yields an empty map (never throws). */
export function readGateTimings(path: string): Map<string, number> {
  const out = new Map<string, number>()
  if (!existsSync(path)) return out
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    process.stderr.write(`gate-shard-balance: ignoring unreadable ${path}; balancing by count\n`)
    return out
  }
  const files = (parsed as { files?: unknown } | null)?.files
  if (!files || typeof files !== 'object') return out
  for (const [file, ms] of Object.entries(files)) {
    if (typeof ms === 'number' && Number.isFinite(ms) && ms >= 0) out.set(file, ms)
  }
  return out
}

/** Expected duration per file: its recorded time, else the median of all recorded times. */
export function medianExpectedMs(timings: ReadonlyMap<string, number>): (file: string) => number {
  const values = [...timings.values()].sort((a, b) => a - b)
  const median = values.length === 0 ? UNIFORM_FILE_MS : values[Math.floor((values.length - 1) / 2)]
  return file => timings.get(file) ?? median
}

/** LPT-pack `files` onto `total` equal-capacity shards (index k-1 = shard k/total) weighted by `timings`. */
export async function balanceShards(
  files: readonly string[],
  total: number,
  timings: ReadonlyMap<string, number>,
): Promise<BalancedShard[]> {
  if (!Number.isInteger(total) || total < 1) throw new Error(`invalid shard total ${total}`)
  return balanceShardsByCapacity(
    files,
    Array.from({ length: total }, () => 1),
    timings,
  )
}

/**
 * Capacity-weighted LPT: shard i runs on a node with relative free capacity `capacities[i]` (any positive scale),
 * so its predicted wall time is expectedMs / capacity. Files are placed slowest first (UI-class stratum first, so
 * Chromium suites spread before the rest fill in) onto the shard with the earliest predicted finish; ties go to
 * the larger capacity, then the lower index. Whenever files >= shards every shard gets at least one file (the
 * trailing, fastest files fill still-empty shards). Deterministic in (file set, timings, capacities). Index i =
 * shard (i+1)/K, in node order; files sorted within each shard.
 */
export function balanceShardsByCapacity(
  files: readonly string[],
  capacities: readonly number[],
  timings: ReadonlyMap<string, number>,
): BalancedShard[] {
  const bad = files.find(f => !SAFE_TEST_PATH_RE.test(f))
  if (bad !== undefined)
    throw new Error(`unsafe fast-test path in shard plan: ${JSON.stringify(bad)}`)
  if (capacities.length === 0 || !capacities.every(c => Number.isFinite(c) && c > 0))
    throw new Error(`invalid shard capacities ${JSON.stringify(capacities)}`)
  const msOf = medianExpectedMs(timings)
  const stratum = (f: string) => (PLAYWRIGHT_UI_RE.test(f) ? 0 : 1)
  const order = [...new Set(files)].sort(
    (a, b) => stratum(a) - stratum(b) || msOf(b) - msOf(a) || a.localeCompare(b),
  )
  const shards = capacities.map(() => ({ files: [] as string[], expectedMs: 0 }))
  let empty = shards.length
  for (const [i, f] of order.entries()) {
    const ms = msOf(f)
    // Non-empty floor: once no more files remain than shards are still empty, each must open one, so with
    // files >= shards no shard ships an empty `--shard-files` list (worker-gate.sh rejects it), however skewed.
    const fillEmpty = order.length - i <= empty
    let best = -1
    for (let k = 0; k < shards.length; k++) {
      if (fillEmpty && shards[k].files.length > 0) continue
      if (best < 0) {
        best = k
        continue
      }
      const finish = (shards[k].expectedMs + ms) / capacities[k]
      const bestFinish = (shards[best].expectedMs + ms) / capacities[best]
      if (finish < bestFinish || (finish === bestFinish && capacities[k] > capacities[best]))
        best = k
    }
    if (shards[best].files.length === 0) empty--
    shards[best].files.push(f)
    shards[best].expectedMs += ms
  }
  return shards.map(s => ({ files: s.files.sort(), expectedMs: s.expectedMs }))
}

/**
 * The packer's own wall-time model ((load) / capacity) for `files`: `singleMs` on one node of free capacity
 * `capacity`, `shardedMs` = the slowest of `total` equal-capacity shards. Their difference is what sharding
 * saves on the fast suites; a sharded gate's coordinator never waits for nodes longer than that.
 */
export function predictFastSuiteMs(
  files: readonly string[],
  capacity: number,
  total: number,
  timings: ReadonlyMap<string, number>,
): { singleMs: number; shardedMs: number } {
  if (!Number.isInteger(total) || total < 1) throw new Error(`invalid shard total ${total}`)
  const [single] = balanceShardsByCapacity(files, [capacity], timings)
  const sharded = balanceShardsByCapacity(
    files,
    Array.from({ length: total }, () => capacity),
    timings,
  )
  return {
    singleMs: single.expectedMs / capacity,
    shardedMs: Math.max(...sharded.map(s => s.expectedMs)) / capacity,
  }
}

/** Every `GATE_FILE_MS {...}` line in a gate log, merged (later lines win). Malformed lines are skipped. */
export function harvestGateFileMs(log: string): Map<string, number> {
  const out = new Map<string, number>()
  for (const m of log.matchAll(GATE_FILE_MS_RE)) {
    let parsed: unknown
    try {
      parsed = JSON.parse(m[1])
    } catch {
      continue
    }
    if (!parsed || typeof parsed !== 'object') continue
    for (const [file, ms] of Object.entries(parsed)) {
      if (
        SAFE_TEST_PATH_RE.test(file) &&
        typeof ms === 'number' &&
        Number.isFinite(ms) &&
        ms >= 0
      ) {
        out.set(file, Math.round(ms))
      }
    }
  }
  return out
}

/** Merge `fresh` into the store at `path` (atomic tmp + rename). Returns the number of entries written. */
export function recordGateTimings(path: string, fresh: ReadonlyMap<string, number>): number {
  if (fresh.size === 0) return 0
  const merged = readGateTimings(path)
  for (const [file, ms] of fresh) merged.set(file, ms)
  const files = Object.fromEntries([...merged.entries()].sort(([a], [b]) => a.localeCompare(b)))
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp.${process.pid}`
  writeFileSync(tmp, `${JSON.stringify({ version: 1, files }, null, 1)}\n`)
  renameSync(tmp, path)
  return merged.size
}

/**
 * Harvest a finished gate log into the timings store. Timings only steer shard placement, so a failure is reported
 * on stderr and never changes the gate verdict. Returns the number of per-file timings refreshed.
 */
export function harvestGateLogTimings(logPath: string, storePath: string): number {
  if (!logPath || !existsSync(logPath)) return 0
  try {
    const fresh = harvestGateFileMs(readFileSync(logPath, 'utf8'))
    recordGateTimings(storePath, fresh)
    return fresh.size
  } catch (err) {
    process.stderr.write(
      `gate-shard-balance: could not record gate timings (${(err as Error)?.message ?? err})\n`,
    )
    return 0
  }
}
