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
 *
 * Shard-1 pre-load (`shard1.preloadMs` in the same store): `worker-gate.sh --shard 1/K` alone runs the static /
 * strict-scope / prod-deps / tsc / unwired phases, concurrently with its fast suites. The packer charges that work
 * to shard 1 up front so every shard finishes together (see `shard1PreloadSample` for the model).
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
  /** Predicted load in summed per-file ms (shard 1 includes the static-phase pre-load it was charged). */
  readonly expectedMs: number
}

/** EWMA weight of the newest sharded gate's pre-load sample (older gates decay by 0.7 per gate). */
const PRELOAD_EWMA_ALPHA = 0.3
const SHARD_SECTION_RE = /^==== shard (\d+)\/(\d+) @ \S+ \(exit (\d+)[^)\n]*\)$/gm
const SHARD_WEIGHTS_RE = /^\[sharded-gate\] FAST_LANE=.* K=(\d+) weights=(\S+)/gm
const GATE_TIMING_PHASES_RE = /^GATE_TIMING phases=(\S+) /gm

interface Shard1Preload {
  readonly preloadMs: number
  readonly samples: number
}

interface GateTimingStore {
  readonly files: Map<string, number>
  readonly shard1: Shard1Preload | null
}

export function gateTimingsPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(resolveKovoStatePath('gate', env), GATE_TIMINGS_FILE)
}

/** The raw store JSON, or null when missing / unreadable (reported on stderr, never thrown). */
function readStoreJson(path: string): unknown {
  if (!existsSync(path)) return null
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    process.stderr.write(`gate-shard-balance: ignoring unreadable ${path}; balancing by count\n`)
    return null
  }
}

function readStore(path: string): GateTimingStore {
  const parsed = readStoreJson(path) as { files?: unknown; shard1?: unknown } | null
  const files = new Map<string, number>()
  const rawFiles = parsed?.files
  if (rawFiles && typeof rawFiles === 'object') {
    for (const [file, ms] of Object.entries(rawFiles)) {
      if (typeof ms === 'number' && Number.isFinite(ms) && ms >= 0) files.set(file, ms)
    }
  }
  const s1 = parsed?.shard1 as { preloadMs?: unknown; samples?: unknown } | null | undefined
  const valid =
    typeof s1?.preloadMs === 'number' &&
    Number.isFinite(s1.preloadMs) &&
    s1.preloadMs >= 0 &&
    typeof s1.samples === 'number' &&
    Number.isInteger(s1.samples) &&
    s1.samples > 0
  return {
    files,
    shard1: valid ? { preloadMs: s1.preloadMs as number, samples: s1.samples as number } : null,
  }
}

function writeStore(path: string, store: GateTimingStore): void {
  const files = Object.fromEntries(
    [...store.files.entries()].sort(([a], [b]) => a.localeCompare(b)),
  )
  const shard1 = store.shard1 ? { shard1: store.shard1 } : {}
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp.${process.pid}`
  writeFileSync(tmp, `${JSON.stringify({ version: 1, files, ...shard1 }, null, 1)}\n`)
  renameSync(tmp, path)
}

/** Known per-file wall times; a missing, unreadable, or malformed store yields an empty map (never throws). */
export function readGateTimings(path: string): Map<string, number> {
  return readStore(path).files
}

/** Learned shard-1 static-phase pre-load (summed per-file ms); 0 with no sharded history or a corrupt store. */
export function readShard1PreloadMs(path: string): number {
  return readStore(path).shard1?.preloadMs ?? 0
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
 *
 * `shard1PreloadMs` (`readShard1PreloadMs`) starts shard 1's load at the learned cost of the static phases only it
 * runs, so it gets proportionally fewer files; 0 (no sharded history) is plain LPT. It never changes which files
 * run, only where they go.
 */
export function balanceShardsByCapacity(
  files: readonly string[],
  capacities: readonly number[],
  timings: ReadonlyMap<string, number>,
  shard1PreloadMs = 0,
): BalancedShard[] {
  if (!Number.isFinite(shard1PreloadMs) || shard1PreloadMs < 0)
    throw new Error(`invalid shard-1 pre-load ${shard1PreloadMs}`)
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
  const shards = capacities.map((_, i) => ({
    files: [] as string[],
    expectedMs: i === 0 ? shard1PreloadMs : 0,
  }))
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
 * saves on the fast suites; a sharded gate's coordinator never waits for nodes longer than that. Both sides carry
 * the same `shard1PreloadMs` the packer charges (a single-node gate runs the static phases too), so the savings
 * match the plan `balanceShardsByCapacity` will actually produce.
 */
export function predictFastSuiteMs(
  files: readonly string[],
  capacity: number,
  total: number,
  timings: ReadonlyMap<string, number>,
  shard1PreloadMs: number,
): { singleMs: number; shardedMs: number } {
  if (!Number.isInteger(total) || total < 1) throw new Error(`invalid shard total ${total}`)
  const [single] = balanceShardsByCapacity(files, [capacity], timings, shard1PreloadMs)
  const sharded = balanceShardsByCapacity(
    files,
    Array.from({ length: total }, () => capacity),
    timings,
    shard1PreloadMs,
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
  const store = readStore(path)
  for (const [file, ms] of fresh) store.files.set(file, ms)
  writeStore(path, store)
  return store.files.size
}

/**
 * One sharded gate's shard-1 pre-load sample, in the packer's units (summed per-file ms), or null when `log`
 * holds no complete passing K>=2 shard set (single-node gate, failed / cancelled shard, missing timing lines).
 *
 * Model (overlap-aware): the packer predicts shard k's wall as L_k / (cap_k * s), where L_k is its files' load
 * under the timings it packed by (`prior`; files it did not know: their fresh time) and s the per-capacity
 * throughput. Shards 2..K run no static phases, so they measure s = sum L_k / sum (W_k * cap_k), W_k = the shard's
 * wall (its slowest timed GATE_TIMING phase: every worker-gate phase starts together). Shard 1's true load is then
 * W_1 * cap_1 * s, and the pre-load is what it carried beyond its files: P = W_1 * cap_1 * s - L_1 (>= 0).
 * Adding tsc's wall instead would over-charge: tsc (63.7s) + strict-scope (22.2s) overlap the fast suites and
 * stretch shard 1 by ~47s, not 86s. Because L_1 uses the pre-gate timings, P also captures contention that
 * shows up as slower per-file times on shard 1, not only a static tail after its fast suites.
 */
export function shard1PreloadSample(
  log: string,
  prior: ReadonlyMap<string, number>,
  fresh: ReadonlyMap<string, number>,
): number | null {
  const heads = [...log.matchAll(SHARD_SECTION_RE)]
  if (heads.length === 0) return null
  const total = Number(heads[heads.length - 1][2])
  const sections = new Map<number, string>()
  for (const [i, h] of heads.entries()) {
    if (Number(h[2]) !== total) continue
    if (h[3] !== '0') return null
    sections.set(Number(h[1]), log.slice(h.index + h[0].length, heads[i + 1]?.index ?? log.length))
  }
  if (total < 2 || sections.size !== total) return null
  const weights = [...log.slice(0, heads[0].index).matchAll(SHARD_WEIGHTS_RE)].at(-1)
  const caps = weights?.[2].split(',').map(w => Number(w.slice(w.lastIndexOf(':') + 1))) ?? []
  if (Number(weights?.[1]) !== total || caps.length !== total || !caps.every(c => c > 0))
    return null
  const known = new Map([...fresh, ...prior])
  const msOf = medianExpectedMs(known)
  const loads: number[] = []
  const walls: number[] = []
  for (let k = 1; k <= total; k++) {
    const text = sections.get(k) as string
    const phases = [...text.matchAll(GATE_TIMING_PHASES_RE)].at(-1)?.[1].split(',') ?? []
    const wallMs = Math.max(0, ...phases.map(p => Number(p.slice(p.lastIndexOf(':') + 1)) * 1000))
    const ran = [...harvestGateFileMs(text).keys()]
    if (!(wallMs > 0) || ran.length === 0) return null
    walls.push(wallMs)
    loads.push(ran.reduce((sum, f) => sum + msOf(f), 0))
  }
  let load = 0
  let capWall = 0
  for (let k = 1; k < total; k++) {
    load += loads[k]
    capWall += walls[k] * caps[k]
  }
  const s = load / capWall
  return Math.max(0, Math.round(walls[0] * caps[0] * s - loads[0]))
}

/**
 * Harvest a finished gate log into the timings store: per-file timings, plus (sharded gates) the shard-1 pre-load
 * as an EWMA over gates. Timings only steer shard placement, so a failure is reported on stderr and never changes
 * the gate verdict. Returns the number of per-file timings refreshed.
 */
export function harvestGateLogTimings(logPath: string, storePath: string): number {
  if (!logPath || !existsSync(logPath)) return 0
  try {
    const log = readFileSync(logPath, 'utf8')
    const fresh = harvestGateFileMs(log)
    if (fresh.size === 0) return 0
    const store = readStore(storePath)
    const sample = shard1PreloadSample(log, store.files, fresh)
    for (const [file, ms] of fresh) store.files.set(file, ms)
    const prev = store.shard1
    const shard1 =
      sample === null
        ? prev
        : {
            preloadMs: Math.round(
              prev ? prev.preloadMs + PRELOAD_EWMA_ALPHA * (sample - prev.preloadMs) : sample,
            ),
            samples: (prev?.samples ?? 0) + 1,
          }
    writeStore(storePath, { files: store.files, shard1 })
    return fresh.size
  } catch (err) {
    process.stderr.write(
      `gate-shard-balance: could not record gate timings (${(err as Error)?.message ?? err})\n`,
    )
    return 0
  }
}
