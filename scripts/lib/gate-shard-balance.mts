/**
 * Merge-gate shard balancing over per-file gate timings (MERGE-SPEEDUP-5).
 *
 * Dynamic distribution (`planDynamicShards`, the coordinator's plan): static LPT heads over the slowest files plus a
 * coordinator-held queue of tail batches that idle shards pull (`gate-batch-dispatch.mts`), so a static prediction
 * miss (node contention swings the same work ~2x) is absorbed by the tail instead of setting the gate time.
 *
 * The coordinator (remote-sharded-gate.mts) owns the partition: it packs the selected fast-test files onto K
 * shards, one per leased node, with a capacity-weighted longest-processing-time-first packer (each file, slowest
 * first, goes to the shard predicted to finish it earliest: (load + ms) / capacity) using the historical
 * per-file durations harvested from earlier gate logs and each node's probed free capacity, then hands every
 * shard its explicit file list (`worker-gate.sh --shard k/K --shard-files <csv>`), so shards on unequally busy
 * nodes finish together instead of the busiest node setting the gate time.
 *
 * Timings store: `<resolveKovoStatePath('gate')>/gate-test-timings.json` (`{ version: 1, files }`). Planners read
 * it through `readPlacementTimings`: the checked-in seed, then this store, then the host's live EMA overlay
 * (`fast-test-timings-live.mts`), minus deleted test files. A missing or corrupt layer is tolerated (no layer at
 * all: every file weighs the median, count balancing); files no layer knows are estimated at the median of the
 * known ones. Timings only steer placement, never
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
import {
  liveTimingsLocation,
  readLiveTimings,
  TIMINGS_SEED_REL,
} from './fast-test-timings-live.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { type Coming, judgeQueue } from './tests-only-work.mts'

export const GATE_TIMINGS_FILE = 'gate-test-timings.json'
/** Estimate for every file when the store knows none (uniform weights: pure count balancing). */
const UNIFORM_FILE_MS = 1000
const GATE_FILE_MS_RE = /^GATE_FILE_MS (\{.*\})\s*$/gm
/** Fast-test UI-class suites form their own evenly split stratum (same rule as run-fast-tests.sh --shard). */
const PLAYWRIGHT_UI_RE = /^tests\/(?:ux|fix)-[^/]+\.test\.ts$/
/** Shard file lists travel inside a shell command / batch file: only plain repo-relative test paths are allowed. */
export const SAFE_TEST_PATH_RE = /^tests\/[\w./-]+\.test\.ts$/
/** worker-gate.sh `--shard k/K` in a gate command line. */
const SHARD_SPEC_RE = /(?:^|\s)--shard\s+(\d+)\/(\d+)(?=\s|$)/g
/** worker-gate.sh `--shard-role tests` (a test-only shard: worker-gate-roles.sh). */
const SHARD_ROLE_TESTS_RE = /(?:^|\s)--shard-role\s+tests(?=\s|$)/
/** `pre-enqueue-check.mts tree … --test-only` (a pre-enqueue test shard: pre-enqueue-sharded.mts `spawnTree`). */
const PRE_ENQUEUE_TEST_ONLY_RE = /(?:^|[\s/])pre-enqueue-check\.mts\s+tree\s.*\s--test-only(?=\s|$)/

/**
 * Whether a gate command typechecks, so its remote node needs the host's incremental tsc seeds (pool-scheduler
 * runRemoteGate): `worker-gate.sh --shard k/K` runs tsc on shard 1 only, so exactly one well-formed spec with
 * 1 < k <= K is a test-only shard, and so is any `--shard k/K --shard-role tests` shard (the gate's 0/K check shard
 * owns tsc; worker-gate-roles.sh). A pre-enqueue `tree --test-only` shard runs only its suites too. Any other command
 * (no spec, shard 0 / 1 without the tests role, several / malformed specs) ships the seeds (a seed only warms a
 * typecheck; it never decides a verdict).
 */
export function gateCmdTypechecks(gateCmd: string): boolean {
  if (PRE_ENQUEUE_TEST_ONLY_RE.test(gateCmd)) return false
  const specs = [...gateCmd.matchAll(SHARD_SPEC_RE)]
  if (specs.length === 1 && SHARD_ROLE_TESTS_RE.test(gateCmd)) return false
  if (specs.length !== 1) return true
  const k = Number(specs[0]![1])
  const n = Number(specs[0]![2])
  return !(k > 1 && k <= n)
}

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

/**
 * Placement timings (every shard planner's input): the checked-in seed under `repoRoot`, overlaid by the gate store
 * at `storePath`, overlaid by this host's live EMA overlay (`fast-test-timings-live.mts`; freshest wins), restricted
 * to test files that still exist under `repoRoot`, so a deleted test never skews the unknown-file median.
 */
export function readPlacementTimings(
  storePath: string,
  repoRoot: string,
  env: Readonly<Record<string, string | undefined>>,
): Map<string, number> {
  const out = new Map(readGateTimings(join(repoRoot, TIMINGS_SEED_REL)))
  for (const [file, ms] of readGateTimings(storePath)) out.set(file, ms)
  const live = liveTimingsLocation(env)
  if (live.kind === 'enabled')
    for (const [file, ms] of readLiveTimings(live.path).files) out.set(file, ms)
  for (const file of out.keys()) if (!existsSync(join(repoRoot, file))) out.delete(file)
  return out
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
  assertPlannable(files, capacities, shard1PreloadMs)
  const msOf = medianExpectedMs(timings)
  return packOrdered(packingOrder(files, msOf), capacities, msOf, shard1PreloadMs)
}

function assertPlannable(
  files: readonly string[],
  capacities: readonly number[],
  shard1PreloadMs: number,
): void {
  if (!Number.isFinite(shard1PreloadMs) || shard1PreloadMs < 0)
    throw new Error(`invalid shard-1 pre-load ${shard1PreloadMs}`)
  const bad = files.find(f => !SAFE_TEST_PATH_RE.test(f))
  if (bad !== undefined)
    throw new Error(`unsafe fast-test path in shard plan: ${JSON.stringify(bad)}`)
  if (capacities.length === 0 || !capacities.every(c => Number.isFinite(c) && c > 0))
    throw new Error(`invalid shard capacities ${JSON.stringify(capacities)}`)
}

/** Distinct files, UI-class stratum first, then slowest first (name breaks ties): the packers' placement order. */
function packingOrder(files: readonly string[], msOf: (file: string) => number): string[] {
  const stratum = (f: string) => (PLAYWRIGHT_UI_RE.test(f) ? 0 : 1)
  return [...new Set(files)].sort(
    (a, b) => stratum(a) - stratum(b) || msOf(b) - msOf(a) || a.localeCompare(b),
  )
}

function packOrdered(
  order: readonly string[],
  capacities: readonly number[],
  msOf: (file: string) => number,
  shard1PreloadMs: number,
): BalancedShard[] {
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

/** A large selection plans one more shard per doubling of its spreadable files beyond this many (`plannedShardCount`). */
const PLANNED_SHARD_BASE_FILES = 32

/**
 * Provisional K of a sharded merge gate (every lane: full, graph, scripts): the pool width (held + unplaced online
 * nodes), raised for a large selection to one shard per doubling of its spreadable files beyond
 * PLANNED_SHARD_BASE_FILES (500 files: 4, 1,927 files: 6). A gate that starts on a narrow pool then still plans
 * late-join slots (a node that frees or comes online attaches as the next shard) and a finer tail queue (the unheld
 * slots' heads lead it, so held shards shed straggler work in smaller batches); every file still runs exactly once.
 * Never above the spreadable files, never below `minNodes` or the held count.
 */
export function plannedShardCount(o: {
  readonly minNodes: number
  readonly held: number
  readonly width: number
  readonly spreadable: number
}): number {
  const scaled = Math.ceil(Math.log2(Math.max(1, o.spreadable / PLANNED_SHARD_BASE_FILES)))
  return Math.max(o.minNodes, o.held, Math.min(Math.max(o.width, scaled), o.spreadable))
}

/** Share of the selection's predicted ms the static heads carry; the coordinator streams the rest in batches. */
export const DYNAMIC_HEAD_SHARE = 0.4
/** Overshoot guard: shard 1 is charged at most this share of its fair head as static-phase pre-load. */
const PRELOAD_HEAD_CAP_SHARE = 0.5
/** Guided self-scheduling: each tail batch takes 1/(TAIL_BATCH_DIVISOR x K) of the tail still unbatched... */
const TAIL_BATCH_DIVISOR = 2
/** ...but never less than 1/(TAIL_MIN_BATCH_DIVISOR x K) of the whole selection (per-batch startup ~0.5s). */
const TAIL_MIN_BATCH_DIVISOR = 16

export interface DynamicShardPlan {
  /** Index i = shard (i+1)/K's static head (`--shard-files`): capacity-weighted LPT over the slowest files. */
  readonly heads: BalancedShard[]
  /** The coordinator-held tail queue, slowest batch first: any shard pulls the next one when it is idle. */
  readonly batches: string[][]
  /** Shard-1 pre-load actually charged to its head (the learned one, capped by PRELOAD_HEAD_CAP_SHARE). */
  readonly preloadMs: number
}

/** The tests-only machines a gate is planned beside (tests-only-gate.mts), and what they may run. */
export interface HeldMachines {
  /** Free cores of each one it holds, at its pick, as a pool shard's capacity. */
  readonly capacities: readonly number[]
  /** Those another gate holds and has published a time for. */
  readonly coming: readonly Coming[]
  may(file: string): boolean
}

/** The machines a plan is cut for. */
export interface PlannedBeside extends HeldMachines {
  /** `leaveUntilMs` of the gate. */
  readonly leaveUntilMs: number | null
}

const sumOf = (values: readonly number[]) => values.reduce((a, b) => a + b, 0)

/** Only a file that could run twice in the time the tail takes on `slots`: whoever has it, the gate does not wait for it. */
const runsTwice = (ms: number, tailMs: number, slots: number) => 2 * ms <= tailMs / slots

/** What `held` machines can do beside pool shards of `poolCap` cores for `files`. */
function machineReach(
  files: readonly string[],
  poolCap: number,
  msOf: (file: string) => number,
  held: HeldMachines,
) {
  const slots = poolCap + sumOf(held.capacities)
  const tailMs = (1 - DYNAMIC_HEAD_SHARE) * sumOf(files.map(msOf))
  return {
    tailMs,
    /** The machines' part of the work. */
    share: 1 - poolCap / slots,
    fits: (f: string) => held.may(f) && runsTwice(msOf(f), tailMs, slots),
  }
}

/**
 * When all share the queue: the slow files no pool shard is given as its head, so that the machines find them at
 * the front of the queue: the
 * slowest ones these may run, up to the machines' part of the whole work and never more than the tail.
 */
function leftForMachines(
  order: readonly string[],
  shards: number,
  msOf: (file: string) => number,
  { fits, share, tailMs }: ReturnType<typeof machineReach>,
): ReadonlySet<string> {
  const room = Math.min(tailMs, share * sumOf(order.map(msOf)))
  const left = new Set<string>()
  let ms = 0
  for (const f of [...order].sort((a, b) => msOf(b) - msOf(a))) {
    if (order.length - left.size <= shards) break // every shard needs a head
    if (!fits(f) || ms + msOf(f) > room) continue
    left.add(f)
    ms += msOf(f)
  }
  return left
}

/** What a plan beside `held` leaves in the queue for the machines (`aside`), and what the pool shards do of the work. */
function besideMachines(
  order: readonly string[],
  capacities: readonly number[],
  msOf: (file: string) => number,
  held: PlannedBeside,
) {
  const now = judgeQueue({
    queued: [order],
    pool: capacities.map(slots => ({ slots, clockMs: 0 })),
    machines: held.capacities.map(slots => ({ slots, heldMs: 0 })),
    coming: held.coming,
    may: f => held.may(f),
    msOf,
    leaveUntilMs: held.leaveUntilMs,
  })
  if (now.left.size > 0) {
    // Every shard needs a head: the shortest files, when there is too little the machines do not take.
    const theirs = order.filter(f => now.left.has(f)).sort((a, b) => msOf(b) - msOf(a))
    const headless = Math.max(0, capacities.length - (order.length - theirs.length))
    const aside = new Set(theirs.slice(0, Math.max(0, theirs.length - headless)))
    const poolMs = sumOf(order.filter(f => !aside.has(f)).map(msOf))
    return { aside, poolMs, poolOnly: (f: string) => !now.left.has(f) }
  }
  const reach = machineReach(order, sumOf(capacities), msOf, held)
  return {
    aside: leftForMachines(order, capacities.length, msOf, reach),
    poolMs: (1 - reach.share) * sumOf(order.map(msOf)),
    poolOnly: (f: string) => !reach.fits(f),
  }
}

/** What the wall time of a gate is predicted from. */
export interface GateWork {
  readonly files: readonly string[]
  readonly timings: ReadonlyMap<string, number>
  /** Work only a pool shard does besides `files` (static checks, build consumers), in summed per-file ms. */
  readonly poolMs: number
}

/**
 * The least wall time of `work` on pool shards of `capacities` beside `held` machines (null: none). No shorter than its
 * longest file, than what only the pool may run takes there, and than the rest takes: shared by all, or left to the
 * machines (`judgeQueue`, tests-only-work.mts), whichever is shorter. A machine stops early: its last work must leave time
 * for a second run of the longest file it may get.
 *
 * More slots shorten the tail, so fewer files may run on a machine, and each machine stops early: using all of them can
 * predict a longer gate than using some. The gate can leave any of them out, so this is the least over every choice of
 * them, none included, and one more machine never raises it. Largest first would not do: beside one of 12 cores, one of
 * 10 may be the better one alone.
 *
 * A machine that is still to come has lost its cores' time until then, and gets only files that run twice after that.
 */
export function predictedWallMs(
  { files, timings, poolMs }: GateWork,
  capacities: readonly number[],
  held: HeldMachines | null,
): number {
  const msOf = medianExpectedMs(timings)
  const poolCap = sumOf(capacities)
  const allMs = poolMs + sumOf(files.map(msOf))
  const longest = files.reduce((ms, f) => Math.max(ms, msOf(f)), 0)
  if (!held) return Math.max(longest, allMs / poolCap)
  const tailMs = (1 - DYNAMIC_HEAD_SHARE) * sumOf(files.map(msOf))
  const allowed = files.filter(f => held.may(f)).map(msOf)
  const allowedMs = sumOf(allowed)
  interface Choice {
    readonly cores: number
    /** The time of its cores that is over before they come. */
    readonly lostMs: number
  }
  const wallLeft = ({ cores, lostMs }: Choice) => {
    const restMs = Math.max(allowedMs, ((allMs - poolMs - allowedMs) / poolCap) * cores)
    const theirs = allowed.filter(ms => runsTwice(ms, restMs, cores))
    const theirMs = sumOf(theirs)
    const second = theirs.reduce((a, b) => Math.max(a, b), 0)
    return Math.max(longest, (allMs - theirMs) / poolCap, (theirMs + lostMs) / cores + second)
  }
  const wallBeside = (choice: Choice) => {
    const { cores, lostMs } = choice
    const slots = poolCap + cores
    const fromTailMs = lostMs === 0 ? 0 : (lostMs / cores) * slots
    const theirs = allowed.filter(ms => runsTwice(ms, tailMs - fromTailMs, slots))
    const idleMs = theirs.reduce((a, b) => Math.max(a, b), 0) * cores
    const shared = Math.max(
      longest,
      (allMs - sumOf(theirs)) / poolCap,
      (allMs + idleMs + lostMs) / slots,
    )
    return cores > 0 ? Math.min(shared, wallLeft(choice)) : shared
  }
  // Only the cores of a choice and their lost time count, so machines of one size and time add few choices.
  const choices = new Map<string, Choice>([['', { cores: 0, lostMs: 0 }]])
  const machines = [...held.capacities.map(slots => ({ slots, inMs: 0 })), ...held.coming]
  for (const m of machines)
    for (const c of [...choices.values()]) {
      const next = { cores: c.cores + m.slots, lostMs: c.lostMs + m.slots * m.inMs }
      choices.set(`${next.cores}:${next.lostMs}`, next)
    }
  return [...choices.values()].reduce((ms, c) => Math.min(ms, wallBeside(c)), Infinity)
}

/**
 * How long the gate may take for leaving the machines what they may run: as long as on all the pool shards of
 * `capacities` without a machine. 0 when the machines it holds cannot do all of it in that time and none comes: then all
 * share the queue. With one to come, `judgeQueue` tells how much of it they can do. Null: it holds none, and none comes
 * before the gate would have ended alone.
 */
export function leaveUntilMs(
  work: GateWork,
  capacities: readonly number[],
  held: HeldMachines,
): number | null {
  const alone = predictedWallMs(work, capacities, null)
  if (held.coming.some(c => c.inMs < alone)) return alone
  if (held.capacities.length === 0) return null
  const theirMs = sumOf(work.files.filter(f => held.may(f)).map(medianExpectedMs(work.timings)))
  return theirMs <= alone * sumOf(held.capacities) ? alone : 0
}

/**
 * The fewest of the pool shards of `capacities`, first ones first, that beside `held` need no longer than all of them alone.
 * A machine still to come may never do so: without it they must need no longer than that plus the longest file.
 */
export function fewestShards(
  work: GateWork,
  capacities: readonly number[],
  held: HeldMachines,
): number {
  const alone = predictedWallMs(work, capacities, null)
  const longest = work.files.map(medianExpectedMs(work.timings)).reduce((a, b) => Math.max(a, b), 0)
  const wall = (n: number, beside: HeldMachines) =>
    predictedWallMs(work, capacities.slice(0, n), beside)
  const sure = { ...held, coming: [] }
  const enough = (n: number) =>
    wall(n, held) <= alone && (held.coming.length === 0 || wall(n, sure) <= alone + longest)
  let n = 1
  while (n < capacities.length && !enough(n)) n++
  return n
}

/** Guided self-scheduling of `files` for `among` runners: big batches first, shrinking to `minMs`. */
function cutBatches(
  files: readonly string[],
  among: number,
  minMs: number,
  msOf: (file: string) => number,
): string[][] {
  const batches: string[][] = []
  let left = sumOf(files.map(msOf))
  let cur: string[] = []
  let curMs = 0
  for (const f of files) {
    cur.push(f)
    curMs += msOf(f)
    if (curMs >= Math.max(minMs, left / (TAIL_BATCH_DIVISOR * among))) {
      batches.push(cur)
      left -= curMs
      cur = []
      curMs = 0
    }
  }
  if (cur.length > 0) batches.push(cur)
  return batches
}

/** The files a tests-only machine left open as batches for the `shards` pool shards that still pull: one never gets all. */
export function openBatches(
  files: readonly string[],
  shards: number,
  msOf: (file: string) => number,
): string[][] {
  const slowest = [...files].sort((a, b) => msOf(b) - msOf(a))
  const minMs = sumOf(files.map(msOf)) / (TAIL_MIN_BATCH_DIVISOR * shards)
  return cutBatches(slowest, shards, minMs, msOf)
}

/**
 * Dynamic shard plan: the slowest files (placement order) up to DYNAMIC_HEAD_SHARE of the predicted ms (at least
 * one per shard) form the static heads, packed by `balanceShardsByCapacity`'s capacity-weighted LPT; the remaining
 * (fastest) files become tail batches sized by guided self-scheduling (big first, shrinking to a floor), which
 * idle shards pull in order; every head and batch lists its files longest first. Mispredicted per-file times and
 * node contention then only move tail batches, so every shard finishes within about one (small, final) batch of
 * the others: a 3x slower node finishes its head at 3 x 0.4 / K of the predicted wall, inside the 0.75 / K..1 / K
 * it takes the rest to drain.
 *
 * Pre-load overshoot fix: the learned shard-1 pre-load is charged up to half of shard 1's fair head share only,
 * so a large prediction (tsc ran fast this time) can no longer leave shard 1 with almost no fast-test work; the
 * tail absorbs whatever the static phases really cost. Beside `held` tests-only machines (null: none) the heads take
 * what these may not run first, and in the queue it has batches of its own. The machines' files stand at the front of
 * the queue: those the pool leaves to the machines, or takes last (`judgeQueue` `left`), else the slow ones
 * (`leftForMachines`). Deterministic; heads + batches are an exact disjoint cover
 * of `files` (checked again by the caller).
 */
export function planDynamicShards(
  files: readonly string[],
  capacities: readonly number[],
  timings: ReadonlyMap<string, number>,
  shard1PreloadMs = 0,
  held: PlannedBeside | null = null,
): DynamicShardPlan {
  assertPlannable(files, capacities, shard1PreloadMs)
  const msOf = medianExpectedMs(timings)
  const selected = packingOrder(files, msOf)
  const k = capacities.length
  const capSum = sumOf(capacities)
  const beside = held && besideMachines(selected, capacities, msOf, held)
  const aside = beside?.aside ?? new Set<string>()
  const order = selected.filter(f => !aside.has(f))
  if (beside) order.sort((a, b) => Number(beside.poolOnly(b)) - Number(beside.poolOnly(a)))
  const totalMs = selected.reduce((sum, f) => sum + msOf(f), 0)
  // The machines pull from the queue only: the heads shrink, and the batches are cut, as for the pool's part of all.
  const headGoalMs = DYNAMIC_HEAD_SHARE * (beside?.poolMs ?? totalMs)
  const pullers = k + (held ? held.capacities.length + held.coming.length : 0)
  let headCount = 0
  let headMs = 0
  while (headCount < order.length && (headCount < k || headMs < headGoalMs))
    headMs += msOf(order[headCount++])
  const preloadMs = Math.min(
    shard1PreloadMs,
    (PRELOAD_HEAD_CAP_SHARE * headMs * capacities[0]) / capSum,
  )
  // Heads and batches keep placement order (longest first): a shard's pool starts the slowest files first.
  const rank = new Map(order.map((f, i) => [f, i]))
  const heads = packOrdered(order.slice(0, headCount), capacities, msOf, preloadMs).map(h => ({
    ...h,
    files: h.files.sort((a, b) => (rank.get(a) ?? 0) - (rank.get(b) ?? 0)),
  }))
  const minMs = totalMs / (TAIL_MIN_BATCH_DIVISOR * pullers)
  const barred = (f: string) => held !== null && !held.may(f)
  const tail = [...aside, ...order.slice(headCount)]
  const open = tail.filter(f => !barred(f))
  const batches = [
    ...cutBatches(open, pullers, minMs, msOf),
    ...cutBatches(tail.filter(barred), k, minMs, msOf),
  ]
  return { heads, batches, preloadMs }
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
