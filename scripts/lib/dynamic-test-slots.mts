/**
 * KILL-TIMING-FLAKES-STRUCTURAL b / GATE-LIVE-CLAMP a: live-headroom clamp for auto-sized fast-test concurrency.
 *
 * Auto-sized jobs (worker-gate's headless pool-node / low-CPU / interactive plans, or run-fast-tests.mjs's
 * `liveSlotCeiling`) are sized from the core count alone, so a shard landing on a node already busy with coding workers and
 * warm-farm containers would spawn cores-minus-reserve test children into a saturated run queue. `planDynamicTestSlots`
 * clamps the auto plan to the cores the node has free: `min(requested, max(2, floor(cores - busyCores)))`. The floor of
 * 2 keeps a pool even on a saturated node (the host test-slot pool still meters it); the result never exceeds
 * `requested`.
 *
 * `busyCores` is CURRENT CPU use, not the 1-minute load average: `createLiveSlotGovernor` reads the aggregate
 * `/proc/stat` busy-jiffy delta over windows of at least CPU_SAMPLE_MS, smooths consecutive windows (EWMA,
 * BUSY_EWMA_ALPHA) and holds the slot count inside a one-slot hysteresis band, so a decaying load1 spike on a now-idle
 * node can no longer pin a shard at the floor (399 shard logs: 2.0-2.9 concurrent tests on 13-19 slot plans), and a
 * free-core count straddling an integer never flaps. `load1` only seeds the first window (warm-up) and is the whole
 * signal where procfs is absent. macOS measures the same windows from `os.cpus()` (host-counters.mts).
 *
 * The lane (landing | speculative | advisory) changes CPU / I/O priority, never the slot count: the ONE
 * lane -> nice / ionice mapping is scripts/lib/gate-priority-lane.sh (landing nice 0, advisory nice 10 + idle I/O).
 *
 * Reserved floor: `/proc/stat` is host-wide, so a lower-priority burst (advisory checks, coding workers) beside a
 * merge-gate shard read as busy cores and collapsed the shard to the 2-slot floor, although kovo-gates.slice outweighs
 * both and the pool admitted the shard WITH its cores reserved. A merge-gate shard child (`KOVO_GATE_SHARD_CHILD=1`,
 * set by remote-sharded-gate.mts shardGateCmd; flake-ledger-sink `isShardChild`) therefore never clamps below its
 * placement reservation, pool-profiles JOB_PROFILES['merge-gate'].cores (capped at `requested` and the node's cores);
 * a solo / unsharded merge gate (`KOVO_MERGE_GATE=1`, exported by worker-gate.sh for non-preflight merge gates) too;
 * above it the live clamp still applies. Every other run has no reservation (0): the plain floor of 2.
 *
 * Measured on the node that runs the tests (run-fast-tests.mjs createLiveSlotSizer), never on a coordinator: a remote
 * shard's load is only observable where it runs. Explicit operator budgets (--jobs, KOVO_FAST_TEST_JOBS without
 * KOVO_FAST_TEST_JOBS_AUTO=1, KOVO_TEST_CONCURRENCY) are never clamped.
 *
 * Host slot pool capacity (`hostTestSlots`): the pool every runner on a host shares (run-fast-tests.mjs
 * createTestSlotPool) offers `floor(0.8 * cores - outside)` slots, where `outside` is the CPU the node spends on
 * anything but held test slots (tsc, static checks, coding workers, advisory fuzzers). Test-child CPU is MEASURED (the
 * slot holders' process trees, proc-tree-cpu.mts), never estimated from slot weights: a throttled child burns less than
 * its weight, so an estimate would hide outside load exactly when the node is saturated, and would feed the pool's own
 * size back into its capacity. The same window / EWMA / hysteresis as the per-runner clamp applies. A Mac runs nothing but
 * tests, and its outside load is macOS itself, which the unshared fifth is there for: it offers
 * `min(floor(0.8 * cores), floor(cores - outside))`.
 *
 * Merge gates (GATE-SLOTS a, SECOND-GATE-SLOTS a, `gateCpuRank`): in both counts above, a merge gate in the `landing` or
 * `speculative` lane does not count the CPU of the slices the kernel already ranks below it (coding workers, advisory
 * checks). That CPU is measured (`cpu.stat` of those slices, same windows and smoothing) and subtracted; everything
 * else (another gate, containers, anything outside a kovo slice) still counts, and so does all load where the slices
 * cannot be read. The reading keeps the capacity every other runner sees (`sharedSlots`): createTestSlotPool shares the
 * pool by it.
 * A landing gate comes before a speculative one on the same host: the pool gives it the slots that come free, and its
 * clamp does not count the test children a speculative gate runs in host slots (`speculativeSlotTicks`), or it would
 * start too few units to ever ask for them.
 *
 * CLI: `node scripts/lib/dynamic-test-slots.mts --requested <N>` measures one CPU_SAMPLE_MS window on this host and
 * prints one JSON line
 * `{"slots","requested","cores","busyCores","freeCores","reservedCores","source","discountedCores","hostPool"}`
 * (`hostPool`: the `HostSlotReading` of this host's shared slot pool); exit 64 on a bad argument.
 */
import { readdirSync, readFileSync, realpathSync } from 'node:fs'
import { availableParallelism, cpus, homedir, loadavg } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { isShardChild } from './flake-ledger-sink.mts'
import { type HostSystem, hostSystem, macCpuTimes } from './host-counters.mts'
import { assertNever } from './merge-infra-verdict.mts'
import type { GateCpuLane } from './gate-priority-lane.mts'
import { readLivePidLockHolder } from './pid-claim.mts'
import { procTreeTicks } from './proc-tree-cpu.mts'
import {
  ADVISORY_SLICE,
  GATES_CPU_WEIGHT,
  GATES_SLICE,
  WORKERS_SLICE,
} from './worker-memcap-proportional.mts'

/** pool-profiles.mjs's typed surface (pool-profiles.d.mts) omits the job table: read the one field this needs. */
const { JOB_PROFILES } = (await import(new URL('./pool-profiles.mjs', import.meta.url).href)) as {
  JOB_PROFILES: Readonly<Record<'merge-gate', { readonly cores: number }>>
}

/** Smallest clamped pool: one running test plus one draining. A definition, not a tunable (no env knob). */
export const MIN_DYNAMIC_TEST_SLOTS = 2
/** Shortest /proc/stat delta window: shorter deltas are a handful of 10 ms USER_HZ ticks (noise). */
export const CPU_SAMPLE_MS = 1_000
/** EWMA weight of each new window: a ~1.4 s time constant at CPU_SAMPLE_MS windows (load1's is 60 s). */
export const BUSY_EWMA_ALPHA = 0.5

export interface DynamicTestSlotsInput {
  /** The auto-sized job count (>= 1). */
  readonly requested: number
  /** Schedulable cores (os.availableParallelism: respects affinity / cgroup cpusets). */
  readonly cores: number
  /** Cores busy with work other than this pool's in-flight units. */
  readonly busyCores: number
}

export interface DynamicTestSlotsPlan {
  readonly slots: number
  readonly requested: number
  readonly cores: number
  readonly busyCores: number
  /** max(0, cores - busyCores), unrounded. */
  readonly freeCores: number
}

function positiveInt(name: string, v: number): number {
  if (!Number.isInteger(v) || v < 1)
    throw new RangeError(`${name} must be a positive integer, got ${v}`)
  return v
}

/**
 * The live plan raised to the placement reservation, capped at `requested` and the node's cores (a reservation larger
 * than the node, e.g. 8 reserved cores on a 4-core CI runner, floors at the node): a reservation is never clamped
 * away. `reservedCores` is that effective floor, so it is the value the reading's slots never fall below.
 */
function withReservedFloor(
  plan: DynamicTestSlotsPlan,
  reservation: number,
): DynamicTestSlotsPlan & { readonly reservedCores: number } {
  if (!Number.isInteger(reservation) || reservation < 0)
    throw new RangeError(`reservedCores must be a non-negative integer, got ${reservation}`)
  const reservedCores = Math.min(plan.requested, plan.cores, reservation)
  return { ...plan, slots: Math.max(plan.slots, reservedCores), reservedCores }
}

/** Pure clamp; throws RangeError on a non-positive / non-finite input (callers fail loudly, never guess). */
export function planDynamicTestSlots(input: DynamicTestSlotsInput): DynamicTestSlotsPlan {
  const requested = positiveInt('requested', input.requested)
  const cores = positiveInt('cores', input.cores)
  if (!Number.isFinite(input.busyCores) || input.busyCores < 0)
    throw new RangeError(`busyCores must be a finite non-negative number, got ${input.busyCores}`)
  const freeCores = Math.max(0, cores - input.busyCores)
  const slots = Math.min(requested, Math.max(MIN_DYNAMIC_TEST_SLOTS, Math.floor(freeCores)))
  return { slots, requested, cores, busyCores: input.busyCores, freeCores }
}

/** Cumulative aggregate CPU time (jiffies) from the `cpu` line of /proc/stat. */
export interface CpuTimes {
  readonly busy: number
  readonly total: number
}

/** The aggregate `cpu` line: idle = idle + iowait; total = user..steal (guest time is already inside user / nice). */
export function parseProcStatCpu(text: string): CpuTimes {
  const fields = text.slice(0, text.indexOf('\n')).trim().split(/\s+/)
  const n = fields.slice(1, 9).map(Number)
  if (fields[0] !== 'cpu' || n.length < 5 || n.some(x => !Number.isFinite(x) || x < 0))
    throw new Error(`malformed /proc/stat cpu line: ${JSON.stringify(fields.join(' '))}`)
  const total = n.reduce((a, b) => a + b, 0)
  return { busy: total - n[3] - n[4], total }
}

/** /proc/stat CPU times, or null where procfs does not exist (non-Linux: the load1 fallback). Other errors throw. */
export function readProcStatCpu(path = '/proc/stat'): CpuTimes | null {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  return parseProcStatCpu(text)
}

/** This host's cumulative CPU times: `/proc/stat` on Linux, `os.cpus()` on macOS. */
function hostCpuTimes(): CpuTimes | null {
  const system = hostSystem()
  switch (system) {
    case 'linux':
      return readProcStatCpu()
    case 'darwin':
      return macCpuTimes()
    default:
      return assertNever(system)
  }
}

/** One sample of a load probe. */
export interface LoadSample extends CpuTimes {
  /** The part of `busy` this run outranks (`gateCpuRank`), in the same cumulative ticks; 0 for every other run. */
  readonly outranked: number
}

/** Host readers behind the governor; tests inject deterministic ones. */
export interface CpuProbe {
  readonly cores: () => number
  /** Cumulative CPU times, or null without procfs. */
  readonly cpuTimes: () => LoadSample | null
  /** 1-minute load average: warm-up seed and the no-procfs signal. */
  readonly load1: () => number
  /** Monotonic ms. */
  readonly now: () => number
  /** Cores the placement reserved for this run (`withReservedFloor`); 0 = none. */
  readonly reservedCores: () => number
}

/** `KOVO_MERGE_GATE`: '1' a merge gate (worker-gate.sh, solo or shard), unset / empty not; else throws (fail closed). */
function isMergeGate(env: NodeJS.ProcessEnv): boolean {
  const raw = String(env.KOVO_MERGE_GATE ?? '').trim()
  if (raw === '1') return true
  if (raw === '') return false
  throw new Error(`illegal KOVO_MERGE_GATE '${raw}'`)
}

/** A merge gate's placement reservation (JOB_PROFILES['merge-gate'].cores), else 0. Throws on a bad env. */
export function gateShardReservedCores(env: NodeJS.ProcessEnv): number {
  const shard = isShardChild(env)
  return isMergeGate(env) || shard ? JOB_PROFILES['merge-gate'].cores : 0
}

/** The lanes whose merge gates run in kovo-gates.slice. */
export type GateLane = Exclude<GateCpuLane, 'advisory'>
/** cpu.weight of a gate's scope by lane (gate-priority-lane.sh; tests/host-slot-capacity.test.ts pins both). */
export const GATE_SCOPE_CPU_WEIGHT: Readonly<Record<GateLane, number>> = {
  landing: 1000,
  speculative: 250,
}
const GATE_LANES = ['landing', 'speculative'] as const satisfies readonly GateLane[]
/** The kovo slices a merge gate outranks: kovo-gates.slice weighs 800 against their 100 and 50. */
const OUTRANKED_SLICES = [WORKERS_SLICE, ADVISORY_SLICE] as const

/** What a run may leave out of the load it yields to. */
export type GateCpuRank =
  /** No merge gate: all load counts. */
  | { readonly kind: 'none' }
  /** A merge gate whose lane cannot be proven: all load counts too, and the telemetry says why. */
  | { readonly kind: 'unranked'; readonly why: string }
  /** A gate in `lane`; `kovoDir` is the cgroup directory of the `kovo.slice` it runs in. */
  | { readonly kind: 'ranked'; readonly lane: GateLane; readonly kovoDir: string }

const cgroupRoot = (env: NodeJS.ProcessEnv) => env.KOVO_CGROUP_ROOT || '/sys/fs/cgroup'
const errText = (err: unknown) =>
  (err as NodeJS.ErrnoException).code ?? (err instanceof Error ? err.message : String(err))
/** cgroup v2 path (`/user.slice/...`) from the text of `/proc/<pid>/cgroup`, or null. */
const cgroupPathOf = (text: string) => /^0::(\/.*)$/m.exec(text)?.[1] ?? null

/**
 * GATE-SLOTS a (landing) and SECOND-GATE-SLOTS a (speculative), both decided 2026-12-29: a merge gate loses no test
 * slots to work the kernel already ranks below it. This function is the whole switch: to undo both decisions, return
 * `{ kind: 'none' }` for every run; to undo the second one, take `speculative` out of `GATE_LANES`.
 *
 * worker-gate.sh consumes the lane's name, so the lane is read from what it did: a gate runs in a scope of
 * kovo-gates.slice whose cpu.weight is its lane's. That is also the ranking the rule relies on, so a gate that
 * lost its scope or weight on the way (no systemd, no cpu controller) does not get the rule.
 */
export function gateCpuRank(
  env: NodeJS.ProcessEnv,
  ownCgroup: () => string = () => readFileSync('/proc/self/cgroup', 'utf8'),
): GateCpuRank {
  if (gateShardReservedCores(env) === 0) return { kind: 'none' }
  const unranked = (why: string): GateCpuRank => ({ kind: 'unranked', why })
  try {
    const own = cgroupPathOf(ownCgroup()) ?? ''
    const at = own.indexOf(`/${GATES_SLICE}/`)
    if (at < 0) return unranked(`not in ${GATES_SLICE}`)
    const kovoDir = join(cgroupRoot(env), own.slice(0, at))
    const weight = (dir: string) => Number(readFileSync(join(dir, 'cpu.weight'), 'utf8'))
    const slice = weight(join(kovoDir, GATES_SLICE))
    if (slice !== GATES_CPU_WEIGHT) return unranked(`${GATES_SLICE} cpu.weight=${slice}`)
    const scope = weight(join(cgroupRoot(env), own))
    const lane = GATE_LANES.find(l => GATE_SCOPE_CPU_WEIGHT[l] === scope)
    if (lane === undefined) return unranked(`no gate lane has cpu.weight=${scope}`)
    return { kind: 'ranked', lane, kovoDir }
  } catch (err) {
    return unranked(`cgroup unreadable: ${errText(err)}`)
  }
}

/** The CPU `rank` outranks, metered since the first `ticks()` call. */
export interface OutrankedCpu {
  /** Cumulative USER_HZ ticks; never falls. Stops growing for good after a `failure`. */
  readonly ticks: () => number
  /** Why the slice accounting became unreadable (all load counts from there on), else null. */
  readonly failure: () => string | null
}

/** /proc ticks per second (USER_HZ, 100 on every Linux ABI node runs on). */
const USER_HZ = 100

export function createOutrankedCpu(rank: GateCpuRank): OutrankedCpu {
  let total = 0
  let failure: string | null = null
  let last: ReadonlyMap<string, number> | null = null
  /** A slice exists only while systemd has a use for it: an absent one burns nothing and restarts from 0. */
  const usage = (dir: string): number => {
    let text: string
    try {
      text = readFileSync(join(dir, 'cpu.stat'), 'utf8')
    } catch (err) {
      const { code } = err as NodeJS.ErrnoException
      if (code === 'ENOENT' || code === 'ENODEV') return 0
      throw err
    }
    const usec = /^usage_usec (\d+)$/m.exec(text)
    if (!usec) throw new Error('cpu.stat without usage_usec')
    return (Number(usec[1]) * USER_HZ) / 1e6
  }
  return {
    ticks: () => {
      if (rank.kind !== 'ranked' || failure !== null) return total
      try {
        const now = new Map(OUTRANKED_SLICES.map(s => [s, usage(join(rank.kovoDir, s))]))
        for (const [slice, ticks] of last === null ? [] : now) {
          const before = last?.get(slice) ?? 0
          total += ticks < before ? ticks : ticks - before
        }
        last = now
      } catch (err) {
        failure = `slice cpu.stat: ${errText(err)}`
      }
      return total
    },
    failure: () => failure,
  }
}

/** Does live `pid` run in an outranked slice? An unreadable pid counts as yes: its slots' CPU is then never discounted. */
function inOutrankedSlice(pid: number): boolean {
  let path: string | null
  try {
    path = cgroupPathOf(readFileSync(`/proc/${pid}/cgroup`, 'utf8'))
  } catch (err) {
    void err // exited between the slot scan and this read
    return true
  }
  return path === null || OUTRANKED_SLICES.some(s => path.includes(`/${s}/`))
}

/** Is live `pid` the runner of a speculative merge gate? An unreadable pid counts as no: its CPU is then all load. */
function isSpeculativeGate(pid: number, env: NodeJS.ProcessEnv): boolean {
  try {
    const vars = readFileSync(`/proc/${pid}/environ`, 'utf8').split('\0')
    const own = Object.fromEntries(
      vars.map(v => [v.slice(0, v.indexOf('=')), v.slice(v.indexOf('=') + 1)]),
    )
    const { KOVO_MERGE_GATE, KOVO_GATE_SHARD_CHILD } = own
    const rank = gateCpuRank(
      { KOVO_MERGE_GATE, KOVO_GATE_SHARD_CHILD, KOVO_CGROUP_ROOT: env.KOVO_CGROUP_ROOT },
      () => readFileSync(`/proc/${pid}/cgroup`, 'utf8'),
    )
    return rank.kind === 'ranked' && rank.lane === 'speculative'
  } catch (err) {
    void err // exited since the slot scan, or not this user's process
    return false
  }
}

/** Cumulative ticks of the process trees that hold host slots for a speculative gate (from their second sample on). */
export function speculativeSlotTicks(
  host: Pick<SlotHost, 'holders' | 'treeTicks' | 'isSpeculativeGate'>,
): () => number {
  let total = 0
  let seen: ReadonlyMap<number, number> = new Map()
  return () => {
    const trees = host.treeTicks(new Set(host.holders().filter(host.isSpeculativeGate)))
    for (const [pid, ticks] of trees) total += Math.max(0, ticks - (seen.get(pid) ?? ticks))
    seen = trees
    return total
  }
}

export function hostCpuProbe(env: NodeJS.ProcessEnv = process.env): CpuProbe {
  const reserved = gateShardReservedCores(env)
  const rank = gateCpuRank(env)
  const outranked = createOutrankedCpu(rank)
  const landing = rank.kind === 'ranked' && rank.lane === 'landing'
  const speculative = landing ? speculativeSlotTicks(slotHost(testSlotDir(env), env)) : () => 0
  return {
    cores: () => availableParallelism(),
    cpuTimes: () => {
      const node = hostCpuTimes()
      return node && { ...node, outranked: outranked.ticks() + speculative() }
    },
    load1: () => loadavg()[0],
    now: () => performance.now(),
    reservedCores: () => reserved,
  }
}

/** Where a reading's busyCores came from: a measured window (`proc-stat`, also for `os.cpus()` on macOS), the pre-window load1 seed, or load1 without procfs. */
export type BusySource = 'proc-stat' | 'load1-warmup' | 'load1-no-procfs'

export interface LiveSlotReading extends DynamicTestSlotsPlan {
  readonly source: BusySource
  /** The effective reserved floor this reading's slots never fell below (`withReservedFloor`: <= requested, cores). */
  readonly reservedCores: number
  /** Busy cores left out of `busyCores` because this run outranks them (`gateCpuRank`). */
  readonly discountedCores: number
}

/** The load readers one governor samples; `statCores` is what a fully busy `cpuTimes` window amounts to. */
interface LoadProbe extends Pick<CpuProbe, 'cpuTimes' | 'load1' | 'now'> {
  readonly statCores: () => number
}

/** Smoothed load: `busy` cores as every run counts them, and how many of those this run outranks. */
interface LoadReading {
  readonly busy: number
  readonly outranked: number
  readonly source: BusySource
}

/**
 * The one measurement of every live slot count: EWMA over /proc/stat windows of at least CPU_SAMPLE_MS. The load1
 * readings (before the first window, without procfs) cannot be split by slice, so nothing is outranked in them.
 */
function createLoadMeter(probe: LoadProbe): () => LoadReading {
  let last: { readonly times: LoadSample; readonly at: number } | null = null
  let load: { readonly busy: number; readonly outranked: number } | null = null // EWMA over measured windows
  let procfs = true
  return () => {
    const at = probe.now()
    if (procfs && (last === null || at - last.at >= CPU_SAMPLE_MS)) {
      const times = probe.cpuTimes()
      if (times === null) procfs = false
      else if (last === null) last = { times, at }
      else if (times.total > last.times.total) {
        const window = times.total - last.times.total
        const coresOf = (ticks: number) =>
          Math.min(1, Math.max(0, ticks / window)) * probe.statCores()
        const busy = coresOf(times.busy - last.times.busy)
        const outranked = coresOf(times.outranked - last.times.outranked)
        const ewma = (old: number, raw: number) => old + BUSY_EWMA_ALPHA * (raw - old)
        load =
          load === null
            ? { busy, outranked }
            : { busy: ewma(load.busy, busy), outranked: ewma(load.outranked, outranked) }
        last = { times, at }
      }
    }
    if (!procfs) return { busy: probe.load1(), outranked: 0, source: 'load1-no-procfs' }
    if (load === null) return { busy: probe.load1(), outranked: 0, source: 'load1-warmup' }
    return { ...load, source: 'proc-stat' }
  }
}

/**
 * The hysteresis band of one slot count: grow at once, shrink only when the plan drops two or more slots below the held
 * count, which starts at `initial`. Only `proc-stat` plans pass through it; load1 is already a 1-minute average.
 */
function createSlotBand(initial: number | null) {
  let held = initial
  return <P extends { readonly slots: number }>(plan: P, source: BusySource): P => {
    if (source !== 'proc-stat') return plan
    if (held === null || plan.slots > held || plan.slots < held - 1) held = plan.slots
    return held === plan.slots ? plan : { ...plan, slots: held }
  }
}

/**
 * Stateful live sizer over `probe`: `(inflight) => reading` for the next unit start. The pool's own `inflight` units
 * are subtracted from the node's busy cores (they are inside the measurement), so a node running nothing but this pool
 * keeps every slot. So are the cores a merge gate outranks.
 */
export function createLiveSlotGovernor(
  requested: number,
  probe: CpuProbe,
): (inflight: number) => LiveSlotReading {
  positiveInt('requested', requested)
  const meter = createLoadMeter({ ...probe, statCores: probe.cores })
  const band = createSlotBand(null)
  return inflight => {
    const { busy, outranked, source } = meter()
    const plan = planDynamicTestSlots({
      requested,
      cores: probe.cores(),
      busyCores: Math.max(0, busy - outranked - inflight),
    })
    const reading = { ...withReservedFloor(plan, probe.reservedCores()), source }
    return { ...band(reading, source), discountedCores: Math.min(busy, outranked) }
  }
}

/** Share of host cores that concurrent test children of ALL runners on one host may occupy. */
const TEST_SLOT_CORE_SHARE = 0.8
/** Cores charged to the heaviest test child: `testSlotWeight` clamps the measured CPU/wall ratio to `1..4`. */
export const TEST_SLOT_HEAVY_CORES = 4

/** `KOVO_TEST_SLOTS`: the operator's fixed slot count (integer >= 1), else null. */
function operatorTestSlots(envSlots: string | undefined): number | null {
  const n = Number(String(envSlots ?? '').trim() || Number.NaN)
  return Number.isInteger(n) && n >= 1 ? n : null
}

/** The most test-child slots a host offers: `KOVO_TEST_SLOTS` wins, else `floor(0.8 * cores)` (min 1). Pure. */
export function hostTestSlotCount(o: { nproc?: number; envSlots?: string }): number {
  const cores = o.nproc !== undefined && o.nproc > 0 ? Math.floor(o.nproc) : 1
  return operatorTestSlots(o.envSlots) ?? Math.max(1, Math.floor(cores * TEST_SLOT_CORE_SHARE))
}

/**
 * `${KOVO_CACHE_DIR:-$HOME/.cache/kovo}/test-slots`. Hermetic (gate) suites get a sandboxed `KOVO_CACHE_DIR`, so a runner
 * nested inside a test never waits on (or deadlocks against) the slots its own parent runner holds. Pure given env.
 */
function testSlotDir(env: NodeJS.ProcessEnv): string {
  const cache =
    String(env.KOVO_CACHE_DIR ?? '').trim() ||
    join(String(env.HOME ?? '').trim() || homedir(), '.cache', 'kovo')
  return join(cache, 'test-slots')
}

export interface HostSlotCapacityPlan {
  readonly slots: number
  /** `hostTestSlotCount`: the capacity of a node that runs nothing but tests. */
  readonly ceiling: number
  readonly cores: number
  readonly outsideCores: number
}

/**
 * Pure live capacity: the test share of the cores (on a Mac all cores) minus the cores busy OUTSIDE held test slots, at
 * most the ceiling.
 * Never below the heaviest child's weight, so every child always fits a pool that drains.
 */
export function planHostSlotCapacity(o: {
  readonly system: HostSystem
  readonly cores: number
  readonly outsideCores: number
}): HostSlotCapacityPlan {
  const cores = positiveInt('cores', o.cores)
  if (!Number.isFinite(o.outsideCores) || o.outsideCores < 0)
    throw new RangeError(`outsideCores must be a finite non-negative number, got ${o.outsideCores}`)
  const ceiling = hostTestSlotCount({ nproc: cores })
  const usable = o.system === 'darwin' ? cores : cores * TEST_SLOT_CORE_SHARE
  const free = Math.floor(usable - o.outsideCores)
  const slots = Math.min(ceiling, Math.max(TEST_SLOT_HEAVY_CORES, free))
  return { slots, ceiling, cores, outsideCores: o.outsideCores }
}

/** Host readers behind the pool capacity: `cpuTimes().busy` and `load1` exclude the held test slots' own work. */
export interface OutsideLoadProbe extends LoadProbe {
  readonly system: HostSystem
  /** Schedulable cores (respects a cgroup CPU quota, so it can be below `statCores`). */
  readonly cores: () => number
}

const SLOT_FILE_RE = /^slot-\d+$/

/**
 * The pid of every LIVE slot claim in `dir`, one entry per slot; a missing dir holds none. A dead or pid-reused claim
 * (a runner killed before release) holds no slot: its stale file must not discount `load1` or hide outside load.
 */
function slotHolders(dir: string): number[] {
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  return names
    .filter(n => SLOT_FILE_RE.test(n))
    .map(n => readLivePidLockHolder(join(dir, n)))
    .filter((pid): pid is number => pid !== null)
}

/** The host facts `outsideLoadProbe` combines; tests inject them. */
export interface SlotHost {
  readonly nodeTimes: () => CpuTimes | null
  /** Pids of the live slot claims, one entry per slot. */
  readonly holders: () => readonly number[]
  readonly treeTicks: (pids: ReadonlySet<number>) => ReadonlyMap<number, number>
  readonly inOutrankedSlice: (pid: number) => boolean
  readonly isSpeculativeGate: (pid: number) => boolean
}
const slotHost = (dir: string, env: NodeJS.ProcessEnv): SlotHost => ({
  nodeTimes: hostCpuTimes,
  holders: () => slotHolders(dir),
  treeTicks: procTreeTicks,
  inOutrankedSlice,
  isSpeculativeGate: pid => isSpeculativeGate(pid, env),
})

/**
 * This host's load outside the held test slots of `host`. A holder's CPU counts from the second sample that sees it, so
 * a runner that just arrived reads as outside load for one window (the EWMA damps it).
 */
export function outsideLoadProbe(
  host: Omit<SlotHost, 'isSpeculativeGate'>,
  outranked: Pick<OutrankedCpu, 'ticks'>,
): OutsideLoadProbe {
  let heldTicks = 0
  let heldOutranked = 0 // the part inside the outranked slices: already out of `busy`, so never discounted twice
  let seen: ReadonlyMap<number, number> = new Map()
  return {
    system: hostSystem(),
    cores: () => availableParallelism(),
    statCores: () => cpus().length,
    cpuTimes: () => {
      const node = host.nodeTimes()
      if (node === null) return null
      const trees = host.treeTicks(new Set(host.holders()))
      for (const [pid, ticks] of trees) {
        const burnt = Math.max(0, ticks - (seen.get(pid) ?? ticks))
        heldTicks += burnt
        if (host.inOutrankedSlice(pid)) heldOutranked += burnt
      }
      seen = trees
      return {
        busy: node.busy - heldTicks,
        total: node.total,
        outranked: outranked.ticks() - heldOutranked,
      }
    },
    load1: () => Math.max(0, loadavg()[0] - host.holders().length),
    now: () => performance.now(),
  }
}

export type HostSlotReading =
  | { readonly kind: 'operator'; readonly slots: number }
  | (HostSlotCapacityPlan & {
      readonly kind: 'live'
      readonly source: BusySource
      /** The capacity with all outside load counted: what every other runner on the host sees. At most `slots`. */
      readonly sharedSlots: number
      /** Outside cores left out of `outsideCores` because this run outranks them (`gateCpuRank`). */
      readonly discountedCores: number
    })

/** Live pool capacity over `probe`; the first window opens now, so it has usually closed by the first claim. */
export function createHostSlotCapacity(probe: OutsideLoadProbe): () => HostSlotReading {
  const meter = createLoadMeter(probe)
  const ceiling = hostTestSlotCount({ nproc: probe.cores() })
  const [ownBand, sharedBand] = [createSlotBand(ceiling), createSlotBand(ceiling)]
  const read = (): HostSlotReading => {
    const { busy, outranked, source } = meter()
    const at = (outsideCores: number) =>
      planHostSlotCapacity({ system: probe.system, cores: probe.cores(), outsideCores })
    const shared = sharedBand(at(busy), source).slots
    const own = ownBand(at(Math.max(0, busy - outranked)), source)
    return {
      kind: 'live',
      ...own,
      slots: Math.max(own.slots, shared), // the two bands can lag by one slot
      source,
      sharedSlots: shared,
      discountedCores: Math.min(busy, outranked),
    }
  }
  read()
  return read
}

/**
 * A runner nested in a plain `node --test` suite (worker-self-check.sh, a shell) that has no sandboxed cache dir. Its
 * CPU is its caller's, whose clock runs while it waits, so it never queues on the host pool: its own `--jobs` bounds it,
 * as in the gate, where a hermetic suite's `KOVO_CACHE_DIR` gives a nested runner a pool of its own (`testSlotDir`).
 */
export function isNestedInPlainTest(env: NodeJS.ProcessEnv): boolean {
  return Boolean(env.NODE_TEST_CONTEXT) && !String(env.KOVO_CACHE_DIR ?? '').trim()
}

/** What `gateCpuRank` did for a merge gate's pool capacity, for its telemetry. */
export type GateRankStats =
  | { readonly rule: 'all-load-counts'; readonly why: string }
  | {
      readonly rule: GateLane
      /** Cores of lower-priority work left out at the last capacity reading, and the most at any reading. */
      readonly discountedCores: number
      readonly maxDiscountedCores: number
      /** The capacity without the rule at the last reading, and the lowest. */
      readonly sharedCapacity: number
      readonly minSharedCapacity: number
    }

/**
 * This host's shared test-slot pool: where it lives, its ceiling, its capacity now, and this run's reservation.
 * `sharedCapacity` is what the runners a merge gate outranks see (null for every other run: the same `capacity`).
 */
export function hostTestSlots(env: NodeJS.ProcessEnv, rank: GateCpuRank = gateCpuRank(env)) {
  const dir = testSlotDir(env)
  const fixed = operatorTestSlots(env.KOVO_TEST_SLOTS)
  const slots = hostTestSlotCount({ nproc: availableParallelism(), envSlots: env.KOVO_TEST_SLOTS })
  const outranked = createOutrankedCpu(rank)
  const live =
    fixed === null ? createHostSlotCapacity(outsideLoadProbe(slotHost(dir, env), outranked)) : null
  let sharedCapacity = slots
  let minSharedCapacity = slots
  let discountedCores = 0
  let maxDiscountedCores = 0
  const read = (): HostSlotReading => {
    const r: HostSlotReading = live?.() ?? { kind: 'operator', slots }
    if (r.kind === 'live') {
      sharedCapacity = r.sharedSlots
      minSharedCapacity = Math.min(minSharedCapacity, sharedCapacity)
      discountedCores = r.discountedCores
      maxDiscountedCores = Math.max(maxDiscountedCores, discountedCores)
    }
    return r
  }
  const rankStats = (): GateRankStats | null => {
    if (rank.kind === 'none' || live === null) return null
    if (rank.kind === 'unranked') return { rule: 'all-load-counts', why: rank.why }
    const why = outranked.failure()
    if (why !== null) return { rule: 'all-load-counts', why }
    const cores = (n: number) => Math.round(n * 10) / 10
    return {
      rule: rank.lane,
      discountedCores: cores(discountedCores),
      maxDiscountedCores: cores(maxDiscountedCores),
      sharedCapacity,
      minSharedCapacity,
    }
  }
  return {
    dir,
    slots,
    read,
    reservedSlots: Math.min(slots, gateShardReservedCores(env)),
    /** The shared capacity of the last `read()`. */
    sharedCapacity: rank.kind === 'ranked' && live !== null ? () => sharedCapacity : null,
    lane: rank.kind === 'ranked' ? rank.lane : null,
    rankStats,
  }
}

export const USAGE = 'Usage: node scripts/lib/dynamic-test-slots.mts --requested <N>\n'

export async function main(
  argv: readonly string[],
  out: (s: string) => void = s => void process.stdout.write(s),
  err: (s: string) => void = s => void process.stderr.write(s),
): Promise<number> {
  if (argv.length !== 2 || argv[0] !== '--requested' || !/^[1-9][0-9]*$/.test(argv[1])) {
    err(`dynamic-test-slots: bad arguments: ${argv.join(' ') || '(none)'}\n${USAGE}`)
    return 64
  }
  const governor = createLiveSlotGovernor(Number(argv[1]), hostCpuProbe())
  const hostPool = hostTestSlots(process.env)
  const first = governor(0)
  if (first.source !== 'load1-no-procfs') await new Promise(res => setTimeout(res, CPU_SAMPLE_MS))
  out(`${JSON.stringify({ ...governor(0), hostPool: hostPool.read() })}\n`)
  return 0
}

// realpath: ESM resolves symlinks in import.meta.url, so a symlinked scripts/ entry must still run main.
if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href)
  process.exitCode = await main(process.argv.slice(2))
