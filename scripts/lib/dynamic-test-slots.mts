/**
 * KILL-TIMING-FLAKES-STRUCTURAL b / GATE-LIVE-CLAMP a: live-headroom clamp for auto-sized fast-test concurrency.
 *
 * Auto-sized jobs (worker-gate's headless pool-node / low-CPU / interactive plans, or run-fast-tests.mjs's adaptive
 * default) are sized from the core count alone, so a shard landing on a node already busy with coding workers and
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
 * signal where procfs is absent (non-Linux).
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
 * CLI: `node scripts/lib/dynamic-test-slots.mts --requested <N>` measures one CPU_SAMPLE_MS window on this host and
 * prints one JSON line `{"slots","requested","cores","busyCores","freeCores","reservedCores","source"}`; exit 64 on a bad argument.
 */
import { readFileSync, realpathSync } from 'node:fs'
import { availableParallelism, loadavg } from 'node:os'
import { pathToFileURL } from 'node:url'
import { isShardChild } from './flake-ledger-sink.mts'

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

/** Host readers behind the governor; tests inject deterministic ones. */
export interface CpuProbe {
  readonly cores: () => number
  /** Cumulative CPU times, or null without procfs. */
  readonly cpuTimes: () => CpuTimes | null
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

export function hostCpuProbe(env: NodeJS.ProcessEnv = process.env): CpuProbe {
  const reserved = gateShardReservedCores(env)
  return {
    cores: () => availableParallelism(),
    cpuTimes: () => readProcStatCpu(),
    load1: () => loadavg()[0],
    now: () => performance.now(),
    reservedCores: () => reserved,
  }
}

/** Where a reading's busyCores came from: a measured window, the pre-window load1 seed, or load1 without procfs. */
export type BusySource = 'proc-stat' | 'load1-warmup' | 'load1-no-procfs'

export interface LiveSlotReading extends DynamicTestSlotsPlan {
  readonly source: BusySource
  /** The effective reserved floor this reading's slots never fell below (`withReservedFloor`: <= requested, cores). */
  readonly reservedCores: number
}

/**
 * Stateful live sizer over `probe`: `(inflight) => reading` for the next unit start. The pool's own `inflight` units
 * are subtracted from the node's busy cores (they are inside the measurement), so a node running nothing but this pool
 * keeps every slot. Only `proc-stat` readings pass through the hysteresis band (grow at once, shrink only when the
 * target drops two or more slots below the held count); the load1 readings are already a 1-minute average.
 */
export function createLiveSlotGovernor(
  requested: number,
  probe: CpuProbe,
): (inflight: number) => LiveSlotReading {
  positiveInt('requested', requested)
  let last: { readonly times: CpuTimes; readonly at: number } | null = null
  let busy: number | null = null // EWMA of node busy cores over measured windows
  let held: number | null = null
  let procfs = true
  const read = (inflight: number, nodeBusy: number, source: BusySource): LiveSlotReading => {
    const plan = planDynamicTestSlots({
      requested,
      cores: probe.cores(),
      busyCores: Math.max(0, nodeBusy - inflight),
    })
    return { ...withReservedFloor(plan, probe.reservedCores()), source }
  }
  return inflight => {
    const at = probe.now()
    if (procfs && (last === null || at - last.at >= CPU_SAMPLE_MS)) {
      const times = probe.cpuTimes()
      if (times === null) procfs = false
      else if (last === null) last = { times, at }
      else if (times.total > last.times.total) {
        const frac = (times.busy - last.times.busy) / (times.total - last.times.total)
        const raw = Math.min(1, Math.max(0, frac)) * probe.cores()
        busy = busy === null ? raw : busy + BUSY_EWMA_ALPHA * (raw - busy)
        last = { times, at }
      }
    }
    if (!procfs) return read(inflight, probe.load1(), 'load1-no-procfs')
    if (busy === null) return read(inflight, probe.load1(), 'load1-warmup')
    const r = read(inflight, busy, 'proc-stat')
    if (held === null || r.slots > held || r.slots < held - 1) held = r.slots
    return held === r.slots ? r : { ...r, slots: held }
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
  const first = governor(0)
  if (first.source !== 'load1-no-procfs') await new Promise(res => setTimeout(res, CPU_SAMPLE_MS))
  out(`${JSON.stringify(governor(0))}\n`)
  return 0
}

// realpath: ESM resolves symlinks in import.meta.url, so a symlinked scripts/ entry must still run main.
if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href)
  process.exitCode = await main(process.argv.slice(2))
