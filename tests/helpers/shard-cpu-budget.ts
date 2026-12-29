/**
 * CPU-time budget gate for in-process test shards (quirk-matrix shards, the tp-scenarios lanes, the arena bakeoff).
 *
 * A shard's absolute CPU time is NOT load-invariant on a shared SMT host (`tests/helpers/cpu-time.ts`): a busy sibling
 * hyperthread and frequency scaling stretch the same work's CPU time, so one authz shard measured 5.7s on a quiet host
 * and 16-25s on a saturated gate. `measureShardCost` therefore also runs a fixed calibration slice on the shard's own
 * JS thread before, during (every `CALIBRATION_CPU_INTERVAL_MS` of the work's own thread CPU) and after the work; the
 * slices pay the same contention the shard pays. `checkShardBudget` scales the budget by the mean slice cost over its quiet-host reference,
 * so each budget keeps its quiet-host meaning (`budgetMs` of CPU at reference speed) while a slowed core grants
 * proportionally more CPU. Work that really grew still fails: it raises the shard's CPU but not the slice cost.
 */
import { DatabaseSync } from 'node:sqlite'
// Harness metrology: under a shadow gate unit tracer this helper's own `/proc/self/stat` read is not an input.
import { metrology } from '../../scripts/lib/gate-unit-metrology.mts'

/** What a shard run spent, in milliseconds; calibration CPU is excluded from `cpuMs`. */
export interface ShardCost {
  /** User + system CPU of the JS thread plus children reaped while the work ran, minus the calibration slices. */
  readonly cpuMs: number
  readonly wallMs: number
  /** Mean CPU of one calibration slice during the run: the host's speed for this thread, same unit as the reference. */
  readonly calibrationMs: number
  /** Slices taken: 2 bracketing slices plus one per `CALIBRATION_CPU_INTERVAL_MS` of work CPU (never per wall second). */
  readonly calibrationSlices: number
}

/**
 * Quiet-host `calibrationMs` of a quirk-matrix shard run on the reference gate host (in-run slice means of 42.5-43.9ms
 * under `taskset -c 0-3`; an isolated cold-heap slice is cheaper, ~37ms, so the reference is taken in-run). Rounded UP:
 * a higher reference only tightens scaled budgets. Budgets in `budgetMs` are CPU at this speed.
 */
export const REFERENCE_CALIBRATION_MS = 44

/**
 * Spacing of the in-run calibration slices in the WORK's own thread CPU, not wall time. Wall-spaced slices (one per
 * wall second) made the harness's own CPU grow with load: a descheduled shard stretched its wall time, which bought more
 * slices, whose CPU stretched the wall time further (wall ~= stretch x cpu / (1 - stretch x slice/1000)), so a ~7x
 * gate-host stretch roughly doubled an authz shard part from ~35s to past the runner's 55s per-file kill. CPU-spaced,
 * the slice count is a fixed function of the work, whatever the load.
 */
const CALIBRATION_CPU_INTERVAL_MS = 1_000

/** Wall-clock period at which the work's thread CPU is polled for the next due slice (a poll is one syscall). */
const CALIBRATION_POLL_MS = 250

const CALIBRATION_ROWS = 200

/** Workload repetitions per slice: sized to tens of ms, far above the ~1ms tick resolution of thread CPU on Linux. */
const CALIBRATION_REPS = 100

/**
 * One calibration slice: a fixed, deterministic mix of the shard hot path's work kinds (SQLite prepare / insert /
 * select on `node:sqlite`, JSON encode / decode, string and object allocation). Returns its own thread CPU in ms.
 */
function calibrationSliceCpuMs(): number {
  const start = process.threadCpuUsage()
  for (let rep = 0; rep < CALIBRATION_REPS; rep++) calibrationWorkload()
  const used = process.threadCpuUsage(start)
  return (used.user + used.system) / 1000
}

function calibrationWorkload(): void {
  const db = new DatabaseSync(':memory:')
  try {
    db.exec('CREATE TABLE t (id INTEGER PRIMARY KEY, k TEXT NOT NULL, body TEXT NOT NULL)')
    const insert = db.prepare('INSERT INTO t (k, body) VALUES (?, ?)')
    for (let i = 0; i < CALIBRATION_ROWS; i++)
      insert.run(
        `k-${i % 17}`,
        JSON.stringify({ i, tags: [`a${i}`, `b${i}`], nested: { v: i * 3 } }),
      )
    let sum = 0
    for (let i = 0; i < 17; i++)
      for (const row of db.prepare('SELECT body FROM t WHERE k = ?').all(`k-${i}`) as Array<{
        body: string
      }>)
        sum += (JSON.parse(row.body) as { nested: { v: number } }).nested.v
    if (sum <= 0) throw new Error('calibration slice computed nothing')
  } finally {
    db.close()
  }
}

/** Linux `/proc` reports child CPU in `USER_HZ` ticks, a fixed 100 Hz kernel ABI on every architecture. */
const PROC_TICKS_PER_SEC = 100

/**
 * CPU (user + system, ms) of every child this process has reaped, read from `/proc/self/stat` `cutime + cstime`. Those
 * fields include each waited-for child's own reaped descendants, so a real-process test that spawns `node script.ts`
 * and awaits its `close` sees the whole process tree's CPU. Fails loudly off Linux rather than under-reporting.
 */
function reapedChildCpuMs(): number {
  const stat = metrology().readFileSync('/proc/self/stat', 'utf8')
  // `comm` (field 2) may contain spaces and parens; the fixed-position fields start after its LAST `)`, at field 3.
  const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
  const cutime = Number(fields[16 - 3])
  const cstime = Number(fields[17 - 3])
  if (!Number.isFinite(cutime) || !Number.isFinite(cstime))
    throw new Error(`unparseable /proc/self/stat child CPU fields: ${stat}`)
  return ((cutime + cstime) * 1000) / PROC_TICKS_PER_SEC
}

/**
 * Start a calibrated JS-thread CPU clock; the returned `stop` reads what the thread spent since the start. CPU is
 * `process.threadCpuUsage()` (read live on every call, never captured), minus the calibration slices that bracket and
 * interleave the span; their mean is `calibrationMs`. Children are not counted: a span that runs across several test
 * cases (a whole suite) uses this form directly, and `measureShardCost` adds reaped-child CPU on top. Call `stop` once.
 */
export function startShardCpuClock(): () => ShardCost {
  const slices: number[] = []
  const threadCpuMs = (): number => {
    const used = process.threadCpuUsage()
    return (used.user + used.system) / 1000
  }
  const wallStart = performance.now()
  const cpuStart = process.threadCpuUsage()
  slices.push(calibrationSliceCpuMs())
  // Thread CPU at the end of the last slice: the work CPU since then is what makes the next slice due.
  let lastSliceEndCpuMs = threadCpuMs()
  const timer = setInterval(() => {
    if (threadCpuMs() - lastSliceEndCpuMs < CALIBRATION_CPU_INTERVAL_MS) return
    slices.push(calibrationSliceCpuMs())
    lastSliceEndCpuMs = threadCpuMs()
  }, CALIBRATION_POLL_MS)
  timer.unref()
  return () => {
    clearInterval(timer)
    slices.push(calibrationSliceCpuMs())
    const cpu = process.threadCpuUsage(cpuStart)
    const sliceTotal = slices.reduce((a, b) => a + b, 0)
    return {
      cpuMs: (cpu.user + cpu.system) / 1000 - sliceTotal,
      wallMs: performance.now() - wallStart,
      calibrationMs: sliceTotal / slices.length,
      calibrationSlices: slices.length,
    }
  }
}

/**
 * Run `work` and measure its CPU and wall time. CPU is the `startShardCpuClock` thread CPU (the JS thread that runs the
 * cells) plus the CPU of children reaped while `work` ran, so both in-process work (quirk shards spawn no child
 * processes or worker threads) and real-process harnesses (a spawned CLI awaited to exit) are measured completely.
 * Process-wide `process.cpuUsage()` is NOT the gate: it also counts V8's parallel GC / compiler helpers and the libuv
 * pool, whose CPU for the same work scales with core count.
 */
export async function measureShardCost<T>(
  work: () => Promise<T>,
): Promise<{ result: T; cost: ShardCost }> {
  const childStart = reapedChildCpuMs()
  const stop = startShardCpuClock()
  let result: T
  let thread: ShardCost
  try {
    result = await work()
  } finally {
    thread = stop()
  }
  const childMs = reapedChildCpuMs() - childStart
  return { result, cost: { ...thread, cpuMs: thread.cpuMs + childMs } }
}

/**
 * The budget gate: CPU time against `budgetMs` scaled by this run's calibration speed (`calibrationMs` over
 * `REFERENCE_CALIBRATION_MS`, never below 1, so a fast host never tightens a budget); wall time is reported, never
 * asserted.
 */
export function checkShardBudget(
  cost: ShardCost,
  budgetMs: number,
): { readonly ok: boolean; readonly scaledBudgetMs: number; readonly message: string } {
  const scale = Math.max(1, cost.calibrationMs / REFERENCE_CALIBRATION_MS)
  const scaledBudgetMs = budgetMs * scale
  const ok = cost.cpuMs <= scaledBudgetMs
  const message =
    `cpu ${Math.round(cost.cpuMs)}ms ${ok ? '<=' : '>'} ${Math.round(scaledBudgetMs)}ms budget ` +
    `(${budgetMs}ms x${scale.toFixed(2)} calibration ${cost.calibrationMs.toFixed(2)}ms / ` +
    `${REFERENCE_CALIBRATION_MS}ms ref over ${cost.calibrationSlices} slices; ` +
    `wall ${Math.round(cost.wallMs)}ms, not asserted)`
  return { ok, scaledBudgetMs, message }
}

/** A test suite's own CPU budget was exceeded: the work is not wrong, the host was slow. */
export class TestBudgetOverrunError extends Error {
  constructor(usedMs: number, limitMs: number, what: string) {
    super(`${what} exceeded its ${limitMs}ms cpu budget (${Math.round(usedMs)}ms)`)
    this.name = 'TestBudgetOverrunError'
  }
}
