/**
 * Merge-train critical-path breakdown (AUDIT-CADENCE a): ONE command that says where landing time goes, read only
 * from the merge-train logs already on disk (no model, no network), so Merge Ops can show it live and run it when
 * gate or landing time misses target.
 *
 *   node scripts/lib/merge-train-critpath.mts [--window-min 120] [--json] [--state-dir <dir>]
 *
 * Inputs (`<state-dir>/merge-logs`, state dir default: lib/kovo-state-dir.mts `gate`):
 *   merge-queue-daemon-standing.log   `LANDING_TIMING group=… sha=… total=… phases=k:v,… detail=…` (one per landing;
 *                                     lib/merge-batch-landing-timing.mts). Its lines carry no clock, so a landing is
 *                                     placed in the window by the timestamped log that got the same line appended:
 *                                     its gate log `merge-batch-<label>-<epoch ms>.log` or, with no gate log,
 *                                     `merge-batch-landing-<sha12>-<epoch ms>.log`.
 *   merge-batch-<label>-<ms>.log      a sharded gate: its `[sharded-gate] FAST_LANE=<lane> selected=N/M (<reason>) …
 *                                     batches:<n>` selection line (the same line the standing log echoes) and the
 *                                     settled `[sharded-gate] PASS|FAIL…` line.
 *   <gate log>.shard-<i>              per shard: `parallelism: cpus=… fast_jobs=…`, `Fast-test summary (Ns)`,
 *                                     `GATE_FILE_MS {json}`, `GATE_FILE_CPU_MS {json}`, `== phase summary`,
 *                                     `worker-gate: PASS|FAIL (Ns)`, and (streamed shards) `GATE_POOL_TIMING {json}`
 *                                     (fast-test-file-stream.mts: where the pool's worker-slot time went), the
 *                                     `worker-gate shard: <i/K> role=<role>` banner (lib/worker-gate-roles.sh) and,
 *                                     when a child was spawned, the runner's `test-slots: … <N> slot(s) in …` line.
 *   the gate log's shard sections     `[sharded-gate] shard <spec>: head=… batches=… deliver_ms=<n>:<ms>,…` (WANT read
 *                                     -> inbox written per batch, gate-batch-dispatch.mts `deliveries`).
 *
 *   <queue dir>/merge-train-queue.json  the merge-train tickets (`enqueuedAt`, `claimedAt`, landed `updatedAt`); queue dir
 *                                     = `--state-dir`, else lib/kovo-state-dir.mts `resolveMergeTrainQueueDir` (the
 *                                     queue code's own resolver). A ticket's landing time is its settle `updatedAt`.
 *
 * Output: landing phases (n / p50 / p90 / mean / share for every phase name found: nothing hard-coded), per full-suite
 * gate shard stats (slowest shard wall, CPU floor = cpu_total / cpus, longest file, ideal single-pool time =
 * max(work / test jobs, longest file), where test jobs = Σ min(fast_jobs, host test slots) over the shards that ran
 * >= 1 test file, batch count, per-shard role / files / fast_jobs / host slots), the full-suite share with its top
 * reasons, and the verdict line
 *   CRITPATH gate_p90=…s landing_p90=…s top=<phase> share=…% full_share=…% shard_waste=…x e2l_p50=…s e2l_p90=…s
 *            wait_p50=…s arrivals_h=… landed_h=… solo_batch_share=…% excluded=<n>
 * The landing-phase table also holds `queue_wait` (enqueuedAt -> claimedAt per landed ticket: the wait before any
 * consumer claims it, which LANDING_TIMING never sees since its phases start at the claim), so `top` can name it.
 * Enqueue-to-land (e2l) p50 / p90 per ticket landed in the window is reported against the SLO (15 / 30 min,
 * merge-train-e2l.mts), split into queue_wait and claim_to_land (claimedAt -> landed); arrivals (enqueuedAt in window) and landings per hour; and the
 * batch-size distribution (LANDING_TIMING `branches=` per landed batch). A landed ticket without a parseable
 * enqueuedAt / claimedAt / updatedAt (old tickets, a push landing that was never claimed) or with out-of-order times is
 * excluded and counted (`excluded=`), never guessed; a statistic with no sample prints `na`. "First enqueue to land"
 * (merge-train-first-enqueue.mts) counts each landed branch from its FIRST enqueue across re-queues (split queued /
 * gating / failed_wait, re-queues by cause, 5 worst); informational, never a CRITPATH_INCOMPLETE problem.
 * plus a "Shard idle breakdown" (p50 / p90 per GATE_POOL_TIMING bucket over the analysed shards, and of deliver_ms).
 * Shards and sections without them (logs older than the telemetry) are counted, not failed; a malformed one is.
 * Fail closed: a missing or truncated input (missing standing log, unparseable LANDING_TIMING, a phase partition that
 * does not add up to its total, a missing or corrupt queue file, a settled PASS gate with a shard missing its parallelism / timings / summary / wall
 * lines) or an empty window is reported as `CRITPATH_INCOMPLETE: …` and exits 2 with no CRITPATH line. Gates still
 * running (no settled `[sharded-gate]` line) and FAILed gates (killed siblings truncate their shards by design) are
 * counted, not analysed.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveKovoStatePath, resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { hostTestSlotCount } from './dynamic-test-slots.mts'
import { firstE2lLines, firstEnqueueToLand } from './merge-train-first-enqueue.mts'
// Enqueue-to-land SLO targets (here informational: reported against; merge-train-pressure.mts parks on the p90).
import { E2L_MEDIAN_TARGET_MS, E2L_SLOWEST_10PCT_TARGET_MS } from './merge-train-e2l.mts'

/** The standing consumer's log (`<gate state>/merge-logs/`). */
export const STANDING_LOG = 'merge-queue-daemon-standing.log'
const QUEUE_FILE = 'merge-train-queue.json'
const QUEUE_WAIT_PHASE = 'queue_wait'
const BRANCHES_RE = /\sbranches=(\S+)/
const STAMPED_LOG_RE = /^merge-batch-.*-(\d{13})\.log$/
const LANDING_RE = /^LANDING_TIMING group=\S+ sha=([0-9a-f]+) total=(\S+) phases=(\S+) detail=(\S+)/
const LANE_RE = /^\[sharded-gate\] FAST_LANE=(\S+) selected=(\d+)\/(\d+) \((.*)\)(?: K=.*)?$/
const BATCHES_RE = /\bbatches:(\d+)\b/
const SETTLED_RE = /^\[sharded-gate\] (PASS|FAIL)\b/
const PARALLELISM_RE = /^parallelism: cpus=(\d+) .*\bfast_jobs=(\d+) /
const WALL_RE = /^worker-gate: (?:PASS|FAIL) \((\d+)s\)\s*$/
const ROLE_RE = /^worker-gate shard: \d+\/\d+ role=(\S+)/
/** run-fast-tests.mjs `formatTestSlotStats`: one line per run that spawned a child; the count is the pool's ceiling. */
const TEST_SLOTS_RE =
  /^test-slots: \d+\/\d+ child spawn\(s\) waited for a host slot \(.*?; (\d+) slot\(s\) in /
const FAST_SUMMARY_RE = /^Fast-test summary[^(]*\(([\d.]+)s/
const POOL_TIMING_PREFIX = 'GATE_POOL_TIMING '
const POOL_BUCKETS = [
  'wallMs',
  'busyWorkerMs',
  'idleWorkerMs',
  'waitBatchMs',
  'drainMs',
  'settleMs',
  'blockedMs',
] as const
type PoolBucket = (typeof POOL_BUCKETS)[number]
const SECTION_RE = /^\[sharded-gate\] shard \S+: head=\d+ batches=\S+/
const DELIVER_RE = /^\[sharded-gate\] shard \S+: head=\d+ batches=\S+ deliver_ms=(\S+)$/
const DELIVERY_RE = /^\d+:(\d+)$/
/** The gate's stderr can split a stdout timings record as it copies fast phase logs (fleet-cpu-profile.mts too). */
const LATE_LOG_SPLIT_RE = /cat: [^\n]+\/fast-late\.log: No such file or directory$/

interface Landing {
  readonly sha: string
  readonly total: number
  readonly phases: ReadonlyMap<string, number>
  /** Branches the landed batch held (`branches=`); null = a line from before the field. */
  readonly branches: number | null
}
/** One landed ticket's enqueue-to-land split (seconds). */
interface TicketTiming {
  readonly waitSec: number
  readonly claimToLandSec: number
  readonly e2lSec: number
}
interface QueueStats {
  readonly file: string
  readonly timings: readonly TicketTiming[]
  readonly arrivals: number
  readonly landed: number
  readonly excluded: number
  readonly first: ReturnType<typeof firstEnqueueToLand>
}
interface Shard {
  readonly name: string
  /** `role=` of the worker-gate shard banner (checks / lead / tests); null = log older than the banner. */
  readonly role: string | null
  readonly cpus: number
  readonly jobs: number
  /** Host test-slot pool size and where it came from (the runner's own line, else its sizing of `cpus`). */
  readonly slots: number
  readonly slotSource: 'test-slots' | 'cpus'
  readonly wallSec: number
  readonly fastSec: number
  readonly fileMs: ReadonlyMap<string, number>
  readonly cpuMs: number
  /** Summed GATE_POOL_TIMING buckets; null = no streamed pool run reported one (older log). */
  readonly pool: ReadonlyMap<PoolBucket, number> | null
}
interface GateStat {
  readonly log: string
  readonly startedMs: number
  readonly shards: number
  readonly slowestShardSec: number
  readonly slowestFastSec: number
  readonly cpuFloorSec: number
  readonly longestFile: string
  readonly longestFileSec: number
  readonly idealSec: number
  readonly batches: number
  readonly waste: number
  /** Σ min(fast_jobs, host slots) over the shards that ran >= 1 test file: the ideal's concurrency. */
  readonly testJobs: number
  readonly perShard: readonly {
    readonly name: string
    readonly role: string | null
    readonly files: number
    readonly jobs: number
    readonly slots: number
    readonly slotSource: 'test-slots' | 'cpus'
    readonly wallSec: number
  }[]
}
interface IdleSamples {
  readonly shards: ReadonlyMap<PoolBucket, number>[]
  untimedShards: number
  readonly deliverMs: number[]
  undeliveredSections: number
}
type ShardParse =
  | { readonly ok: true; readonly shard: Shard; readonly notes: readonly string[] }
  | { readonly ok: false; readonly problem: string }

const round = (n: number, d = 1) => Number(n.toFixed(d))

function quantile(xs: readonly number[], q: number) {
  const s = [...xs].sort((a, b) => a - b)
  return round(s[Math.min(s.length - 1, Math.floor(s.length * q))])
}

function lines(text: string) {
  return text.split('\n').map(l => l.replace(/\r$/, ''))
}

function parseKv(field: string): Map<string, number> | null {
  const out = new Map<string, number>()
  for (const kv of field.split(',')) {
    const i = kv.indexOf(':')
    const n = Number(kv.slice(i + 1))
    if (i <= 0 || !Number.isFinite(n)) return null
    out.set(kv.slice(0, i), (out.get(kv.slice(0, i)) ?? 0) + n)
  }
  return out
}

/** Every LANDING_TIMING line of the standing log; any malformed one is a truncation problem. */
function parseLandings(text: string, problems: string[]): Landing[] {
  const out: Landing[] = []
  if (text.length && !text.endsWith('\n'))
    problems.push(`${STANDING_LOG}: last line has no newline (truncated write)`)
  for (const [i, line] of lines(text).entries()) {
    if (!line.startsWith('LANDING_TIMING ')) continue
    const m = LANDING_RE.exec(line)
    const phases = m ? parseKv(m[3]) : null
    const total = m ? Number(m[2]) : Number.NaN
    if (!m || !phases || !Number.isFinite(total)) {
      problems.push(`${STANDING_LOG}:${i + 1}: unparseable LANDING_TIMING line`)
      continue
    }
    const sum = [...phases.values()].reduce((a, b) => a + b, 0)
    // Each phase is printed at 0.1s: the partition may drift by half a unit per phase, never more.
    if (Math.abs(sum - total) > 0.05 * phases.size + 0.05) {
      problems.push(
        `${STANDING_LOG}:${i + 1}: phases sum ${round(sum)}s != total ${total}s (partial partition)`,
      )
      continue
    }
    const branches = BRANCHES_RE.exec(line)?.[1]
    out.push({
      sha: m[1],
      total,
      phases,
      branches: branches ? branches.split(',').filter(Boolean).length : null,
    })
  }
  return out
}

function parseJsonMap(json: string): Map<string, number> | null {
  try {
    const obj: unknown = JSON.parse(json)
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null
    const out = new Map<string, number>()
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v !== 'number' || !Number.isFinite(v)) return null
      out.set(k, v)
    }
    return out
  } catch (err) {
    void err // the caller reports the line as truncated
    return null
  }
}

/** One GATE_POOL_TIMING json: every bucket a finite number, else null (truncated). */
function parsePoolTiming(json: string): Map<PoolBucket, number> | null {
  let obj: unknown
  try {
    obj = JSON.parse(json)
  } catch (err) {
    void err // the caller reports the line as truncated
    return null
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null
  const rec = obj as Record<string, unknown>
  const out = new Map<PoolBucket, number>()
  for (const b of POOL_BUCKETS) {
    const v = rec[b]
    if (typeof v !== 'number' || !Number.isFinite(v)) return null
    out.set(b, v)
  }
  return out
}

function parseShard(path: string, name: string): ShardParse {
  let cpus = 0
  let jobs = 0
  let role: string | null = null
  let loggedSlots = 0
  let wallSec: number | null = null
  let fastSec = 0
  let summary = false
  let fileLines = 0
  let cpuLines = 0
  let cpuMs = 0
  const fileMs = new Map<string, number>()
  const notes: string[] = []
  let pool: Map<PoolBucket, number> | null = null
  const all = lines(readFileSync(path, 'utf8'))
  for (const [i, line] of all.entries()) {
    if (line.startsWith(POOL_TIMING_PREFIX)) {
      const t = parsePoolTiming(line.slice(POOL_TIMING_PREFIX.length))
      if (!t)
        return { ok: false, problem: `${name}: unparseable GATE_POOL_TIMING line (truncated)` }
      const acc: Map<PoolBucket, number> = pool ?? new Map()
      for (const [b, v] of t) acc.set(b, (acc.get(b) ?? 0) + v)
      pool = acc
    }
    const r = ROLE_RE.exec(line)
    if (r) role = r[1]
    const ts = TEST_SLOTS_RE.exec(line)
    if (ts) loggedSlots = Math.max(loggedSlots, Number(ts[1]))
    const par = PARALLELISM_RE.exec(line)
    if (par) [cpus, jobs] = [Number(par[1]), Number(par[2])]
    const wall = WALL_RE.exec(line)
    if (wall) wallSec = Number(wall[1])
    const fast = FAST_SUMMARY_RE.exec(line)
    if (fast) fastSec += Number(fast[1])
    if (line.startsWith('== phase summary')) summary = true
    for (const [prefix, isCpu] of [
      ['GATE_FILE_MS ', false],
      ['GATE_FILE_CPU_MS ', true],
    ] as const) {
      if (!line.startsWith(prefix)) continue
      const json = line.slice(prefix.length)
      const split = LATE_LOG_SPLIT_RE.exec(json)
      const map = parseJsonMap(split ? json.slice(0, split.index) + (all[i + 1] ?? '') : json)
      if (map && split)
        notes.push(`${name}: rejoined ${prefix.trim()} split by the fast-late.log diagnostic`)
      if (!map)
        return { ok: false, problem: `${name}: unparseable ${prefix.trim()} line (truncated)` }
      if (isCpu) {
        cpuLines++
        for (const v of map.values()) cpuMs += v
      } else {
        fileLines++
        for (const [k, v] of map) fileMs.set(k, (fileMs.get(k) ?? 0) + v)
      }
    }
  }
  const missing = [
    cpus > 0 && jobs > 0 ? '' : 'parallelism: cpus=/fast_jobs=',
    // The banner-attested check shard runs no fast suite, so it never prints the per-file timing lines.
    fileLines || role === 'checks' ? '' : 'GATE_FILE_MS',
    cpuLines || role === 'checks' ? '' : 'GATE_FILE_CPU_MS',
    summary ? '' : '== phase summary',
    wallSec === null ? 'worker-gate: PASS|FAIL (Ns)' : '',
  ].filter(Boolean)
  if (missing.length || wallSec === null)
    return { ok: false, problem: `${name}: missing ${missing.join(', ')}` }
  // No test-slots line (nothing spawned, or an older log where no spawn waited): the runner's own pool sizing of this shard's cores.
  const slots = loggedSlots || hostTestSlotCount({ nproc: cpus })
  const slotSource = loggedSlots ? 'test-slots' : 'cpus'
  const shard = {
    name,
    role,
    cpus,
    jobs,
    slots,
    slotSource,
    wallSec,
    fastSec,
    fileMs,
    cpuMs,
    pool,
  } as const
  return { ok: true, shard, notes }
}

function gateStat(
  log: string,
  startedMs: number,
  batches: number,
  shards: readonly Shard[],
): GateStat {
  const cpus = shards.reduce((s, x) => s + x.cpus, 0)
  // A check shard (0 test files) adds no test concurrency; a test shard's pool is metered by the host slots.
  const jobs = shards.reduce((s, x) => s + (x.fileMs.size ? Math.min(x.jobs, x.slots) : 0), 0)
  const cpuSec = shards.reduce((s, x) => s + x.cpuMs, 0) / 1000
  let workMs = 0
  let longestFile = ''
  let longestMs = 0
  for (const sh of shards) {
    for (const [file, ms] of sh.fileMs) {
      workMs += ms
      if (ms > longestMs) [longestFile, longestMs] = [file, ms]
    }
  }
  const slowest = Math.max(...shards.map(s => s.wallSec))
  const ideal = Math.max(jobs ? workMs / 1000 / jobs : 0, longestMs / 1000)
  return {
    log,
    startedMs,
    shards: shards.length,
    slowestShardSec: slowest,
    slowestFastSec: round(Math.max(...shards.map(s => s.fastSec))),
    cpuFloorSec: round(cpuSec / cpus),
    longestFile,
    longestFileSec: round(longestMs / 1000),
    idealSec: round(ideal),
    batches,
    waste: ideal > 0 ? round(slowest / ideal, 2) : 0,
    testJobs: jobs,
    perShard: shards.map(s => ({
      name: s.name,
      role: s.role,
      files: s.fileMs.size,
      jobs: s.jobs,
      slots: s.slots,
      slotSource: s.slotSource,
      wallSec: s.wallSec,
    })),
  }
}

/** The first clause label of a selection reason (`touches code/config path: x; graph selector: y` -> 2 labels). */
function reasonLabels(reason: string): string[] {
  return reason
    .split('; ')
    .map(c => (c.includes(': ') ? c.slice(0, c.indexOf(': ')) : c).trim())
    .filter(Boolean)
}

const isoMs = (v: unknown) => (typeof v === 'string' ? Date.parse(v) : Number.NaN)

/** Tickets of the queue file: arrivals and landings in [cutoff, now], landed tickets' e2l split; null = problem. */
function queueStats(file: string, cutoff: number, nowMs: number, problems: string[]) {
  if (!existsSync(file)) {
    problems.push(`missing input: ${file}`)
    return null
  }
  let data: unknown
  try {
    data = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    problems.push(`${file}: unparseable queue JSON (${(err as Error).message})`)
    return null
  }
  const entries = (data as { entries?: unknown } | null)?.entries
  if (!Array.isArray(entries)) {
    problems.push(`${file}: no entries array (unexpected queue schema)`)
    return null
  }
  const inWindow = (ms: number) => ms >= cutoff && ms <= nowMs
  const timings: TicketTiming[] = []
  let [arrivals, landed, excluded] = [0, 0, 0]
  for (const raw of entries) {
    const e = (raw ?? {}) as Record<string, unknown>
    const enq = isoMs(e.enqueuedAt)
    if (inWindow(enq)) arrivals++
    if (e.state !== 'landed') continue
    const land = isoMs(e.updatedAt)
    if (!Number.isFinite(land)) {
      excluded++ // a landing with no settle time cannot be placed in any window
      continue
    }
    if (!inWindow(land)) continue
    landed++
    const claim = isoMs(e.claimedAt)
    if (!Number.isFinite(enq) || !Number.isFinite(claim) || claim < enq || land < claim) {
      excluded++
      continue
    }
    timings.push({
      waitSec: (claim - enq) / 1000,
      claimToLandSec: (land - claim) / 1000,
      e2lSec: (land - enq) / 1000,
    })
  }
  const first = firstEnqueueToLand(entries, cutoff, nowMs)
  return { file, timings, arrivals, landed, excluded, first } satisfies QueueStats
}

function analyse(logDir: string, windowMin: number, nowMs: number) {
  const problems: string[] = []
  const notes: string[] = []
  const standingPath = join(logDir, STANDING_LOG)
  if (!existsSync(standingPath)) {
    return {
      problems: [`missing input: ${standingPath}`],
      notes,
      landings: [],
      gates: [],
      lanes: [],
      counts: null,
      idle: { shards: [], untimedShards: 0, deliverMs: [], undeliveredSections: 0 },
    }
  }
  const allLandings = parseLandings(readFileSync(standingPath, 'utf8'), problems)
  const cutoff = nowMs - windowMin * 60_000
  const names = readdirSync(logDir)
  const stamped = names
    .map(n => ({ n, ms: Number(STAMPED_LOG_RE.exec(n)?.[1] ?? Number.NaN) }))
    .filter(x => Number.isFinite(x.ms) && x.ms >= cutoff && x.ms <= nowMs)
    .sort((a, b) => b.ms - a.ms)
  const windowShas = new Set<string>()
  const lanes: { readonly lane: string; readonly reason: string }[] = []
  const gates: GateStat[] = []
  const counts = { gateLogs: 0, inFlight: 0, failed: 0, unsharded: 0 }
  const idle: IdleSamples = { shards: [], untimedShards: 0, deliverMs: [], undeliveredSections: 0 }
  for (const { n, ms } of stamped) {
    let lane: RegExpExecArray | null = null
    let batches = 0
    let settled: string | null = null
    const deliver: (readonly string[] | null)[] = []
    for (const line of lines(readFileSync(join(logDir, n), 'utf8'))) {
      if (SECTION_RE.test(line)) {
        const d = DELIVER_RE.exec(line)
        deliver.push(d ? (d[1] === '-' ? [] : d[1].split(',')) : null)
      }
      const l = LANDING_RE.exec(line)
      if (l) windowShas.add(l[1])
      const sel = LANE_RE.exec(line)
      if (sel) [lane, batches] = [sel, Number(BATCHES_RE.exec(line)?.[1] ?? 0)]
      settled ??= SETTLED_RE.exec(line)?.[1] ?? null
    }
    if (n.startsWith('merge-batch-landing-')) continue
    counts.gateLogs++
    if (!lane) {
      counts.unsharded++
      continue
    }
    lanes.push({ lane: lane[1], reason: lane[4] })
    if (!settled) counts.inFlight++
    else if (settled === 'FAIL') counts.failed++
    if (settled !== 'PASS' || lane[1] !== 'full') continue
    const shardNames = names.filter(s => s.startsWith(`${n}.shard-`)).sort()
    if (!shardNames.length) {
      problems.push(`${n}: settled PASS sharded gate has no .shard-* logs`)
      continue
    }
    const parsed = shardNames.map(s => parseShard(join(logDir, s), s))
    const bad = parsed.flatMap(p => (p.ok ? [] : [p.problem]))
    notes.push(...parsed.flatMap(p => (p.ok ? p.notes : [])))
    if (bad.length) {
      problems.push(...bad)
      continue
    }
    const shards = parsed.flatMap(p => (p.ok ? [p.shard] : []))
    gates.push(gateStat(n, ms, batches, shards))
    for (const sh of shards) {
      if (sh.pool) idle.shards.push(sh.pool)
      else idle.untimedShards++
    }
    for (const d of deliver) {
      if (d === null) idle.undeliveredSections++
      for (const pair of d ?? []) {
        const m = DELIVERY_RE.exec(pair)
        if (m) idle.deliverMs.push(Number(m[1]))
        else problems.push(`${n}: malformed deliver_ms entry ${JSON.stringify(pair)}`)
      }
    }
  }
  const landings = allLandings.filter(l => windowShas.has(l.sha))
  return { problems, notes, landings, gates, lanes, counts, idle }
}

/** p50 / p90 per GATE_POOL_TIMING bucket over the timed shards (seconds), idle share, and deliver_ms (ms). */
function idleBreakdown(s: IdleSamples) {
  const pct = (xs: readonly number[], f: (x: number) => number) =>
    xs.length ? { p50: f(quantile(xs, 0.5)), p90: f(quantile(xs, 0.9)) } : null
  const sec = (x: number) => round(x / 1000)
  const buckets = s.shards.length
    ? POOL_BUCKETS.map(bucket => ({
        bucket,
        p50: sec(
          quantile(
            s.shards.map(m => m.get(bucket) ?? 0),
            0.5,
          ),
        ),
        p90: sec(
          quantile(
            s.shards.map(m => m.get(bucket) ?? 0),
            0.9,
          ),
        ),
      }))
    : []
  const shares = s.shards.map(m => {
    const slotMs = (m.get('busyWorkerMs') ?? 0) + (m.get('idleWorkerMs') ?? 0)
    return slotMs > 0 ? ((m.get('idleWorkerMs') ?? 0) / slotMs) * 100 : 0
  })
  return {
    timedShards: s.shards.length,
    untimedShards: s.untimedShards,
    buckets,
    idleSharePct: pct(shares, x => x),
    deliveries: s.deliverMs.length,
    deliverMs: pct(s.deliverMs, x => x),
    untimedSections: s.undeliveredSections,
  }
}

/** LANDING_TIMING phases (claim onward, per landing) plus `queue_wait` (per landed ticket, before its claim). */
function phaseTable(landings: readonly Landing[], waits: readonly number[]) {
  const per = new Map<string, number[]>()
  for (const l of landings)
    for (const [k, v] of l.phases) (per.get(k) ?? per.set(k, []).get(k)!).push(v)
  if (waits.length) per.set(QUEUE_WAIT_PHASE, [...(per.get(QUEUE_WAIT_PHASE) ?? []), ...waits])
  const grand = [...per.values()].flat().reduce((a, b) => a + b, 0)
  return [...per.entries()]
    .map(([phase, xs]) => {
      const sum = xs.reduce((a, b) => a + b, 0)
      return {
        phase,
        n: xs.length,
        p50: quantile(xs, 0.5),
        p90: quantile(xs, 0.9),
        mean: round(sum / xs.length),
        share: grand > 0 ? round((sum / grand) * 100) : 0,
      }
    })
    .sort((a, b) => b.share - a.share || a.phase.localeCompare(b.phase))
}

/** e2l / queue_wait / claim_to_land p50 / p90 (s), per-hour rates, and the SLO targets; null p = no sample. */
function enqueueToLand(q: QueueStats | null, windowMin: number) {
  const ts = q?.timings ?? []
  const pq = (f: (t: TicketTiming) => number) =>
    ts.length ? { p50: quantile(ts.map(f), 0.5), p90: quantile(ts.map(f), 0.9) } : null
  const perHour = (n: number) => round(n / (windowMin / 60), 2)
  return {
    file: q?.file ?? null,
    tickets: ts.length,
    excluded: q?.excluded ?? 0,
    sloSec: { p50: E2L_MEDIAN_TARGET_MS / 1000, p90: E2L_SLOWEST_10PCT_TARGET_MS / 1000 },
    e2l: pq(t => t.e2lSec),
    queueWait: pq(t => t.waitSec),
    claimToLand: pq(t => t.claimToLandSec),
    arrivals: q?.arrivals ?? 0,
    landed: q?.landed ?? 0,
    arrivalsPerHour: perHour(q?.arrivals ?? 0),
    landedPerHour: perHour(q?.landed ?? 0),
  }
}

/** Branches per landed batch (LANDING_TIMING `branches=`); landings from before the field are counted apart. */
function batchSizes(landings: readonly Landing[]) {
  const sizes = new Map<number, number>()
  for (const l of landings)
    if (l.branches !== null) sizes.set(l.branches, (sizes.get(l.branches) ?? 0) + 1)
  const recorded = [...sizes.values()].reduce((a, b) => a + b, 0)
  return {
    sizes: [...sizes.entries()]
      .sort((x, y) => x[0] - y[0])
      .map(([branches, n]) => ({ branches, n })),
    unrecorded: landings.length - recorded,
    soloSharePct: recorded ? round(((sizes.get(1) ?? 0) / recorded) * 100) : null,
  }
}

const na = (v: number | null | undefined, unit = '') =>
  v === null || v === undefined ? 'na' : `${v}${unit}`

function buildReport(logDir: string, queueFile: string, windowMin: number, nowMs: number) {
  const a = analyse(logDir, windowMin, nowMs)
  const queueProblems: string[] = []
  const q = queueStats(queueFile, nowMs - windowMin * 60_000, nowMs, queueProblems)
  const e2l = enqueueToLand(q, windowMin)
  const batches = batchSizes(a.landings)
  const phases = phaseTable(
    a.landings,
    (q?.timings ?? []).map(t => round(t.waitSec)),
  )
  const fullLanes = a.lanes.filter(l => l.lane === 'full')
  const reasons = new Map<string, number>()
  for (const l of fullLanes)
    for (const r of new Set(reasonLabels(l.reason))) reasons.set(r, (reasons.get(r) ?? 0) + 1)
  const problems = [...a.problems, ...queueProblems]
  if (!a.landings.length) problems.push(`no LANDING_TIMING landing in the last ${windowMin} min`)
  if (!a.gates.length)
    problems.push(`no settled PASS full-suite sharded gate in the last ${windowMin} min`)
  const ok = problems.length === 0
  const top = phases[0]
  const verdict = ok
    ? `CRITPATH gate_p90=${quantile(
        a.gates.map(g => g.slowestShardSec),
        0.9,
      )}s landing_p90=${quantile(
        a.landings.map(l => l.total),
        0.9,
      )}s top=${top.phase} share=${top.share}% full_share=${round(
        (fullLanes.length / a.lanes.length) * 100,
      )}% shard_waste=${quantile(
        a.gates.map(g => g.waste),
        0.5,
      )}x e2l_p50=${na(e2l.e2l?.p50, 's')} e2l_p90=${na(e2l.e2l?.p90, 's')} wait_p50=${na(
        e2l.queueWait?.p50,
        's',
      )} arrivals_h=${e2l.arrivalsPerHour} landed_h=${e2l.landedPerHour} solo_batch_share=${na(
        batches.soloSharePct,
        '%',
      )} excluded=${e2l.excluded}`
    : null
  return {
    logDir,
    windowMin,
    ok,
    problems,
    notes: a.notes,
    idle: idleBreakdown(a.idle),
    landings: a.landings.length,
    phases,
    enqueueToLand: e2l,
    firstEnqueueToLand: q?.first ?? null,
    batches,
    gates: a.gates,
    gateCounts: a.counts,
    lanes: { total: a.lanes.length, full: fullLanes.length },
    fullReasons: [...reasons.entries()]
      .sort((x, y) => y[1] - x[1])
      .map(([reason, n]) => ({ reason, n })),
    verdict,
  }
}

function render(r: ReturnType<typeof buildReport>) {
  const out = [`merge-train critical path over the last ${r.windowMin} min (${r.logDir})`, '']
  out.push(`Landing phases over ${r.landings} landing(s):`)
  for (const p of r.phases) {
    out.push(
      `  ${p.phase.padEnd(16)} n=${p.n} p50=${p.p50}s p90=${p.p90}s mean=${p.mean}s share=${p.share}%`,
    )
  }
  const e = r.enqueueToLand
  const slo = (p: { p50: number; p90: number } | null) =>
    p ? (p.p50 <= e.sloSec.p50 && p.p90 <= e.sloSec.p90 ? 'met' : 'MISSED') : 'na'
  const pp = (p: { p50: number; p90: number } | null) => (p ? `p50=${p.p50}s p90=${p.p90}s` : 'na')
  out.push(
    '',
    `Enqueue-to-land over ${e.tickets} landed ticket(s) (${e.excluded} excluded: no enqueuedAt / claimedAt / landed ` +
      `time, or out of order; ${e.file ?? 'no queue'}):`,
    `  ${'e2l'.padEnd(16)} ${pp(e.e2l)} (SLO p50<=${e.sloSec.p50}s p90<=${e.sloSec.p90}s: ${slo(e.e2l)})`,
    `  ${QUEUE_WAIT_PHASE.padEnd(16)} ${pp(e.queueWait)}`,
    `  ${'claim_to_land'.padEnd(16)} ${pp(e.claimToLand)}`,
    `  arrivals=${e.arrivals} (${e.arrivalsPerHour}/h) landed=${e.landed} (${e.landedPerHour}/h)`,
  )
  if (r.firstEnqueueToLand) out.push('', ...firstE2lLines(r.firstEnqueueToLand))
  const b = r.batches
  out.push(
    '',
    `Batch size (branches per landed batch): ${b.sizes.map(x => `${x.branches}:${x.n}`).join(' ') || 'none'}` +
      ` solo_share=${na(b.soloSharePct, '%')} (${b.unrecorded} landing(s) without branches=)`,
  )
  out.push('', `Full-suite gate shards (${r.gates.length} settled PASS gate(s), newest first):`)
  for (const g of r.gates) {
    out.push(
      `  ${g.log}: shards=${g.shards} slowest=${g.slowestShardSec}s fast=${g.slowestFastSec}s cpu_floor=${g.cpuFloorSec}s ` +
        `longest=${g.longestFile} (${g.longestFileSec}s) ideal=${g.idealSec}s test_jobs=${g.testJobs} ` +
        `batches=${g.batches} waste=${g.waste}x`,
    )
    for (const s of g.perShard)
      out.push(
        `    ${s.name}: role=${s.role ?? 'na'} files=${s.files} fast_jobs=${s.jobs} ` +
          `host_slots=${s.slots} (${s.slotSource}) wall=${s.wallSec}s`,
      )
  }
  const c = r.gateCounts
  if (c) {
    out.push(
      `  gate logs=${c.gateLogs} in_flight=${c.inFlight} failed=${c.failed} unsharded=${c.unsharded} (not analysed)`,
    )
  }
  const i = r.idle
  out.push(
    '',
    `Shard idle breakdown (${i.timedShards} shard(s) with GATE_POOL_TIMING, ${i.untimedShards} without):`,
  )
  for (const b of i.buckets) out.push(`  ${b.bucket.padEnd(16)} p50=${b.p50}s p90=${b.p90}s`)
  if (i.idleSharePct)
    out.push(`  ${'idle_share'.padEnd(16)} p50=${i.idleSharePct.p50}% p90=${i.idleSharePct.p90}%`)
  out.push(
    `  ${'deliverMs'.padEnd(16)} n=${i.deliveries}` +
      (i.deliverMs ? ` p50=${i.deliverMs.p50}ms p90=${i.deliverMs.p90}ms` : '') +
      ` (${i.untimedSections} shard section(s) without deliver_ms)`,
  )
  const share = r.lanes.total ? round((r.lanes.full / r.lanes.total) * 100) : 0
  out.push('', `Full-suite share: ${r.lanes.full}/${r.lanes.total} sharded gate(s) (${share}%)`)
  for (const x of r.fullReasons) out.push(`  ${String(x.n).padStart(4)}  ${x.reason}`)
  out.push('')
  for (const n of r.notes) out.push(`note: ${n}`)
  for (const p of r.problems) out.push(`CRITPATH_INCOMPLETE: ${p}`)
  if (r.verdict) out.push(r.verdict)
  return `${out.join('\n')}\n`
}

function cli(argv: readonly string[]) {
  const val = (flag: string) => {
    const i = argv.indexOf(flag)
    return i >= 0 ? argv[i + 1] : undefined
  }
  const windowMin = Number(val('--window-min') ?? 120)
  if (!Number.isFinite(windowMin) || windowMin <= 0) {
    process.stderr.write('merge-train-critpath: --window-min must be a positive number\n')
    return 2
  }
  const stateDir = resolve(val('--state-dir') ?? resolveKovoStatePath('gate'))
  // An explicit --state-dir replaces both resolvers (kovo-state-dir.mts): its queue lives beside its merge-logs.
  const queueDir = val('--state-dir') ? stateDir : resolveMergeTrainQueueDir()
  const r = buildReport(
    join(stateDir, 'merge-logs'),
    join(queueDir, QUEUE_FILE),
    windowMin,
    Date.now(),
  )
  process.stdout.write(argv.includes('--json') ? `${JSON.stringify(r)}\n` : render(r))
  return r.ok ? 0 : 2
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = cli(process.argv.slice(2))
}
