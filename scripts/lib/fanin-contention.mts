/**
 * Fan-in contention & queue-wait bottleneck analyzers (BOTTLENECK-UNLOCK-SYSTEM a + b), `$0`, local-only.
 *
 *   analyzeTestFanIn(repoRoot, threshold)   static edges from `tests/*.test.ts` into `src/**` (import / export-from /
 *                                           dynamic import specifiers, plus repo-relative `src/...` path literals a
 *                                           census test pins). A test whose fan-in >= threshold is a shared census
 *                                           test: it must never be an exclusive pre-dispatch lease.
 *   summarizeQueueWaitBottlenecks(events)   pure fold over queue-wait episodes, cluster load and gate shard timings:
 *     BOTTLENECK_CHOKEPOINT  one contested path blocks >= 2 jobs for > 10m, or holds > 20% of the QUEUE_WAIT minutes
 *     IDLE_WITH_QUEUED_WORK  > 50% of cluster cores idle while >= 1 job is parked in QUEUE_WAIT or >= 1 coord-backlog
 *                            item is open (cluster capacity: declared, else the scheduler probe journal)
 *     SLOWEST_SHARD_SKEW     a merge gate's slowest shard exceeds 3x its median shard
 *   parseDispatchQueueLog / parseGateShardTimings   readers of the real producer lines
 *     (kovo-dispatch-lease-queue.mts `QUEUE_WAIT`/`QUEUE_READY`/`QUEUE_WAIT_TIMEOUT`, gate-timing-report.mts
 *     `GATE_TIMING ... shards=<ms,...>`).
 *   readRadarLogEvents(...)                 recent dispatch logs + merge logs (mtime inside the lookback window);
 *                                           an absent log dir is an empty source, never an error.
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'

/** A path that blocks queued jobs this long in total (with >= 2 jobs) is a chokepoint. */
export const CHOKEPOINT_WAIT_MS = 10 * 60_000
/** A path holding more than this share of all QUEUE_WAIT minutes is a chokepoint. */
export const CHOKEPOINT_SHARE_RATIO = 0.2
/** Idle-core share above which queued work signals a placement/serialization bottleneck. */
export const IDLE_CORE_RATIO = 0.5
/** Slowest-shard / median-shard ratio above which a merge gate is skewed. */
export const SHARD_SKEW_RATIO = 3
/** Lookback window for dispatch and merge logs (by file mtime). */
export const RADAR_WINDOW_MS = 6 * 60 * 60_000

export interface TestFanIn {
  test: string
  fanIn: number
  srcFiles: string[]
}
export interface FanInReport {
  threshold: number
  scanned: number
  highFanIn: TestFanIn[]
}

/** Static specifiers: `from '<x>'`, `import('<x>')`, side-effect `import '<x>'`. */
const SPECIFIER_RE = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)(['"])([^'"\n]+)\1/g
/** Repo-relative source path literals (`'src/x.ts'`, `'src/x.ts::fn'`): the edges census tests pin without importing. */
const SRC_LITERAL_RE = /['"`](src\/[A-Za-z0-9_./-]+\.(?:ts|mts|tsx|mjs|js))(?=['"`]|::)/g
const SOURCE_EXT_RE = /\.(?:ts|mts|tsx|mjs|js)$/

const toPosix = (p: string): string => p.split(sep).join('/')

function resolveSpecifier(repoRoot: string, testAbs: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null
  const abs = resolve(dirname(testAbs), spec)
  const candidates = SOURCE_EXT_RE.test(abs)
    ? [abs, abs.replace(/\.js$/, '.ts'), abs.replace(/\.mjs$/, '.mts')]
    : [`${abs}.ts`, `${abs}.mts`, join(abs, 'index.ts')]
  const hit = candidates.find(c => existsSync(c))
  return hit ? toPosix(relative(repoRoot, hit)) : null
}

/** Distinct `src/**` files each top-level `tests/*.test.ts` reaches by one static edge; sorted by fan-in desc. */
export function analyzeTestFanIn(repoRoot: string, threshold = 15): FanInReport {
  const root = resolve(repoRoot)
  const testsDir = join(root, 'tests')
  const tests = existsSync(testsDir)
    ? readdirSync(testsDir)
        .filter(n => n.endsWith('.test.ts'))
        .sort()
    : []
  const highFanIn: TestFanIn[] = []
  for (const name of tests) {
    const abs = join(testsDir, name)
    const text = readFileSync(abs, 'utf8')
    const src = new Set<string>()
    for (const m of text.matchAll(SPECIFIER_RE)) {
      const rel = resolveSpecifier(root, abs, m[2])
      if (rel?.startsWith('src/')) src.add(rel)
    }
    for (const m of text.matchAll(SRC_LITERAL_RE)) if (existsSync(join(root, m[1]))) src.add(m[1])
    if (src.size >= threshold)
      highFanIn.push({ test: `tests/${name}`, fanIn: src.size, srcFiles: [...src].sort() })
  }
  highFanIn.sort((a, b) => b.fanIn - a.fanIn || a.test.localeCompare(b.test))
  return { threshold, scanned: tests.length, highFanIn }
}

/** One queue-wait episode of one dispatch job; `contested` = lease files / `branch:<b>` / claim tokens it waited on. */
export interface QueueWaitEpisode {
  kind: 'queue_wait'
  job: string
  contested: string[]
  waitedMs: number
  open: boolean
}
/** Where cluster capacity came from: operator-declared, or summed from the scheduler's probe journal. */
export type ClusterCapacitySource = 'declared' | 'probed'
/** Cluster core load; `totalCores: null` = capacity unknown (the idle check reports `unknown_capacity`). */
export type ClusterLoadEvent =
  | { kind: 'cluster_load'; totalCores: number; source: ClusterCapacitySource; busyCores: number }
  | { kind: 'cluster_load'; totalCores: null; busyCores: number }
/** Work waiting for a core outside QUEUE_WAIT: open (unclaimed) coord-backlog items. */
export interface QueuedWorkEvent {
  kind: 'queued_work'
  openBacklog: number
}
export interface GateShardEvent {
  kind: 'gate_shards'
  gate: string
  shardsMs: number[]
}
export type RadarEvent = QueueWaitEpisode | ClusterLoadEvent | QueuedWorkEvent | GateShardEvent

export type RadarAlert =
  | {
      code: 'BOTTLENECK_CHOKEPOINT'
      path: string
      jobs: number
      waitMs: number
      share: number
      message: string
    }
  | {
      code: 'IDLE_WITH_QUEUED_WORK'
      idleRatio: number
      idleCores: number
      queuedJobs: number
      openBacklog: number
      message: string
    }
  | {
      code: 'SLOWEST_SHARD_SKEW'
      gate: string
      slowestMs: number
      medianMs: number
      ratio: number
      message: string
    }

export interface ContestedPath {
  path: string
  jobs: number
  waitMs: number
  share: number
}
export type IdleStatus =
  | { status: 'unknown_capacity'; busyCores: number }
  | {
      status: 'measured'
      source: ClusterCapacitySource
      totalCores: number
      busyCores: number
      idleCores: number
      idleRatio: number
      idlePct: number
    }
  | { status: 'no_load_event' }
export interface BottleneckSummary {
  alerts: RadarAlert[]
  waits: { episodes: number; open: number; totalWaitMs: number }
  contested: ContestedPath[]
  idle: IdleStatus
  gates: number
}

const minutes = (ms: number): string => `${(ms / 60_000).toFixed(1)}m`
const median = (xs: readonly number[]): number => {
  const s = [...xs].sort((a, b) => a - b)
  const mid = Math.floor(s.length / 2)
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2
}

/** Pure fold: aggregate QUEUE_WAIT time by contested path and raise the three bottleneck alerts. */
export function summarizeQueueWaitBottlenecks(events: readonly RadarEvent[]): BottleneckSummary {
  const alerts: RadarAlert[] = []
  const waits = events.filter((e): e is QueueWaitEpisode => e.kind === 'queue_wait')
  const totalWaitMs = waits.reduce((s, w) => s + w.waitedMs, 0)
  const byPath = new Map<string, { jobs: Set<string>; waitMs: number }>()
  for (const w of waits) {
    for (const path of new Set(w.contested)) {
      const acc = byPath.get(path) ?? { jobs: new Set<string>(), waitMs: 0 }
      acc.jobs.add(w.job)
      acc.waitMs += w.waitedMs
      byPath.set(path, acc)
    }
  }
  const contested = [...byPath.entries()]
    .map(([path, a]) => ({
      path,
      jobs: a.jobs.size,
      waitMs: a.waitMs,
      share: totalWaitMs > 0 ? a.waitMs / totalWaitMs : 0,
    }))
    .sort((a, b) => b.waitMs - a.waitMs || a.path.localeCompare(b.path))
  for (const c of contested) {
    const blocking = c.jobs >= 2 && c.waitMs > CHOKEPOINT_WAIT_MS
    if (!blocking && !(c.share > CHOKEPOINT_SHARE_RATIO)) continue
    alerts.push({
      code: 'BOTTLENECK_CHOKEPOINT',
      ...c,
      message:
        `${c.path} blocked ${c.jobs} job(s) for ${minutes(c.waitMs)} ` +
        `(${Math.round(c.share * 100)}% of QUEUE_WAIT): split the hub into leaf modules`,
    })
  }

  const openWaits = waits.filter(w => w.open)
  const queuedJobs = new Set(openWaits.map(w => w.job)).size
  const load = events.filter((e): e is ClusterLoadEvent => e.kind === 'cluster_load').at(-1)
  const openBacklog = events
    .filter((e): e is QueuedWorkEvent => e.kind === 'queued_work')
    .reduce((s, e) => s + e.openBacklog, 0)
  let idle: IdleStatus = { status: 'no_load_event' }
  if (load && (load.totalCores === null || load.totalCores <= 0))
    idle = { status: 'unknown_capacity', busyCores: load.busyCores }
  else if (load && load.totalCores !== null) {
    const { totalCores, busyCores, source } = load
    const idleCores = Math.max(0, totalCores - busyCores)
    const idleRatio = idleCores / totalCores
    const idlePct = Math.round(idleRatio * 100)
    idle = { status: 'measured', source, totalCores, busyCores, idleCores, idleRatio, idlePct }
    if (idleRatio > IDLE_CORE_RATIO && queuedJobs + openBacklog >= 1) {
      const waiting = [
        queuedJobs ? `${queuedJobs} job(s) sit in QUEUE_WAIT` : '',
        openBacklog ? `${openBacklog} coord-backlog item(s) are open` : '',
      ].filter(Boolean)
      alerts.push({
        code: 'IDLE_WITH_QUEUED_WORK',
        idleRatio,
        idleCores,
        queuedJobs,
        openBacklog,
        message:
          `${idlePct}% of ${totalCores} ${source} cores idle (${idleCores} free) while ${waiting.join(' and ')}: ` +
          'the wait is serialization or under-dispatch, not capacity',
      })
    }
  }

  const gates = events.filter((e): e is GateShardEvent => e.kind === 'gate_shards')
  for (const g of gates) {
    if (g.shardsMs.length < 2) continue
    const slowestMs = Math.max(...g.shardsMs)
    const medianMs = median(g.shardsMs)
    if (medianMs <= 0 || slowestMs <= SHARD_SKEW_RATIO * medianMs) continue
    const ratio = slowestMs / medianMs
    alerts.push({
      code: 'SLOWEST_SHARD_SKEW',
      gate: g.gate,
      slowestMs,
      medianMs,
      ratio,
      message:
        `${g.gate}: slowest shard ${minutes(slowestMs)} is ${ratio.toFixed(1)}x the median ` +
        `${minutes(medianMs)}: rebalance or evict the slow node`,
    })
  }
  return {
    alerts,
    waits: { episodes: waits.length, open: openWaits.length, totalWaitMs },
    contested,
    idle,
    gates: gates.length,
  }
}

const QUEUE_LINE_RE =
  /\[kovo-dispatch\] (QUEUE_WAIT_TIMEOUT|QUEUE_WAIT|QUEUE_READY)((?: id=\S+)?) (.*)$/
const WAITED_RE = /\bwaited_s=(\d+)/
const REASON_RE = /\breason=("(?:[^"\\]|\\.)*")/
const LEASE_TOKEN_RE = /^lease:[^(]+\(([^)]*)\)$/
const BRANCH_TOKEN_RE = /^(branch:[^(\s]+)/

/** Contested keys of one `reason=` string: lease files, `branch:<b>`, else the raw token. */
export function contestedFromReason(reason: string): string[] {
  const out = new Set<string>()
  for (const token of reason.split(' ').filter(Boolean)) {
    const lease = LEASE_TOKEN_RE.exec(token)
    if (lease) {
      for (const f of lease[1].split(',').filter(Boolean)) out.add(f)
      continue
    }
    out.add(BRANCH_TOKEN_RE.exec(token)?.[1] ?? token)
  }
  return [...out]
}

/**
 * Pair QUEUE_WAIT with its QUEUE_READY / QUEUE_WAIT_TIMEOUT (keyed by the ` id=<node>` label) into episodes. A wait
 * still open at end of log has waited since the log's last write (`lastWriteMs`): the dispatcher logs nothing while parked.
 */
export function parseDispatchQueueLog(
  text: string,
  { job, nowMs, lastWriteMs }: { job: string; nowMs: number; lastWriteMs: number },
): QueueWaitEpisode[] {
  const out: QueueWaitEpisode[] = []
  const open = new Map<string, string[]>()
  for (const line of text.split('\n')) {
    const m = QUEUE_LINE_RE.exec(line)
    if (!m) continue
    const [, kind, label, rest] = m
    if (kind === 'QUEUE_WAIT') {
      const raw = REASON_RE.exec(rest)?.[1]
      open.set(label, raw ? contestedFromReason(String(JSON.parse(raw))) : [])
      continue
    }
    const contested = open.get(label)
    if (!contested) continue // READY without a prior block: never parked
    open.delete(label)
    const waitedS = Number(WAITED_RE.exec(rest)?.[1] ?? 0)
    out.push({
      kind: 'queue_wait',
      job: `${job}${label}`,
      contested,
      waitedMs: waitedS * 1000,
      open: false,
    })
  }
  for (const [label, contested] of open)
    out.push({
      kind: 'queue_wait',
      job: `${job}${label}`,
      contested,
      waitedMs: Math.max(0, nowMs - lastWriteMs),
      open: true,
    })
  return out
}

const GATE_TIMING_SHARDS_RE = /^GATE_TIMING .*\bshards=([\d,]+)\s*$/gm

/** Every `GATE_TIMING ... shards=<ms,...>` line of one merge log (a `shards=-` line carries no timing). */
export function parseGateShardTimings(text: string, gate: string): GateShardEvent[] {
  const out: GateShardEvent[] = []
  for (const m of text.matchAll(GATE_TIMING_SHARDS_RE)) {
    const shardsMs = m[1].split(',').filter(Boolean).map(Number)
    out.push({ kind: 'gate_shards', gate, shardsMs })
  }
  return out
}

/**
 * One directory of persisted kovo-dispatch logs (absent = no source). `kovo-dispatch`: the shared worker-log dir
 * (dispatch-worker `resolveWorkerLogPath`), where only `kovo-dispatch-*.log` files are dispatch logs; `all`: a
 * dedicated legacy dispatch-log dir whose every file is one.
 */
export interface DispatchLogDir {
  readonly dir: string
  readonly files: 'kovo-dispatch' | 'all'
}

export interface RadarLogSources {
  dispatchLogDirs: readonly DispatchLogDir[]
  /** Extra dispatch logs named on the command line (read regardless of age). */
  dispatchLogs: readonly string[]
  /** Merge-train gate logs (`<gate>/merge-logs`; absent = no source). */
  mergeLogDir: string
  nowMs: number
}

const isDispatchLogName = (name: string): boolean =>
  name.startsWith('kovo-dispatch-') && name.endsWith('.log')

function recentFiles(
  dir: string,
  nowMs: number,
  keep: (name: string) => boolean = () => true,
): { path: string; mtimeMs: number }[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir)
    .filter(keep)
    .map(name => join(dir, name))
    .map(path => ({ path, st: statSync(path) }))
    .filter(f => f.st.isFile() && nowMs - f.st.mtimeMs <= RADAR_WINDOW_MS)
    .map(f => ({ path: f.path, mtimeMs: f.st.mtimeMs }))
    .sort((a, b) => a.path.localeCompare(b.path))
}

/** Queue-wait episodes and gate shard timings from the recent logs on disk. */
export function readRadarLogEvents(src: RadarLogSources): RadarEvent[] {
  const events: RadarEvent[] = []
  const dispatch = [
    ...src.dispatchLogDirs.flatMap(d =>
      recentFiles(d.dir, src.nowMs, d.files === 'kovo-dispatch' ? isDispatchLogName : undefined),
    ),
    ...src.dispatchLogs.map(path => ({ path, mtimeMs: statSync(path).mtimeMs })),
  ]
  for (const f of dispatch) {
    const job = f.path.split('/').at(-1) ?? f.path
    const text = readFileSync(f.path, 'utf8')
    events.push(...parseDispatchQueueLog(text, { job, nowMs: src.nowMs, lastWriteMs: f.mtimeMs }))
  }
  for (const f of recentFiles(src.mergeLogDir, src.nowMs)) {
    const gate = f.path.split('/').at(-1) ?? f.path
    events.push(...parseGateShardTimings(readFileSync(f.path, 'utf8'), gate))
  }
  return events
}

/** The one-line `radar:` readout (fleet-snapshot + bottleneck-radar text mode). */
export function formatRadarLine(s: BottleneckSummary, fanIn: FanInReport | null): string {
  const counts = new Map<string, number>()
  for (const a of s.alerts) counts.set(a.code, (counts.get(a.code) ?? 0) + 1)
  const alerts = [...counts].map(([k, v]) => `${k}x${v}`).join(',') || 'clear'
  const top = s.contested[0]
  const idle =
    s.idle.status === 'measured'
      ? `${s.idle.idlePct}% of ${s.idle.totalCores} ${s.idle.source}`
      : s.idle.status
  const fan = fanIn ? ` · census-tests>=${fanIn.threshold}: ${fanIn.highFanIn.length}` : ''
  return (
    `radar: ${alerts} · waits ${s.waits.episodes} (${s.waits.open} open, ${minutes(s.waits.totalWaitMs)})` +
    `${top ? ` · top ${top.path} ${minutes(top.waitMs)}` : ''} · idle ${idle} · gates ${s.gates}${fan}`
  )
}

/**
 * Cluster load from leased cores + capacity. An explicitly declared capacity (`KOVO_CLUSTER_CORES` /
 * `--cluster-cores`, non-empty) always wins, and an invalid declaration is unknown capacity, never a silent switch to
 * the probe. Undeclared capacity uses the scheduler-probed online cores (cluster-capacity.mts), else unknown.
 */
export function clusterLoadEvent(
  busyCores: number,
  declaredCores: string | undefined,
  probedCores: number | null,
): ClusterLoadEvent {
  if (declaredCores !== undefined && declaredCores.trim() !== '') {
    const n = Number(declaredCores)
    return Number.isFinite(n) && n > 0
      ? { kind: 'cluster_load', totalCores: n, source: 'declared', busyCores }
      : { kind: 'cluster_load', totalCores: null, busyCores }
  }
  return probedCores !== null && probedCores > 0
    ? { kind: 'cluster_load', totalCores: probedCores, source: 'probed', busyCores }
    : { kind: 'cluster_load', totalCores: null, busyCores }
}
