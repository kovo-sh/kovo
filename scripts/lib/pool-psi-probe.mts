/**
 * pool-psi-probe: fast (`avg10`) pressure telemetry for pool placement (SCHEDULER-ZERO-MAGIC-NUMBERS: a).
 *
 * pool-headroom.mjs caps headroom on `some avg60` PSI and `load1`, both ~60s lagging: a CPU stall or a Btrfs
 * disk/IO lock storm keeps admitting jobs for a minute. This module reads the 10s window beside the 60s one and the
 * instantaneous run/IO queues, so the scheduler reacts in <10s:
 *  - PSI `/proc/pressure/{cpu,memory,io}` `some` line: `peak = max(avg10, avg60)` (fast onset, slow decay).
 *    CPU ceilings read `avg10` alone (POOL-INSTANT-CPU b: a finished test burst stops capping within ~10s);
 *    memory / IO keep `peak` (thrashing and Btrfs lock storms genuinely linger).
 *  - `/proc/stat` `procs_running` (R: runnable threads, the reader itself included) and `procs_blocked`
 *    (D: threads in uninterruptible IO sleep), the instantaneous analogues of `load1`.
 *  - `/proc/stat` aggregate `cpu ` jiffies sampled twice CPU_SAMPLE_WINDOW_MS apart -> `cpuBusyRatio` in [0, 1]
 *    (POOL-INSTANT-CPU a): measured busy cores replace the 1-minute `load1` EMA, which keeps reporting a merge
 *    gate's load for minutes after the node went idle.
 *  - cgroup v2 `cpu.stat` `usage_usec` of the root cgroup and of the pool user's `kovo.slice` (systemd user manager:
 *    `kovo-gates.slice`, `kovo-workers.slice`, `kovo-advisory.slice` all nest under it), sampled at the same two
 *    instants -> `poolCpuShare` in [0, 1]: the share of the node's CPU time the pool's own slices used. Load outside
 *    `kovo.slice` (a VM, a hand-run process, a rootful container) competes with a gate shard on equal terms instead of
 *    yielding to `kovo-gates.slice`'s CPUWeight (pool-shard-floor-foreign.mts). Remote probe only; the local node never
 *    takes a shard, so `readFastNodePressure` leaves it null.
 *
 * Ceilings (`computeFastPressureCeiling`) follow pool-headroom's conventions: a ratio in [0, 1] that only ever
 * lowers headroom, `cpu <= 1 - cpu%`, `mem <= 1 - MEM_PSI_WEIGHT * mem%`, plus physical queue saturation:
 * `cpu <= 1 - (R - 1) / cores` (the probing thread is runnable by construction) and `io <= min(1 - io%,
 * 1 - D / cores)`. There are no static worker caps; an unknown / unreadable signal (null) never caps.
 *
 * Zero dependencies.
 */

/** Memory stalls hurt more than run-queue waits (pool-headroom.mjs re-exports this weight). */
export const MEM_PSI_WEIGHT = 4
/** Wall-clock gap between the two `/proc/stat` `cpu ` samples behind `cpuBusyRatio` (local and remote). */
export const CPU_SAMPLE_WINDOW_MS = 200

export type PsiSome = {
  readonly avg10: number | null
  readonly avg60: number | null
  readonly peak: number
}
export type ProcStatQueues = {
  readonly procsRunning: number | null
  readonly procsBlocked: number | null
}
/** Aggregate `/proc/stat` `cpu ` jiffies: `idle` = idle + iowait, `total` = user..steal. */
export type ProcStatCpuTotals = {
  readonly total: number
  readonly idle: number
}
export type FastPressureSource = 'cpu' | 'memory' | 'io' | 'stat'
export type FastNodePressure = {
  readonly cpu: PsiSome | null
  readonly memory: PsiSome | null
  readonly io: PsiSome | null
  readonly procsRunning: number | null
  readonly procsBlocked: number | null
  /** Busy share of all cores over the last CPU_SAMPLE_WINDOW_MS (`/proc/stat` delta), or null when unsampled. */
  readonly cpuBusyRatio: number | null
  /** Share of the node's CPU time `kovo.slice` used over the same window (cgroup v2), or null when unsampled. */
  readonly poolCpuShare: number | null
  /** Telemetry: sources that could not be read (fail-open), with the error code. */
  readonly unreadable: readonly { readonly source: FastPressureSource; readonly error: string }[]
}
export type FastPressureInput = {
  readonly cpuPeak: number | null | undefined
  readonly memPeak: number | null | undefined
  readonly ioPeak: number | null | undefined
  readonly procsRunning: number | null | undefined
  readonly procsBlocked: number | null | undefined
  readonly cores: number | null | undefined
}
export type FastPressureBottleneck = 'cpu' | 'memory' | 'io'
export type FastPressureCeiling = {
  readonly cpuCeiling: number
  readonly memCeiling: number
  readonly ioCeiling: number
  readonly effectiveCeiling: number
  /** The binding resource, or null when nothing caps (effectiveCeiling === 1). */
  readonly bottleneck: FastPressureBottleneck | null
}

const known = (v: unknown): number | null =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null
const clamp01 = (v: number): number => Math.min(1, Math.max(0, v))
const round3 = (v: number): number => Math.round(v * 1000) / 1000
const round4 = (v: number): number => Math.round(v * 10_000) / 10_000

/** `some` line of one /proc/pressure/* file -> `{ avg10, avg60, peak }`, or null when neither window parses. */
export function parsePsiSomeMax(text: unknown): PsiSome | null {
  const line = /^some\b.*$/m.exec(String(text ?? ''))?.[0]
  if (!line) return null
  const avg = (key: string): number | null => {
    const m = /^avg(\d+)=(\d+(?:\.\d+)?)$/.exec(
      line.split(/\s+/).find(t => t.startsWith(`avg${key}=`)) ?? '',
    )
    return m ? known(Number(m[2])) : null
  }
  const avg10 = avg('10')
  const avg60 = avg('60')
  if (avg10 == null && avg60 == null) return null
  return { avg10, avg60, peak: Math.max(avg10 ?? 0, avg60 ?? 0) }
}

/** `/proc/stat` -> `{ procsRunning, procsBlocked }` (R / D thread counts), or null when neither line parses. */
export function parseProcStatQueues(text: unknown): ProcStatQueues | null {
  const str = String(text ?? '')
  const field = (m: RegExpExecArray | null): number | null => (m ? known(Number(m[1])) : null)
  const procsRunning = field(/^procs_running\s+(\d+)\s*$/m.exec(str))
  const procsBlocked = field(/^procs_blocked\s+(\d+)\s*$/m.exec(str))
  return procsRunning == null && procsBlocked == null ? null : { procsRunning, procsBlocked }
}

/**
 * Aggregate `cpu ` line of `/proc/stat` -> `{ total, idle }`, or null when it does not parse. Only the first eight
 * fields (user nice system idle iowait irq softirq steal) count: guest / guest_nice are already folded into
 * user / nice (proc(5)), so summing them would double-bill KVM guests.
 */
export function parseProcStatCpuTotals(text: unknown): ProcStatCpuTotals | null {
  const line = /^cpu\s+(.*)$/m.exec(String(text ?? ''))?.[1]
  if (!line) return null
  const fields = line.trim().split(/\s+/).slice(0, 8)
  if (fields.length < 4 || fields.some(f => !/^\d+$/.test(f))) return null
  const n = fields.map(Number)
  const total = n.reduce((a, b) => a + b, 0)
  const idle = n[3] + (n[4] ?? 0)
  return Number.isFinite(total) ? { total, idle } : null
}

/**
 * Busy cores between two `/proc/stat` samples: `clamp(0, cores, (1 - idleDelta / totalDelta) * cores)`; null when
 * either sample is missing, the counters did not advance, or went backwards (reboot / counter reset).
 */
export function computeInstantBusyCores(
  before: ProcStatCpuTotals | null | undefined,
  after: ProcStatCpuTotals | null | undefined,
  cores: number,
): number | null {
  if (!before || !after || !(cores > 0)) return null
  const totalDelta = after.total - before.total
  const idleDelta = after.idle - before.idle
  if (!(totalDelta > 0) || idleDelta < 0 || idleDelta > totalDelta) return null
  return Math.min(cores, Math.max(0, (1 - idleDelta / totalDelta) * cores))
}

/**
 * First `/proc/stat` sample of the local busy-CPU window. An unreadable file yields null (no ratio); the second read
 * inside `readFastNodePressure` hits the same failure and reports it in `unreadable`, so nothing is erased.
 */
export function readProcStatCpuTotals({
  readFile,
}: {
  readFile: (path: string) => string
}): ProcStatCpuTotals | null {
  let text: string
  try {
    text = String(readFile('/proc/stat'))
  } catch {
    return null // reported by readFastNodePressure's own /proc/stat read (`unreadable: stat`)
  }
  return parseProcStatCpuTotals(text)
}

const PROC_SOURCES: readonly (readonly [FastPressureSource, string])[] = [
  ['cpu', '/proc/pressure/cpu'],
  ['memory', '/proc/pressure/memory'],
  ['io', '/proc/pressure/io'],
  ['stat', '/proc/stat'],
]

/**
 * Local fast pressure via the injected reader. A kernel without PSI or an unreadable file reads as null (fail-open:
 * unknown never caps headroom) and is reported in `unreadable` so callers can surface it in `status --json`.
 * `cpuBefore` (`readProcStatCpuTotals`, taken ~CPU_SAMPLE_WINDOW_MS earlier) turns this read's `/proc/stat` into
 * `cpuBusyRatio`; without it the ratio is null and headroom falls back to `load1`.
 */
export function readFastNodePressure({
  readFile,
  cpuBefore = null,
}: {
  readFile: (path: string) => string
  cpuBefore?: ProcStatCpuTotals | null
}): FastNodePressure {
  const unreadable: { source: FastPressureSource; error: string }[] = []
  const texts = new Map<FastPressureSource, string | null>()
  for (const [source, path] of PROC_SOURCES) {
    try {
      texts.set(source, String(readFile(path)))
    } catch (err) {
      const code = (err as { code?: unknown } | null)?.code
      unreadable.push({
        source,
        error: typeof code === 'string' ? code : String((err as Error)?.message ?? err),
      })
      texts.set(source, null)
    }
  }
  const queues = parseProcStatQueues(texts.get('stat'))
  const busy = computeInstantBusyCores(cpuBefore, parseProcStatCpuTotals(texts.get('stat')), 1)
  return {
    cpu: parsePsiSomeMax(texts.get('cpu')),
    memory: parsePsiSomeMax(texts.get('memory')),
    io: parsePsiSomeMax(texts.get('io')),
    procsRunning: queues?.procsRunning ?? null,
    procsBlocked: queues?.procsBlocked ?? null,
    cpuBusyRatio: busy == null ? null : round4(busy),
    poolCpuShare: null, // remote probe only (module doc)
    unreadable,
  }
}

/**
 * Fast pressure ceilings (ratios in [0, 1]); see the module doc for the formulas. Queue terms need a known
 * `cores` (> 0); every null / unknown signal leaves its term at 1.
 */
export function computeFastPressureCeiling(input: FastPressureInput): FastPressureCeiling {
  const cpuPeak = known(input.cpuPeak)
  const memPeak = known(input.memPeak)
  const ioPeak = known(input.ioPeak)
  const running = known(input.procsRunning)
  const blocked = known(input.procsBlocked)
  const cores = known(input.cores) || null
  const psiCpu = cpuPeak == null ? 1 : clamp01(1 - cpuPeak / 100)
  const runQueue =
    running == null || cores == null ? 1 : clamp01(1 - Math.max(0, running - 1) / cores)
  const memCeiling = memPeak == null ? 1 : clamp01(1 - (MEM_PSI_WEIGHT * memPeak) / 100)
  const psiIo = ioPeak == null ? 1 : clamp01(1 - ioPeak / 100)
  const ioQueue = blocked == null || cores == null ? 1 : clamp01(1 - blocked / cores)
  const ceilings: readonly (readonly [FastPressureBottleneck, number])[] = [
    ['cpu', round3(Math.min(psiCpu, runQueue))],
    ['memory', round3(memCeiling)],
    ['io', round3(Math.min(psiIo, ioQueue))],
  ]
  const [bottleneck, effectiveCeiling] = ceilings.reduce((min, c) => (c[1] < min[1] ? c : min))
  return {
    cpuCeiling: ceilings[0][1],
    memCeiling: ceilings[1][1],
    ioCeiling: ceilings[2][1],
    effectiveCeiling,
    bottleneck: effectiveCeiling < 1 ? bottleneck : null,
  }
}

/** Field order of the line `buildRemoteFastPsiProbeSnippet` prints. */
export const REMOTE_FAST_PSI_FIELDS = Object.freeze([
  'cpu10',
  'cpu60',
  'mem10',
  'mem60',
  'io10',
  'io60',
  'procsR',
  'procsD',
  'cpuBusy',
  'poolCpuShare',
] as const)

const PROC_ROOT_RE = /^\/[\w./-]*$/

/**
 * POSIX sh fragment: ONE awk process (getline on each file, so a missing / unreadable file is non-fatal) printing
 * `cpu10 cpu60 mem10 mem60 io10 io60 procsR procsD cpuBusy poolCpuShare` on one line, `-1` for unknown. `cpuBusy`
 * re-reads the `/proc/stat` `cpu ` line after `sleep` CPU_SAMPLE_WINDOW_MS (inside the same ssh probe call; same math
 * as `parseProcStatCpuTotals` + `computeInstantBusyCores`); `poolCpuShare` reads the root and the awk process uid's
 * `user@<uid>.service/kovo.slice` cgroup `cpu.stat` `usage_usec` beside both `/proc/stat` reads (delta ratio; a
 * missing slice or root `cpu.stat` stays `-1`). `procRoot` / `cgroupRoot` are only for tests.
 */
export function buildRemoteFastPsiProbeSnippet({
  procRoot = '/proc',
  cgroupRoot = '/sys/fs/cgroup',
}: { procRoot?: string; cgroupRoot?: string } = {}): string {
  for (const root of [procRoot, cgroupRoot])
    if (!PROC_ROOT_RE.test(root))
      throw new Error(`pool-psi-probe: unsafe probe root ${JSON.stringify(root)}`)
  const sleepSec = (CPU_SAMPLE_WINDOW_MS / 1000).toFixed(3)
  const awk = [
    'function psi(f,  l,n,i,a,s10,s60){s10=-1;s60=-1',
    'while((getline l<f)>0)if(l~/^some /){n=split(l,a," ")',
    'for(i=2;i<=n;i++){if(a[i]~/^avg10=/)s10=substr(a[i],7);if(a[i]~/^avg60=/)s60=substr(a[i],7)}}',
    'close(f);return s10" "s60}',
    // cpu(f): "total idle" of the aggregate `cpu ` line (user..steal; idle + iowait), "" when absent.
    'function cpu(f,  l,n,i,a,t){t="";while((getline l<f)>0)if(l~/^cpu /){n=split(l,a," ");if(n<5)break',
    't=0;for(i=2;i<=n&&i<=9;i++)t+=a[i];t=t" "(a[5]+(n>5?a[6]:0));break}',
    'close(f);return t}',
    // us(f): cgroup v2 `cpu.stat` usage_usec, "" when absent.
    'function us(f,  l,a,v){v="";while((getline l<f)>0)if(l~/^usage_usec /){split(l,a," ");v=a[2];break}',
    'close(f);return v}',
    `BEGIN{p="${procRoot}";g="${cgroupRoot}";r=-1;b=-1;f=p"/stat"`,
    'while((getline l<(p"/self/status"))>0)if(l~/^Uid:/){split(l,a," ");id=a[2]};close(p"/self/status")',
    'k=g"/user.slice/user-"id".slice/user@"id".service/kovo.slice/cpu.stat"',
    'g0=us(g"/cpu.stat");k0=us(k);c0=cpu(f)',
    'while((getline l<f)>0){split(l,a," ");if(a[1]=="procs_running")r=a[2];if(a[1]=="procs_blocked")b=a[2]}',
    `close(f);u=-1;s=-1;if(c0!=""){system("sleep ${sleepSec}");c1=cpu(f);g1=us(g"/cpu.stat");k1=us(k)`,
    'if(c1!=""){split(c0,x," ");split(c1,y," ");dt=y[1]-x[1];di=y[2]-x[2]',
    'if(dt>0&&di>=0&&di<=dt)u=sprintf("%.4f",1-di/dt)}',
    'if(id!=""&&g0!=""&&g1!=""&&k0!=""&&k1!=""){dg=g1-g0;dk=k1-k0',
    'if(dg>0&&dk>=0)s=sprintf("%.4f",dk>dg?1:dk/dg)}}',
    'print psi(p"/pressure/cpu")" "psi(p"/pressure/memory")" "psi(p"/pressure/io")" "r" "b" "u" "s}',
  ].join(';')
  return `awk '${awk}' </dev/null 2>/dev/null`
}

/** Parse the snippet's output line into FastNodePressure (negative / non-numeric fields -> null). */
export function parseRemoteFastPsiLine(line: unknown): FastNodePressure {
  const tokens = String(line ?? '')
    .trim()
    .split(/\s+/)
  const value = (i: number): number | null => {
    const t = tokens[i] ?? ''
    return /^\d+(?:\.\d+)?$/.test(t) ? known(Number(t)) : null
  }
  const ratio = (v: number | null): number | null => (v != null && v <= 1 ? v : null)
  const psi = (i: number): PsiSome | null => {
    const avg10 = value(i)
    const avg60 = value(i + 1)
    return avg10 == null && avg60 == null
      ? null
      : { avg10, avg60, peak: Math.max(avg10 ?? 0, avg60 ?? 0) }
  }
  return {
    cpu: psi(0),
    memory: psi(2),
    io: psi(4),
    procsRunning: value(6),
    procsBlocked: value(7),
    cpuBusyRatio: ratio(value(8)), // absent on legacy 8-token lines -> null
    poolCpuShare: ratio(value(9)), // absent on pre-cgroup-sample lines -> null
    unreadable: [],
  }
}

const UNKNOWN_FAST_PSI_LINE = REMOTE_FAST_PSI_FIELDS.slice(
  0,
  REMOTE_FAST_PSI_FIELDS.indexOf('cpuBusy'),
)
  .map(() => '-1')
  .join(' ')
/**
 * POSIX sh fragment setting `fp` to the fast line (`cpu10 cpu60 mem10 mem60 io10 io60 procsR procsD cpuBusy
 * poolCpuShare`); a failed awk leaves all-unknown `-1` fields for the fixed-width prefix so the probe line's later
 * positions never shift. The trailing optional fields are simply absent (parse null, the legacy 8-token shape).
 * pool-headroom.mjs re-exports it for pool-scheduler's remote probe.
 */
export const REMOTE_FAST_PSI_PROBE_SH = `fp=$(${buildRemoteFastPsiProbeSnippet()}); [ -n "$fp" ] || fp='${UNKNOWN_FAST_PSI_LINE}'`
/** Fields REMOTE_FAST_PSI_PROBE_SH contributes to the probe line (REMOTE_FAST_PSI_FIELDS.length tokens). */
export const REMOTE_FAST_PSI_PROBE_FIELDS = '$fp'

/** Remote fast-pressure tokens -> `{ pressure }` (FastNodePressure; `-1` / missing -> null). */
export function parseRemotePressureFields(tokens: readonly string[] = []): {
  readonly pressure: FastNodePressure
} {
  return {
    pressure: parseRemoteFastPsiLine(tokens.slice(0, REMOTE_FAST_PSI_FIELDS.length).join(' ')),
  }
}
