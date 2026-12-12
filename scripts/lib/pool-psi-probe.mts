/**
 * pool-psi-probe: fast (`avg10`) pressure telemetry for pool placement (SCHEDULER-ZERO-MAGIC-NUMBERS: a).
 *
 * pool-headroom.mjs caps headroom on `some avg60` PSI and `load1`, both ~60s lagging: a CPU stall or a Btrfs
 * disk/IO lock storm keeps admitting jobs for a minute. This module reads the 10s window beside the 60s one and the
 * instantaneous run/IO queues, so the scheduler reacts in <10s:
 *  - PSI `/proc/pressure/{cpu,memory,io}` `some` line: `peak = max(avg10, avg60)` (fast onset, slow decay).
 *  - `/proc/stat` `procs_running` (R: runnable threads, the reader itself included) and `procs_blocked`
 *    (D: threads in uninterruptible IO sleep), the instantaneous analogues of `load1`.
 *
 * Ceilings (`computeFastPressureCeiling`) follow pool-headroom's conventions: a ratio in [0, 1] that only ever
 * lowers headroom, `cpu <= 1 - cpu%`, `mem <= 1 - MEM_PSI_WEIGHT * mem%`, plus physical queue saturation:
 * `cpu <= 1 - (R - 1) / cores` (the probing thread is runnable by construction) and `io <= min(1 - io%,
 * 1 - D / cores)`. There are no static worker caps; an unknown / unreadable signal (null) never caps.
 *
 * Zero dependencies.
 */

/**
 * Memory stalls hurt more than run-queue waits. Mirrors pool-headroom.mjs MEM_PSI_WEIGHT (pinned equal by
 * tests/pool-psi-probe.test.ts until pool-headroom consumes this module).
 */
export const MEM_PSI_WEIGHT = 4

export type PsiSome = {
  readonly avg10: number | null
  readonly avg60: number | null
  readonly peak: number
}
export type ProcStatQueues = {
  readonly procsRunning: number | null
  readonly procsBlocked: number | null
}
export type FastPressureSource = 'cpu' | 'memory' | 'io' | 'stat'
export type FastNodePressure = {
  readonly cpu: PsiSome | null
  readonly memory: PsiSome | null
  readonly io: PsiSome | null
  readonly procsRunning: number | null
  readonly procsBlocked: number | null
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

const PROC_SOURCES: readonly (readonly [FastPressureSource, string])[] = [
  ['cpu', '/proc/pressure/cpu'],
  ['memory', '/proc/pressure/memory'],
  ['io', '/proc/pressure/io'],
  ['stat', '/proc/stat'],
]

/**
 * Local fast pressure via the injected reader. A kernel without PSI or an unreadable file reads as null (fail-open:
 * unknown never caps headroom) and is reported in `unreadable` so callers can surface it in `status --json`.
 */
export function readFastNodePressure({
  readFile,
}: {
  readFile: (path: string) => string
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
  return {
    cpu: parsePsiSomeMax(texts.get('cpu')),
    memory: parsePsiSomeMax(texts.get('memory')),
    io: parsePsiSomeMax(texts.get('io')),
    procsRunning: queues?.procsRunning ?? null,
    procsBlocked: queues?.procsBlocked ?? null,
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
] as const)

const PROC_ROOT_RE = /^\/[\w./-]*$/

/**
 * POSIX sh fragment: ONE awk process (getline on each file, so a missing / unreadable file is non-fatal) printing
 * `cpu10 cpu60 mem10 mem60 io10 io60 procsR procsD` on one line, `-1` for unknown. `procRoot` is only for tests.
 */
export function buildRemoteFastPsiProbeSnippet({
  procRoot = '/proc',
}: { procRoot?: string } = {}): string {
  if (!PROC_ROOT_RE.test(procRoot))
    throw new Error(`pool-psi-probe: unsafe procRoot ${JSON.stringify(procRoot)}`)
  const awk = [
    'function psi(f,  l,n,i,a,s10,s60){s10=-1;s60=-1',
    'while((getline l<f)>0)if(l~/^some /){n=split(l,a," ")',
    'for(i=2;i<=n;i++){if(a[i]~/^avg10=/)s10=substr(a[i],7);if(a[i]~/^avg60=/)s60=substr(a[i],7)}}',
    'close(f);return s10" "s60}',
    `BEGIN{p="${procRoot}";r=-1;b=-1;f=p"/stat"`,
    'while((getline l<f)>0){split(l,a," ");if(a[1]=="procs_running")r=a[2];if(a[1]=="procs_blocked")b=a[2]}',
    'close(f);print psi(p"/pressure/cpu")" "psi(p"/pressure/memory")" "psi(p"/pressure/io")" "r" "b}',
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
    unreadable: [],
  }
}
