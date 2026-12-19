/**
 * The per-node collector of fleet-cpu-profile.mts: one POSIX `sh -s` script (`COLLECTOR`) run locally or over ssh,
 * and the parser that turns its transcript into a `NodeSample`.
 *
 * CPU is CURRENT usage, never the `ps` lifetime average: the collector reads `/proc/uptime`, the `/proc/stat` cpu line
 * and every `/proc/<pid>/stat` twice, `CPU_SAMPLE_WINDOW_MS` apart (shell builtins only, so the sample itself costs no
 * forks). A process's CPU % is its utime + stime tick delta over the measured window; a process missing from either
 * pass, or whose starttime changed (pid reuse), is counted as unmeasured, never guessed. Node CPU is the `/proc/stat`
 * busy delta, so CPU spent by processes too short-lived for either pass shows up as `cpuUnattributedPct`.
 * A process that would fall through to `other` but whose `/proc/<pid>/cgroup` is a Docker / Podman / containerd /
 * Kubernetes container scope counts as `docker/apps/browser`. The top `other` process labels are kept per node.
 */
import { spawn } from 'node:child_process'
import { basename } from 'node:path'
import type { PoolNodeConfig } from './pool-registry.mts'

export const CATEGORIES = [
  'node-tests',
  'tsc',
  'tsx/checks/oxfmt',
  'docker/apps/browser',
  'codex',
  'claude',
  'agy',
  'kovo-orch',
  'git',
  'other',
] as const
type Category = (typeof CATEGORIES)[number]

/** Report thresholds (they only decide which processes the dashboard flags; nothing is killed or truncated). */
const RUNAWAY_ELAPSED_MS = 10 * 60_000
const RUNAWAY_CPU_PCT = 10
const LONG_GATE_ELAPSED_MS = 30 * 60_000
const IDLE_CONTAINER_CPU_PCT = 1
const CPU_SAMPLE_WINDOW_MS = 2000
/** Whole-node deadline: ssh ConnectTimeout (4s) + the CPU sample window + the 5s Docker timeout + 1s slack. */
const NODE_COLLECT_TIMEOUT_MS = 4000 + CPU_SAMPLE_WINDOW_MS + 5000 + 1000
const OTHER_LABELS_SHOWN = 5 // kovo-cap: render:dashboard table size; the sample keeps `otherLabelsTotal`
/** cgroup v2 `<runtime>-<id>.scope` (Docker, Podman, containerd, CRI-O) or cgroup v1 `/docker/<id>`, `/kubepods/`. */
const CONTAINER_CGROUP_RE =
  /\/(?:docker|libpod|cri-containerd|crio)-[0-9a-f]{12,}\.scope(?:\/|$)|\/(?:docker|kubepods)\/./

/** One `/proc` snapshot pass: uptime, the aggregate cpu line, then every process stat line (builtins only). */
const SNAPSHOT = [
  'snap() {',
  '  read -r up _ < /proc/uptime && echo "$up"',
  '  read -r cpu < /proc/stat && echo "$cpu"',
  '  for f in /proc/[0-9]*/stat; do read -r s 2>/dev/null < "$f" && echo "$s"; done',
  '}',
]

/** One collector for every node (local `sh -s` or `ssh <host> sh -s`); sections are `@@<name>` lines. */
const COLLECTOR = [
  ...SNAPSHOT,
  'echo @@cores; nproc 2>&1',
  'echo @@clk; getconf CLK_TCK 2>&1',
  'echo @@meminfo; cat /proc/meminfo 2>&1',
  'echo @@loadavg; cat /proc/loadavg 2>&1',
  'echo @@stat0; snap',
  `sleep ${CPU_SAMPLE_WINDOW_MS / 1000}`,
  'echo @@ps; ps -eo pid=,etimes=,args= 2>&1',
  'echo @@stat1; snap',
  'echo @@cgroup',
  'for f in /proc/[0-9]*/cgroup; do p=${f#/proc/}; p=${p%/cgroup}',
  '  while read -r l; do echo "$p $l"; done 2>/dev/null < "$f"',
  'done',
  'echo @@docker',
  'if command -v docker >/dev/null 2>&1; then',
  '  timeout 5 docker stats --no-stream --format \'{{.Name}}\t{{.CPUPerc}}\' 2>&1 || echo "@@docker-exit $?"',
  'else echo @@docker-missing; fi',
  '',
].join('\n')

interface Runaway {
  pid: number
  category: Category
  label: string
  elapsedMin: number
  /** Current CPU % over the sample window; null = unmeasured (exited, or started inside the window). */
  cpuPct: number | null
  why: 'cpu' | 'long-gate'
}
type DockerSample =
  | { status: 'ok'; containers: number; idle: number; cpuPct: number }
  | { status: 'unavailable'; reason: string }
export type NodeSample =
  | { name: string; reachable: false; error: string }
  | {
      name: string
      reachable: true
      cores: number
      ramUsedGb: number
      ramTotalGb: number
      load: [number, number, number]
      /** Measured window between the two `/proc` passes. */
      sampleWindowMs: number
      /** Node busy CPU (`/proc/stat`) over the window; 100 = one core. */
      cpuPct: number
      cpuUtilPct: number
      /** Per-process current CPU summed per category (`ps` processes measured in both passes). */
      cpuByCategory: Record<Category, number>
      /** Node busy CPU not attributed to a measured process: short-lived processes and measurement skew. */
      cpuUnattributedPct: number
      unmeasuredProcesses: number
      otherTop: Array<{ label: string; cpuPct: number }>
      otherLabelsTotal: number
      runaways: Runaway[]
      docker: DockerSample
    }

export const round1 = (n: number) => Math.round(n * 10) / 10

/** The category of one process from its command line (executable + arguments; never printed). */
function categorize(args: string): Category {
  const exe = basename(args.split(/\s+/, 1)[0] ?? '')
  if (/^node(?:js)?$/.test(exe) && /\s(?:--test(?=\s|=|$)|[^\s-]\S*\.test\.ts(?=\s|$))/.test(args))
    return 'node-tests'
  if (/(?:^|[\s/])tsc(?:\s|$)|typescript\/bin\/tsc|tsserver/.test(args)) return 'tsc'
  if (/(?:^|[\s/])(?:tsx|oxfmt|oxlint)(?:\s|$)|scripts\/check-[\w-]+\.m?[jt]s/.test(args))
    return 'tsx/checks/oxfmt'
  if (
    /^(?:dockerd|containerd|containerd-shim[\w-]*|docker-proxy|docker|runc|chrome|chromium|headless_shell|firefox)$/.test(
      exe,
    ) ||
    /playwright|chrome-linux|chromium/.test(args)
  )
    return 'docker/apps/browser'
  if (/(?:^|[\s/])codex(?:\s|$)/.test(args)) return 'codex'
  if (/(?:^|[\s/])claude(?:\s|$)|@anthropic-ai\/claude-code/.test(args)) return 'claude'
  if (/(?:^|[\s/])agy(?:\s|$)/.test(args)) return 'agy'
  if (
    /kovo-dispatch|dispatch-worker|merge-batch|merge-stream|merge-queue|pool-scheduler|kovo-[\w-]+\.m?[jt]s/.test(
      args,
    )
  )
    return 'kovo-orch'
  if (/^git(?:-[\w-]+)?$/.test(exe)) return 'git'
  return 'other'
}

/** Executable + first script argument basename: enough to identify a process without printing secrets. */
function processLabel(args: string): string {
  if (/^\[[^\s\]]+\]$/.test(args)) return args // kernel thread `[name/cpu]`: no arguments to hide
  const tokens = args.split(/\s+/)
  const exe = basename(tokens[0] ?? '?')
  const script = tokens.slice(1).find(t => /^[\w./@-]+\.(?:m?[jt]s|c[jt]s|sh|py)$/.test(t))
  return script ? `${exe} ${basename(script)}` : exe
}

function sections(text: string): Map<string, string[]> {
  const out = new Map<string, string[]>()
  let cur: string[] | undefined
  for (const line of text.split('\n')) {
    const head = /^@@([\w-]+)$/.exec(line)
    if (head) out.set(head[1], (cur = []))
    else cur?.push(line)
  }
  return out
}

interface ProcSnapshot {
  uptimeS: number
  busyTicks: number
  /** pid -> utime + stime ticks and the starttime that detects pid reuse. */
  procs: Map<number, { ticks: number; start: string }>
}

/** One `snap` pass: uptime, `cpu user nice system idle iowait irq softirq steal ...`, then `/proc/<pid>/stat` lines. */
function parseSnapshot(name: string, lines: string[] | undefined): ProcSnapshot {
  const [up, cpu, ...stats] = lines ?? []
  const uptimeS = Number(up)
  const t = (cpu ?? '').split(/\s+/)
  const busy = [1, 2, 3, 6, 7, 8].map(i => Number(t[i]))
  if (!Number.isFinite(uptimeS) || t[0] !== 'cpu' || busy.some(n => !Number.isFinite(n)))
    throw new Error(`${name}: unparseable uptime/cpu ${JSON.stringify([up, cpu])}`)
  const procs = new Map<number, { ticks: number; start: string }>()
  for (const line of stats) {
    // `pid (comm) state ppid ...`: comm may hold spaces/parens, so fields restart after the LAST `)`.
    const close = line.lastIndexOf(')')
    const f = line.slice(close + 2).split(' ')
    const [pid, utime, stime] = [Number(line.split(' ', 1)[0]), Number(f[11]), Number(f[12])]
    if (close < 0 || !Number.isInteger(pid) || !Number.isFinite(utime + stime) || !f[19])
      throw new Error(`${name}: unparseable stat line ${JSON.stringify(line.slice(0, 120))}`)
    procs.set(pid, { ticks: utime + stime, start: f[19] })
  }
  return { uptimeS, busyTicks: busy.reduce((a, b) => a + b, 0), procs }
}

/** Parse one collector transcript into a node sample (throws with the exact unparseable section). */
function parseCollector(name: string, text: string): NodeSample {
  const s = sections(text)
  const cores = Number((s.get('cores') ?? [])[0])
  if (!Number.isInteger(cores) || cores < 1)
    throw new Error(`cores: unparseable ${JSON.stringify(s.get('cores')?.[0])}`)
  const clk = Number((s.get('clk') ?? [])[0])
  if (!Number.isInteger(clk) || clk < 1)
    throw new Error(`clk: unparseable ${JSON.stringify(s.get('clk')?.[0])}`)
  const mem: Record<string, number> = {}
  for (const line of s.get('meminfo') ?? []) {
    const m = /^(\w+):\s+(\d+) kB/.exec(line)
    if (m) mem[m[1]] = Number(m[2])
  }
  if (!mem.MemTotal || mem.MemAvailable === undefined)
    throw new Error('meminfo: MemTotal/MemAvailable missing')
  const load = (s.get('loadavg')?.[0] ?? '').split(/\s+/).slice(0, 3).map(Number)
  if (load.length !== 3 || load.some(n => !Number.isFinite(n)))
    throw new Error('loadavg: unparseable')
  const before = parseSnapshot(
    'stat0',
    s.get('stat0')?.filter(l => l),
  )
  const after = parseSnapshot(
    'stat1',
    s.get('stat1')?.filter(l => l),
  )
  const windowS = after.uptimeS - before.uptimeS
  if (!(windowS > 0)) throw new Error(`stat: uptime did not advance (${windowS}s)`)
  const pctOf = (ticks: number) => (100 * ticks) / (windowS * clk)
  const inContainer = new Set<number>()
  for (const line of s.get('cgroup') ?? []) {
    const m = /^(\d+) (.*)$/.exec(line)
    if (m && CONTAINER_CGROUP_RE.test(m[2])) inContainer.add(Number(m[1]))
  }
  const cpuByCategory = Object.fromEntries(CATEGORIES.map(c => [c, 0])) as Record<Category, number>
  const other = new Map<string, number>()
  const runaways: Runaway[] = []
  let measuredPct = 0
  let unmeasuredProcesses = 0
  for (const line of s.get('ps') ?? []) {
    const m = /^\s*(\d+)\s+(\d+)\s+(.+)$/.exec(line)
    if (!m) continue
    const [pid, elapsedS, args] = [Number(m[1]), Number(m[2]), m[3]]
    if (/^(?:ps|sh) (?:-eo|-s)/.test(args) || args === 'sh -s') continue // the collector itself
    const named = categorize(args)
    const category = named === 'other' && inContainer.has(pid) ? 'docker/apps/browser' : named
    const [b, a] = [before.procs.get(pid), after.procs.get(pid)]
    const pct = b && a && b.start === a.start ? pctOf(a.ticks - b.ticks) : null
    const label = processLabel(args)
    if (pct === null) unmeasuredProcesses++
    else {
      cpuByCategory[category] += pct
      measuredPct += pct
      if (category === 'other') other.set(label, (other.get(label) ?? 0) + pct)
    }
    const elapsedMs = elapsedS * 1000
    const longGate =
      elapsedMs > LONG_GATE_ELAPSED_MS &&
      (category === 'node-tests' || category === 'tsc' || /kf-|synth-llm/.test(args))
    const why =
      elapsedMs > RUNAWAY_ELAPSED_MS && pct !== null && pct >= RUNAWAY_CPU_PCT
        ? 'cpu'
        : longGate
          ? 'long-gate'
          : null
    if (why)
      runaways.push({
        pid,
        category,
        label,
        elapsedMin: Math.round(elapsedS / 60),
        cpuPct: pct === null ? null : round1(pct),
        why,
      })
  }
  for (const c of CATEGORIES) cpuByCategory[c] = round1(cpuByCategory[c])
  runaways.sort((x, y) => (y.cpuPct ?? -1) - (x.cpuPct ?? -1) || y.elapsedMin - x.elapsedMin)
  const otherRanked = [...other]
    .filter(([, pct]) => round1(pct) > 0)
    .sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
  const cpuPct = pctOf(after.busyTicks - before.busyTicks)
  return {
    name,
    reachable: true,
    cores,
    ramUsedGb: round1((mem.MemTotal - mem.MemAvailable) / 1048576),
    ramTotalGb: round1(mem.MemTotal / 1048576),
    load: load as [number, number, number],
    sampleWindowMs: Math.round(windowS * 1000),
    cpuPct: round1(cpuPct),
    cpuUtilPct: round1(cpuPct / cores),
    cpuByCategory,
    cpuUnattributedPct: round1(cpuPct - measuredPct),
    unmeasuredProcesses,
    otherTop: otherRanked
      .slice(0, OTHER_LABELS_SHOWN)
      .map(([label, pct]) => ({ label, cpuPct: round1(pct) })),
    otherLabelsTotal: otherRanked.length,
    runaways,
    docker: parseDocker(s.get('docker') ?? []),
  }
}

function parseDocker(lines: string[]): DockerSample {
  const body = lines.filter(l => l.trim())
  if (body.some(l => l === '@@docker-missing'))
    return { status: 'unavailable', reason: 'docker not installed' }
  const exit = body.find(l => l.startsWith('@@docker-exit'))
  if (exit)
    return {
      status: 'unavailable',
      reason: `${exit.slice(2)}: ${body.find(l => !l.startsWith('@@')) ?? ''}`.trim(),
    }
  let containers = 0
  let idle = 0
  let cpuPct = 0
  for (const line of body) {
    const m = /^(\S+)\t([\d.]+)%$/.exec(line)
    if (!m)
      return {
        status: 'unavailable',
        reason: `unparseable docker stats line: ${line.slice(0, 120)}`,
      }
    containers++
    cpuPct += Number(m[2])
    if (Number(m[2]) < IDLE_CONTAINER_CPU_PCT) idle++
  }
  return { status: 'ok', containers, idle, cpuPct: round1(cpuPct) }
}

export function runCollector(node: PoolNodeConfig): Promise<NodeSample> {
  const [cmd, args] = node.local
    ? ['sh', ['-s']]
    : ['ssh', ['-o', 'ConnectTimeout=4', '-o', 'BatchMode=yes', node.host ?? node.name, 'sh -s']]
  return new Promise(done => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'] })
    let out = ''
    let err = ''
    let stdinErr = ''
    const timer = setTimeout(() => child.kill('SIGTERM'), NODE_COLLECT_TIMEOUT_MS)
    const fail = (error: string): void => done({ name: node.name, reachable: false, error })
    child.stdout.on('data', d => (out += d))
    child.stderr.on('data', d => (err += d))
    child.on('error', e => {
      clearTimeout(timer)
      fail(`${cmd}: ${e.message}`)
    })
    child.on('close', (code, signal) => {
      clearTimeout(timer)
      const why = `${err.trim().split('\n')[0] ?? ''}${stdinErr}`.trim()
      if (signal)
        return fail(
          `collector killed by ${signal} after ${NODE_COLLECT_TIMEOUT_MS}ms ${why}`.trim(),
        )
      if (code !== 0) return fail(`${cmd} exit ${code}${why ? `: ${why}` : ''}`)
      try {
        done(parseCollector(node.name, out))
      } catch (e) {
        fail(`collector output: ${(e as Error).message}`)
      }
    })
    // EPIPE when the remote end is already gone: reported after the real stderr by the 'close' handler.
    child.stdin.on('error', e => (stdinErr = ` (stdin: ${e.message})`))
    child.stdin.end(COLLECTOR)
  })
}
