#!/usr/bin/env node
/**
 * fleet-cpu-profile (DAILY-CPU-HYGIENE: a): a `$0`, `<10s`, strictly read-only daily fleet CPU telemetry collector
 * that writes a Pino live dashboard and appends one JSONL history record. It never kills processes, never touches
 * git / repo state, and never prints process command lines (a process is labelled by its executable + script basename).
 *
 * Nodes: the shared pool registry (`loadPoolConfig`: `KOVO_COMPUTE_POOL`, `<state>/compute-pool.json`, else the
 * default pool). Every node runs the SAME `sh -s` collector (`COLLECTOR`): locally via `sh`, remotely via
 * `ssh -o ConnectTimeout=4 -o BatchMode=yes <host> sh -s`. `--local-only` keeps only the `local` node (no SSH).
 * Per node (lib/fleet-cpu-collector.mts): cores, RAM used/total (MemTotal - MemAvailable), load1/5/15, CURRENT CPU from
 * two `/proc` passes ~2s apart (node busy %, per-process % summed per category, unattributed and unmeasured remainders,
 * top `other` labels), runaway processes, and Docker container count / idle count / CPU (`docker stats --no-stream`).
 * The `fleet_cpu_busy_pct` / `cpu_busy_pct.<node>` metrics are current usage; older records carried lifetime `ps`
 * averages under `*_cpu_util_pct` and are deliberately not compared against.
 * An unreachable node or a missing Docker is reported (exact stderr first line), never a crash.
 *
 * Logs (mtime within the last 24h): `<state>/worker-logs/*.log` and `<state|gate>/merge-logs/*.log`:
 *   `PRE_ENQUEUE_CHECK <who> ok=1 ... elapsed_ms=<ms> ... selection="<lane>: <reason>"` (pre-enqueue-check.mts
 *     formatPreEnqueueLine; identical lines relayed into several logs count once) -> lane histogram, FULL rate and
 *     FULL reasons grouped by `selector_version=<id>` when present, pre-enqueue elapsed P50/P95;
 *   `typecheck: seed=base-cache|bootstrap|cold` (incremental-tsc.mts) -> seed histogram and cold rate;
 *   merge-log gate wall time (gate-timing-report.mts `sampleGateLog`) -> P50/P95, and `GATE_FILE_MS` per-test-file
 *     times (gate-shard-balance.mts `harvestGateFileMs`, max per file) -> slowest test files.
 *   An immediately following `GATE_FILE_CPU_MS` file-to-milliseconds map (run-fast-tests.sh via
 *     lib/fast-test-cpu.mts) supplies total user + system CPU time of each isolated test
 *     child for the same run. Wall-only logs and batched files have an unavailable CPU-to-wall ratio.
 * Lines inside JSON transcripts (a `"` before the token) are ignored: only lines the producers printed count.
 *
 * Output: `--history` (default `~/runs/fleet-cpu-history.jsonl`) gets one record appended; `--out` (default
 * `~/runs/fleet-cpu-health.md`) is written atomically (tmp + rename), opening with `<pino-facts>`, and shows the
 * delta vs the previous history record and vs the 7-day mean. `--json` prints the record on stdout.
 *
 * CLI: node scripts/fleet-cpu-profile.mts [--out <md>] [--history <jsonl>] [--local-only] [--json]
 * Exit 0 on a written report (unreachable nodes / unreadable logs are reported as warnings); 2 on a bad flag or an
 * unloadable pool registry.
 */
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { CATEGORIES, round1, runCollector } from './lib/fleet-cpu-collector.mts'
import type { NodeSample } from './lib/fleet-cpu-collector.mts'
import { harvestGateFileMs } from './lib/gate-shard-balance.mts'
import { sampleGateLog } from './lib/gate-timing-report.mts'
import { resolveKovoStateDir, resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { loadPoolConfig } from './lib/pool-registry.mts'
import type { PoolNodeConfig } from './lib/pool-registry.mts'

type Counts = Record<string, number>

/** Report thresholds (they only decide what the dashboard flags; nothing is killed or truncated). */
const LOG_WINDOW_MS = 24 * 3600_000
const TREND_WINDOW_MS = 7 * 24 * 3600_000
const SLOWEST_TESTS_SHOWN = 15 // kovo-cap: render:dashboard table size; the record keeps `slowestTestsTotal`
const STUCK_LOOP_RATIO = 0.85
const HOST_OVERLOAD_RATIO = 0.35

interface Percentiles {
  n: number
  p50: number | null
  p95: number | null
}
function percentiles(xs: number[]): Percentiles {
  const s = [...xs].sort((a, b) => a - b)
  const at = (p: number) =>
    s.length ? s[Math.min(s.length - 1, Math.max(0, Math.ceil(p * s.length) - 1))] : null
  return { n: s.length, p50: at(0.5), p95: at(0.95) }
}

interface SlowTestTiming {
  file: string
  ms: number
  cpuToWallRatio: number | null
  cpuClassification: 'stuck-loop' | 'host-overload' | null
}

interface LogStats {
  files: { worker: number; merge: number }
  preEnqueue: {
    checks: number
    skipped: number
    lanes: Counts
    full: number
    fullRate: number | null
    fullReasons: Counts
    fullReasonsBySelector: Record<string, Counts>
    elapsedMs: Percentiles
  }
  typecheckSeed: { counts: Counts; total: number; coldRate: number | null }
  gateWallS: Percentiles
  slowestTests: SlowTestTiming[]
  slowestMeasuredTests: SlowTestTiming[]
  slowestTestsTotal: number
}

const PRE_ENQUEUE_RE = /^[^"\n]*?(PRE_ENQUEUE_CHECK \S+ [^\n]*)$/gm
const SEED_RE = /^[^"\n]*?typecheck: seed=([\w-]+)/gm
const inc = (c: Counts, k: string) => (c[k] = (c[k] ?? 0) + 1)

function readGateFileCpuMs(lines: string[], index: number, path: string, warnings: string[]) {
  const prefix = 'GATE_FILE_CPU_MS '
  const line = lines[index]
  if (!line?.startsWith(prefix)) return null
  const json = line.slice(prefix.length)
  // The gate's stderr can interrupt stdout mid-record as it copies the fast phase logs.
  const diagnostic = /cat: [^\n]+\/fast-late\.log: No such file or directory\r?$/.exec(json)
  const next = lines[index + 1]
  try {
    const parsed: unknown = JSON.parse(
      diagnostic && next ? json.slice(0, diagnostic.index) + next : json,
    )
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed))
      throw new Error('expected a file-to-milliseconds object')
    if (diagnostic)
      warnings.push(
        `log ${path}: GATE_FILE_CPU_MS: recovered JSON split by the fast-late.log diagnostic`,
      )
    return parsed as Record<string, unknown>
  } catch (err) {
    warnings.push(`log ${path}: GATE_FILE_CPU_MS: ${(err as Error).message}`)
    return null
  }
}

function keepSlowest(timings: Map<string, SlowTestTiming>, timing: SlowTestTiming) {
  const previous = timings.get(timing.file)
  if (
    !previous ||
    timing.ms > previous.ms ||
    (timing.ms === previous.ms && previous.cpuToWallRatio === null)
  )
    timings.set(timing.file, timing)
}

type GateLog = { path: string; text: string }

function harvestTimings(log: GateLog, warnings: string[], measured: Map<string, SlowTestTiming>) {
  const timings = new Map<string, SlowTestTiming>()
  const lines = log.text.split('\n')
  for (const [i, line] of lines.entries()) {
    if (!line.startsWith('GATE_FILE_MS ')) continue
    const cpuTimes = readGateFileCpuMs(lines, i + 1, log.path, warnings)
    for (const [file, ms] of harvestGateFileMs(line)) {
      const cpuMs = cpuTimes?.[file]
      const validCpuMs = typeof cpuMs === 'number' && Number.isFinite(cpuMs) && cpuMs >= 0
      if (cpuMs !== undefined && !validCpuMs)
        warnings.push(`log ${log.path}: GATE_FILE_CPU_MS: invalid CPU milliseconds for ${file}`)
      const cpuToWallRatio = ms > 0 && validCpuMs ? cpuMs / ms : null
      let cpuClassification: SlowTestTiming['cpuClassification'] = null
      if (cpuToWallRatio !== null) {
        if (cpuToWallRatio >= STUCK_LOOP_RATIO) cpuClassification = 'stuck-loop'
        else if (cpuToWallRatio < HOST_OVERLOAD_RATIO) cpuClassification = 'host-overload'
      }
      const timing = { file, ms, cpuToWallRatio, cpuClassification }
      timings.set(file, timing)
      if (cpuToWallRatio !== null) keepSlowest(measured, timing)
    }
  }
  return timings
}

function recentLogs(dir: string, now: number, warnings: string[]): string[] {
  if (!existsSync(dir)) return []
  const out: string[] = []
  for (const f of readdirSync(dir)) {
    if (!f.endsWith('.log')) continue
    const p = join(dir, f)
    try {
      if (now - statSync(p).mtimeMs <= LOG_WINDOW_MS) out.push(p)
    } catch (e) {
      warnings.push(`log stat ${p}: ${(e as Error).message}`)
    }
  }
  return out
}

function scanLogs(
  workerDirs: string[],
  mergeDirs: string[],
  now: number,
  warnings: string[],
): LogStats {
  const read = (p: string): string | null => {
    try {
      return readFileSync(p, 'utf8')
    } catch (e) {
      warnings.push(`log read ${p}: ${(e as Error).message}`)
      return null
    }
  }
  const uniq = (dirs: string[]) => [...new Set(dirs.map(d => resolve(d)))]
  const mergeLogs = uniq(mergeDirs).flatMap(d => recentLogs(d, now, warnings))
  const workerLogs = uniq(workerDirs).flatMap(d => recentLogs(d, now, warnings))
  const preLines = new Set<string>()
  const seeds: Counts = {}
  const gateWall: number[] = []
  const fileTimings = new Map<string, SlowTestTiming>()
  const measuredTimings = new Map<string, SlowTestTiming>()
  for (const [path, isMerge] of [
    ...workerLogs.map(p => [p, false] as const),
    ...mergeLogs.map(p => [p, true] as const),
  ]) {
    const text = read(path)
    if (text === null) continue
    if (text.includes('PRE_ENQUEUE_CHECK'))
      for (const m of text.matchAll(PRE_ENQUEUE_RE)) preLines.add(m[1].trim())
    if (text.includes('typecheck: seed=')) for (const m of text.matchAll(SEED_RE)) inc(seeds, m[1])
    if (!isMerge) continue
    // Sharded gates write `<log>.shard-<k>` siblings (gate-timing-report.mts reportCmd's convention).
    const shards = readdirSync(dirname(path))
      .filter(f => f.startsWith(`${basename(path)}.shard-`))
      .sort()
      .map(f => join(dirname(path), f))
      .map(path => ({ path, text: read(path) ?? '' }))
    const sample = sampleGateLog(
      text,
      shards.map(shard => shard.text),
      path,
    )
    if (sample && sample.wallS > 0) gateWall.push(sample.wallS)
    for (const log of [{ path, text }, ...shards])
      for (const timing of harvestTimings(log, warnings, measuredTimings).values())
        keepSlowest(fileTimings, timing)
  }
  const lanes: Counts = {}
  const fullReasons: Counts = {}
  const fullReasonsBySelector: Record<string, Counts> = Object.create(null)
  const elapsed: number[] = []
  let skipped = 0
  for (const line of preLines) {
    const ms = /\belapsed_ms=(\d+)/.exec(line)
    if (ms) elapsed.push(Number(ms[1]))
    const sel = /\bselection="([^"]*)"/.exec(line)
    if (!sel) {
      skipped++
      continue
    }
    const colon = sel[1].indexOf(':')
    const lane = (colon < 0 ? sel[1] : sel[1].slice(0, colon)).trim()
    const version =
      /\sselector_version=([\w.-]+)(?=\s|$)/.exec(line.replace(sel[0], ''))?.[1] ?? 'unversioned'
    const versionReasons = (fullReasonsBySelector[version] ??= Object.create(null))
    inc(lanes, lane)
    if (lane === 'full') {
      const reason = colon < 0 ? '(none)' : sel[1].slice(colon + 1).trim()
      inc(fullReasons, reason)
      inc(versionReasons, reason)
    }
  }
  const selected = preLines.size - skipped
  const seedTotal = Object.values(seeds).reduce((a, b) => a + b, 0)
  const slowest = (timings: Map<string, SlowTestTiming>) =>
    [...timings.values()]
      .sort((a, b) => b.ms - a.ms || a.file.localeCompare(b.file))
      .slice(0, SLOWEST_TESTS_SHOWN)
  return {
    files: { worker: workerLogs.length, merge: mergeLogs.length },
    preEnqueue: {
      checks: preLines.size,
      skipped,
      lanes,
      full: lanes.full ?? 0,
      fullRate: selected ? round1((100 * (lanes.full ?? 0)) / selected) : null,
      fullReasons,
      fullReasonsBySelector,
      elapsedMs: percentiles(elapsed),
    },
    typecheckSeed: {
      counts: seeds,
      total: seedTotal,
      coldRate: seedTotal ? round1((100 * (seeds.cold ?? 0)) / seedTotal) : null,
    },
    gateWallS: percentiles(gateWall),
    slowestTests: slowest(fileTimings),
    slowestMeasuredTests: slowest(measuredTimings),
    slowestTestsTotal: fileTimings.size,
  }
}

/** The flat trend metrics compared run over run (null = no data this run). */
type Metrics = Record<string, number | null>
interface HistoryRecord {
  schema: 1
  at: string
  metrics: Metrics
  nodes: NodeSample[]
  logs: LogStats
  warnings: string[]
}

function metricsOf(nodes: NodeSample[], logs: LogStats): Metrics {
  const up = nodes.filter(n => n.reachable)
  const cores = up.reduce((a, n) => a + n.cores, 0)
  const m: Metrics = {
    nodes_reachable: up.length,
    fleet_cpu_busy_pct: cores ? round1(up.reduce((a, n) => a + n.cpuPct, 0) / cores) : null,
    fleet_load1: round1(up.reduce((a, n) => a + n.load[0], 0)),
    runaways: up.reduce((a, n) => a + n.runaways.length, 0),
    docker_idle: up.reduce((a, n) => a + (n.docker.status === 'ok' ? n.docker.idle : 0), 0),
    full_fallback_rate_pct: logs.preEnqueue.fullRate,
    cold_seed_rate_pct: logs.typecheckSeed.coldRate,
    pre_enqueue_p50_ms: logs.preEnqueue.elapsedMs.p50,
    pre_enqueue_p95_ms: logs.preEnqueue.elapsedMs.p95,
    gate_wall_p50_s: logs.gateWallS.p50,
    gate_wall_p95_s: logs.gateWallS.p95,
  }
  for (const n of up) m[`cpu_busy_pct.${n.name}`] = n.cpuUtilPct
  return m
}

/** Prior history records (corrupt lines are reported in `warnings`, never dropped silently). */
function readHistory(path: string, warnings: string[]): HistoryRecord[] {
  if (!existsSync(path)) return []
  const out: HistoryRecord[] = []
  readFileSync(path, 'utf8')
    .split('\n')
    .forEach((line, i) => {
      if (!line.trim()) return
      try {
        const r = JSON.parse(line) as HistoryRecord
        if (
          r?.schema === 1 &&
          typeof r.at === 'string' &&
          r.metrics &&
          typeof r.metrics === 'object'
        )
          out.push(r)
        else warnings.push(`history ${path}:${i + 1}: not a schema-1 record`)
      } catch (e) {
        warnings.push(`history ${path}:${i + 1}: ${(e as Error).message}`)
      }
    })
  return out
}

interface Trend {
  metric: string
  now: number | null
  prev: number | null
  delta: number | null
  mean7d: number | null
}
function trendOf(metrics: Metrics, history: HistoryRecord[], now: number): Trend[] {
  const prev = history.at(-1)?.metrics ?? {}
  const week = history.filter(r => now - Date.parse(r.at) <= TREND_WINDOW_MS)
  return Object.entries(metrics).map(([metric, v]) => {
    const p = typeof prev[metric] === 'number' ? prev[metric] : null
    const xs = week.map(r => r.metrics[metric]).filter((x): x is number => typeof x === 'number')
    return {
      metric,
      now: v,
      prev: p,
      delta: v !== null && p !== null ? round1(v - p) : null,
      mean7d: xs.length ? round1(xs.reduce((a, b) => a + b, 0) / xs.length) : null,
    }
  })
}

const fmt = (v: number | null | undefined, unit = '') =>
  v === null || v === undefined ? '-' : `${v}${unit}`
const signed = (v: number | null) => (v === null ? '-' : v > 0 ? `+${v}` : `${v}`)
const hist = (c: Counts) =>
  Object.entries(c)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([k, n]) => `${k}=${n}`)
    .join(', ') || '-'

function renderDashboard(rec: HistoryRecord, trend: Trend[]): string {
  const { nodes, logs } = rec
  const up = nodes.filter((n): n is Extract<NodeSample, { reachable: true }> => n.reachable)
  const t = (k: string) => trend.find(x => x.metric === k)
  const fact = (k: string, unit = '') =>
    `${k}=${fmt(t(k)?.now, unit)} (Δprev ${signed(t(k)?.delta ?? null)})`
  const pe = logs.preEnqueue
  const bySelector = Object.entries(pe.fullReasonsBySelector)
  const topFull = (reasons: Counts) => Object.entries(reasons).sort((a, b) => b[1] - a[1])[0]?.[0]
  const L: string[] = [
    '<pino-facts>',
    `generated_at=${rec.at}`,
    `nodes_reachable=${up.length}/${nodes.length}${
      nodes.some(n => !n.reachable)
        ? ` unreachable=${nodes
            .filter(n => !n.reachable)
            .map(n => n.name)
            .join(',')}`
        : ''
    }`,
    fact('fleet_cpu_busy_pct', '%'),
    fact('fleet_load1'),
    fact('runaways'),
    fact('docker_idle'),
    `${fact('full_fallback_rate_pct', '%')} full=${pe.full}/${pe.checks - pe.skipped}` +
      (bySelector.length <= 1
        ? ` top_reason=${JSON.stringify(topFull(pe.fullReasons)) ?? '-'}`
        : ''),
    ...bySelector.map(
      ([version, reasons]) =>
        `selector_version=${version} top_full_reason=${JSON.stringify(topFull(reasons)) ?? '-'}`,
    ),
    `${fact('cold_seed_rate_pct', '%')} seeds=${hist(logs.typecheckSeed.counts)}`,
    `pre_enqueue_ms p50=${fmt(pe.elapsedMs.p50)} p95=${fmt(pe.elapsedMs.p95)} n=${pe.elapsedMs.n}`,
    `gate_wall_s p50=${fmt(logs.gateWallS.p50)} p95=${fmt(logs.gateWallS.p95)} n=${logs.gateWallS.n}`,
    `warnings=${rec.warnings.length}`,
    '</pino-facts>',
    '',
    `# Fleet CPU health — ${rec.at}`,
    '',
    '## Nodes',
    '',
    '| node | cores | load1/5/15 | CPU util | RAM used/total GB | top category | runaways | docker idle/total (CPU) |',
    '|---|---|---|---|---|---|---|---|',
  ]
  for (const n of nodes) {
    if (!n.reachable) {
      L.push(`| ${n.name} | unreachable: ${n.error.replaceAll('|', '/')} | | | | | | |`)
      continue
    }
    const top = CATEGORIES.filter(c => c !== 'other').sort(
      (a, b) => n.cpuByCategory[b] - n.cpuByCategory[a],
    )[0]
    const d =
      n.docker.status === 'ok'
        ? `${n.docker.idle}/${n.docker.containers} (${n.docker.cpuPct}%)`
        : `n/a (${n.docker.reason})`
    L.push(
      `| ${n.name} | ${n.cores} | ${n.load.join('/')} | ${n.cpuUtilPct}% | ${n.ramUsedGb}/${n.ramTotalGb} | ` +
        `${top} ${n.cpuByCategory[top]}% | ${n.runaways.length} | ${d.replaceAll('|', '/')} |`,
    )
  }
  L.push(
    '',
    '## Current CPU % by category (`/proc` delta over the sample window; 100 = one core)',
    '',
  )
  const row = (k: string, v: (n: (typeof up)[number]) => number | string) =>
    L.push(`| ${k} | ${up.map(v).join(' | ')} |`)
  row('category', n => n.name)
  L.push(`|---|${up.map(() => '---').join('|')}|`)
  for (const c of CATEGORIES) row(c, n => n.cpuByCategory[c])
  row('unattributed (short-lived processes)', n => n.cpuUnattributedPct)
  row('node busy (`/proc/stat`)', n => n.cpuPct)
  row('sample window ms', n => n.sampleWindowMs)
  row('unmeasured processes (count)', n => n.unmeasuredProcesses)
  L.push('', '### Top `other` processes (current CPU %)', '')
  for (const n of up)
    L.push(
      `- ${n.name} (${n.otherTop.length} of ${n.otherLabelsTotal}): ` +
        (n.otherTop.map(o => `${o.label} ${o.cpuPct}%`).join(', ') || 'none'),
    )
  const runaways = up.flatMap(n => n.runaways.map(r => ({ node: n.name, ...r })))
  L.push('', `## Runaway / long-running processes (${runaways.length})`, '')
  if (runaways.length) {
    L.push(
      '| node | pid | category | process | elapsed min | CPU % | why |',
      '|---|---|---|---|---|---|---|',
    )
    for (const r of runaways)
      L.push(
        `| ${r.node} | ${r.pid} | ${r.category} | ${r.label} | ${r.elapsedMin} | ${fmt(r.cpuPct)} | ${r.why} |`,
      )
  } else L.push('none')
  L.push(
    '',
    `## Logs (last 24h: ${logs.files.worker} worker, ${logs.files.merge} merge)`,
    '',
    `- PRE_ENQUEUE_CHECK: ${pe.checks} checks (${pe.skipped} skipped); lanes: ${hist(pe.lanes)}; FULL rate ${fmt(pe.fullRate, '%')}`,
    ...bySelector.map(([version, reasons]) => `- FULL reasons (${version}): ${hist(reasons)}`),
    `- typecheck seeds: ${hist(logs.typecheckSeed.counts)}; cold rate ${fmt(logs.typecheckSeed.coldRate, '%')}`,
    `- gate wall: p50 ${fmt(logs.gateWallS.p50, 's')}, p95 ${fmt(logs.gateWallS.p95, 's')} (n=${logs.gateWallS.n})`,
    '',
    `### Slowest test files (${logs.slowestTests.length} of ${logs.slowestTestsTotal})`,
    '',
  )
  const timingTable = (timings: SlowTestTiming[]) => {
    L.push('| test file | wall time | CPU-to-wall ratio | classification |', '|---|---:|---:|---|')
    for (const s of timings)
      L.push(`| ${s.file} | ${s.ms}ms | ${fmt(s.cpuToWallRatio)} | ${s.cpuClassification ?? '-'} |`)
  }
  if (logs.slowestTests.length) timingTable(logs.slowestTests)
  else L.push('none logged')
  if (logs.slowestMeasuredTests.length && logs.slowestTests.every(s => s.cpuToWallRatio === null)) {
    L.push('', '### Slowest test attempts with CPU measurements', '')
    timingTable(logs.slowestMeasuredTests)
  }
  L.push(
    '',
    '## Trend (vs previous run / 7-day mean)',
    '',
    '| metric | now | Δprev | 7d mean |',
    '|---|---|---|---|',
  )
  for (const x of trend)
    L.push(`| ${x.metric} | ${fmt(x.now)} | ${signed(x.delta)} | ${fmt(x.mean7d)} |`)
  L.push('', `## Warnings (${rec.warnings.length})`, '')
  for (const w of rec.warnings) L.push(`- ${w}`)
  if (!rec.warnings.length) L.push('none')
  return `${L.join('\n')}\n`
}

function atomicWrite(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.tmp-${process.pid}`
  writeFileSync(tmp, text)
  renameSync(tmp, path)
}

async function main(argv: string[]): Promise<number> {
  let values
  try {
    ;({ values } = parseArgs({
      args: argv,
      options: {
        out: { type: 'string', default: join(homedir(), 'runs', 'fleet-cpu-health.md') },
        history: { type: 'string', default: join(homedir(), 'runs', 'fleet-cpu-history.jsonl') },
        'local-only': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
      },
    }))
  } catch (e) {
    process.stderr.write(`fleet-cpu-profile: ${(e as Error).message}\n`)
    return 2
  }
  const now = Date.now()
  const warnings: string[] = []
  let pool: PoolNodeConfig[]
  try {
    pool = loadPoolConfig({ warn: (msg: string) => warnings.push(`pool: ${msg}`) })
  } catch (e) {
    process.stderr.write(`fleet-cpu-profile: pool registry: ${(e as Error).message}\n`)
    return 2
  }
  if (values['local-only']) pool = pool.filter(n => n.local)
  if (!pool.some(n => n.local)) pool = [{ name: 'local', local: true, interactive: true }, ...pool]
  const nodes = await Promise.all(pool.map(runCollector))
  for (const n of nodes) {
    if (!n.reachable) warnings.push(`node ${n.name}: ${n.error}`)
    else if (n.docker.status === 'unavailable')
      warnings.push(`node ${n.name}: docker ${n.docker.reason}`)
  }
  const state = resolveKovoStateDir()
  const logs = scanLogs(
    [join(state, 'worker-logs')],
    [join(state, 'merge-logs'), join(resolveKovoStatePath('gate'), 'merge-logs')],
    now,
    warnings,
  )
  const historyPath = resolve(values.history)
  const history = readHistory(historyPath, warnings)
  const metrics = metricsOf(nodes, logs)
  const rec: HistoryRecord = {
    schema: 1,
    at: new Date(now).toISOString(),
    metrics,
    nodes,
    logs,
    warnings,
  }
  const trend = trendOf(metrics, history, now)
  mkdirSync(dirname(historyPath), { recursive: true })
  appendFileSync(historyPath, `${JSON.stringify(rec)}\n`)
  atomicWrite(resolve(values.out), renderDashboard(rec, trend))
  if (values.json) process.stdout.write(`${JSON.stringify({ ...rec, trend }, null, 2)}\n`)
  else
    process.stdout.write(
      `fleet-cpu-profile: wrote ${resolve(values.out)} (+1 record -> ${historyPath})\n`,
    )
  return 0
}

process.exitCode = await main(process.argv.slice(2))
