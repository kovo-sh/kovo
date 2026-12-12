#!/usr/bin/env node
/**
 * fleet-metrics — `$0`, `<1s` local fleet telemetry (PREFLIGHT-AND-TELEMETRY-AUTOMATIONS: d).
 *
 * Ranks the ACTUAL failure / repair causes and per-node throughput of dispatched jobs from local state only
 * (zero network / SSH / LLM calls), so fleet automations are chosen from data instead of anecdotes:
 *
 *   <state>/worker-logs/kovo-dispatch-<ts>-<pid>-<salt>.log  coordinator transcripts (kovo-dispatch.mjs
 *       runCompactDispatch): the `STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG` job table
 *       (kovo-dispatch-results.mjs formatSummary) plus the `[kovo-dispatch] AUTO_REPAIR[_STOP] job=<s> reason=<r>`,
 *       `DAG_LEASE_VIOLATION`, `PRE_ENQUEUE_FAIL job=<s> reason=<r>` lines and the `--dag` `ID | KIND | ...` table
 *       (formatDagSummary; only `cmd` nodes are read from it, job nodes already have a STREAM row).
 *   <state>/dag-runs/<run-id>/meta.json  per-run node status tallies (kovo-dispatch-dag-inbox.mts).
 *
 * Reasons come from the SHARED classifiers (classifyMergeFailure / preEnqueueVerdict / the auto-repair verdict
 * already printed by the dispatcher) and are folded into fixed buckets; anything unmapped is `other` with its
 * reason kept under `reasons`. Duration of a job = its job log's mtime minus the start stamp in the log name;
 * when that log is gone (GC / remote) the coordinator transcript's own span is used (`durationFallbacks`).
 * Wasted minutes: a failed job wastes its whole duration; a job that landed after N repairs wastes N/(N+1) of it.
 *
 *   node scripts/fleet-metrics.mts [--since-hours 24] [--state-dir <dir>] [--json]
 *
 * Exit 0 (also on an empty / missing state dir); 2 on a malformed flag. Unreadable files are reported under
 * `warnings`, never dropped silently.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'
import { preEnqueueVerdict } from './lib/merge-gate-phases.mts'

const sibling = (rel: string) => new URL(rel, import.meta.url).href
const results = (await import(sibling('./lib/kovo-dispatch-results.mjs'))) as {
  classifyMergeFailure(text: string): { repairable: boolean; reason: string }
  statusForExit(exit: number): string
}
const { KERNEL_REVIEW_FAILED } = (await import(
  sibling('./lib/kovo-dispatch-kernel-review.mjs')
)) as { KERNEL_REVIEW_FAILED: string }

export const FAILURE_BUCKETS = [
  'lease-violation',
  'preflight-fast-test',
  'tsc-error',
  'oxfmt',
  'unwired-export',
  'kernel-review-reject',
  'timeout',
  'ssh-infra',
  'other',
] as const
export type FailureBucket = (typeof FAILURE_BUCKETS)[number]

/** Shared-classifier reason (merge-gate-phases / classifyMergeFailure vocabulary) -> bucket; the rest is `other`. */
const REASON_BUCKET: ReadonlyMap<string, FailureBucket> = new Map([
  ['fast-test', 'preflight-fast-test'],
  ['tsc', 'tsc-error'],
  ['oxfmt', 'oxfmt'],
  ['unwired', 'unwired-export'],
  ['kernel-review', 'kernel-review-reject'],
])

const MS_PER_HOUR = 3_600_000
const MS_PER_MIN = 60_000
/** ssh(1) exits 255 on its own connection / transport errors (never the remote command's code). */
const SSH_TRANSPORT_EXIT = 255
const COORDINATOR_LOG_RE = /^kovo-dispatch-\d{8}T\d{6,9}Z-\d+-[a-z0-9]+\.log$/
const NAME_STAMP_RE = /-(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(\d{3})?Z-/
const STREAM_HEADER = 'STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG'
const DAG_HEADER = 'ID | KIND | STATUS | EXIT | REPAIRED | DETAIL'
/** `AUTO_REPAIR` (worker re-dispatch), `AUTO_REPAIR_OXFMT` ($0 reformat), `AUTO_REPAIR_STOP` (gave up). */
const REPAIR_RE = /^\[kovo-dispatch\] AUTO_REPAIR(_STOP|_OXFMT)? job=(\S+)(?: .*?\breason=(\S+))?/
const PRE_ENQUEUE_RE = /\bPRE_ENQUEUE_FAIL job=(\S+) reason=(\S+)/
const LEASE_RE = /\bDAG_LEASE_VIOLATION (?:job|id)=(\S+)/
const REPAIRED_RE = /\brepaired=(\d+)\b/
/** OpenSSH client transport errors as printed on the job tail (the remote leg of a pool placement). */
const SSH_ERROR_RE =
  /^\s*ssh: |Connection (?:refused|timed out|reset by peer|closed by)|kex_exchange_identification|Host key verification failed|Could not resolve hostname/

interface JobRecord {
  stream: string
  node: string
  exit: number
  status: string
  tail: string[]
  repaired: number
  durationMs: number
  fromSpan: boolean
  log: string
  /** Every coordinator line naming this job (`job=` / `id=` / `stream=` / `agents/` token). */
  context: string[]
}
interface BucketStat {
  bucket: FailureBucket
  jobs: number
  wastedMin: number
  reasons: Record<string, number>
}
export interface NodeStat {
  node: string
  jobs: number
  ok: number
  clean: number
  cleanRate: number
  medianMin: number
}
export interface FleetMetrics {
  windowHours: number
  sinceMs: number
  nowMs: number
  stateDir: string
  sources: { dispatchLogs: number; dagRuns: number; durationFallbacks: number }
  jobs: { total: number; ok: number; failed: number; repaired: number; firstTryClean: number }
  wastedMin: number
  buckets: BucketStat[]
  nodes: NodeStat[]
  dag: { runs: number; nodes: Record<string, number> }
  warnings: string[]
}

const round = (n: number, d = 1) => Number(n.toFixed(d))
const errText = (err: unknown) =>
  err instanceof Error ? ((err as NodeJS.ErrnoException).code ?? err.message) : String(err)

function median(values: number[]): number {
  const s = [...values].sort((a, b) => a - b)
  const mid = Math.floor(s.length / 2)
  return !s.length ? 0 : s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2
}

/** Start stamp (`YYYYMMDDTHHMMSS[mmm]Z`) embedded in a dispatch / run-batch log name, or null. */
export function logNameStartMs(name: string): number | null {
  const m = NAME_STAMP_RE.exec(name)
  if (!m) return null
  const [, y, mo, d, h, mi, s, ms] = m
  return Date.UTC(+y, +mo - 1, +d, +h, +mi, +s, ms ? +ms : 0)
}

/** True when `line` names `stream` as a whole `job=` / `id=` (DAG node) / `stream=` / `agents/` token. */
function mentions(line: string, stream: string): boolean {
  for (const key of [`job=${stream}`, `id=${stream}`, `stream=${stream}`, `agents/${stream}`]) {
    let at = line.indexOf(key)
    while (at !== -1) {
      const next = line[at + key.length]
      const prev = at === 0 ? ' ' : line[at - 1]
      if ((next === undefined || /[\s),;]/.test(next)) && /[\s(=:/]/.test(prev)) return true
      at = line.indexOf(key, at + 1)
    }
  }
  return false
}

/** Job duration from its own log (mtime - name stamp); null when the log is unavailable. */
function jobLogDurationMs(log: string): number | null {
  const start = logNameStartMs(log)
  if (start === null || !log.startsWith('/') || !existsSync(log)) return null
  return Math.max(0, statSync(log).mtimeMs - start)
}

/** This job's auto-repair events in log order (`_OXFMT` carries no reason=: it is the oxfmt fix by definition). */
function repairEvents(
  job: Pick<JobRecord, 'stream' | 'context'>,
): { stop: boolean; reason: string }[] {
  return job.context.flatMap(l => {
    const m = REPAIR_RE.exec(l)
    if (!m || m[2] !== job.stream) return []
    return [{ stop: m[1] === '_STOP', reason: m[3] ?? (m[1] === '_OXFMT' ? 'oxfmt' : 'unknown') }]
  })
}

/** Every final job row of one coordinator transcript (last row per stream wins: repairs re-print it). */
function parseCoordinatorLog(text: string, spanMs: number): JobRecord[] {
  const lines = text.split('\n')
  const rows = new Map<string, JobRecord>()
  let table: 'stream' | 'dag' | null = null
  let last: JobRecord | null = null
  for (const line of lines) {
    if (line === STREAM_HEADER || line === DAG_HEADER) {
      table = line === STREAM_HEADER ? 'stream' : 'dag'
      last = null
      continue
    }
    if (table === 'stream' && line.startsWith('    ') && last) {
      last.tail.push(line.trim())
      continue
    }
    const cells = line.split(' | ')
    if (table === 'stream' && cells.length >= 7 && /^-?\d+$/.test(cells[4])) {
      const log = cells.at(-1) ?? '-'
      const own = jobLogDurationMs(log)
      last = {
        stream: cells[0],
        node: cells[3],
        exit: Number(cells[4]),
        status: cells.slice(5, -1).join(' | '),
        tail: [],
        repaired: Number(REPAIRED_RE.exec(cells.slice(5, -1).join(' '))?.[1] ?? 0),
        durationMs: own ?? spanMs,
        fromSpan: own === null,
        log,
        context: [],
      }
      rows.set(last.stream, last)
    } else if (table === 'dag' && cells.length === 6 && cells[1] === 'cmd') {
      // `cmd` nodes have no STREAM row; job nodes do (formatSummary runs per node before DAG_DONE).
      if (!rows.has(cells[0]) && cells[2] !== 'ok' && !cells[2].startsWith('skipped'))
        rows.set(cells[0], {
          stream: cells[0],
          node: 'local',
          exit: Number(cells[3]) || 1,
          status: cells[5],
          tail: [],
          repaired: Number(cells[4]) || 0,
          durationMs: spanMs,
          fromSpan: true,
          log: '-',
          context: [],
        })
      last = null
    } else {
      table = null
      last = null
    }
  }
  const records = [...rows.values()]
  for (const r of records) {
    r.context = lines.filter(l => mentions(l, r.stream))
    r.repaired = Math.max(r.repaired, repairEvents(r).filter(e => !e.stop).length)
  }
  return records
}

/** Bucket + the underlying shared reason of one failed (or repaired-then-landed) job. */
export function classifyJob(
  job: Pick<JobRecord, 'stream' | 'exit' | 'status' | 'tail' | 'context'>,
): { bucket: FailureBucket; reason: string } {
  const text = [job.status, ...job.tail, ...job.context].join('\n')
  const failed = job.exit !== 0
  const exitStatus = failed ? results.statusForExit(job.exit) : 'clean'
  if (LEASE_RE.test(text) || job.status.includes('lease-violation'))
    return { bucket: 'lease-violation', reason: 'lease-violation' }
  if (exitStatus === 'timeout' || job.status.startsWith('cmd-timeout'))
    return { bucket: 'timeout', reason: exitStatus === 'timeout' ? 'timeout' : 'cmd-timeout' }
  if (
    exitStatus === 'pool-unavailable' ||
    job.exit === SSH_TRANSPORT_EXIT ||
    job.tail.some(l => SSH_ERROR_RE.test(l))
  )
    return { bucket: 'ssh-infra', reason: exitStatus === 'failed' ? 'ssh-transport' : exitStatus }
  const verdict = (reason: string) => ({ bucket: REASON_BUCKET.get(reason) ?? 'other', reason })
  const repairs = repairEvents(job)
  const repair = failed ? repairs.at(-1) : repairs[0]
  if (repair) return verdict(repair.reason)
  const pre = job.context.map(l => PRE_ENQUEUE_RE.exec(l)).findLast(m => m?.[1] === job.stream)
  if (pre) return verdict(preEnqueueVerdict(pre[2]).reason)
  if (job.status.startsWith(KERNEL_REVIEW_FAILED)) return verdict('kernel-review')
  const shared = results.classifyMergeFailure(text).reason
  if (shared !== 'unknown') return verdict(shared)
  return { bucket: 'other', reason: job.status.split(/\s/, 1)[0] || exitStatus }
}

function readJson(path: string, warnings: string[]): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    warnings.push(`${path}: ${errText(err)}`)
    return null
  }
}

function listDir(dir: string, warnings: string[]): string[] {
  if (!existsSync(dir)) return []
  try {
    return readdirSync(dir)
  } catch (err) {
    warnings.push(`${dir}: ${errText(err)}`)
    return []
  }
}

function dagSummary(dir: string, sinceMs: number, warnings: string[]): FleetMetrics['dag'] {
  const out: FleetMetrics['dag'] = { runs: 0, nodes: {} }
  for (const id of listDir(dir, warnings)) {
    const metaPath = join(dir, id, 'meta.json')
    if (!existsSync(metaPath)) continue
    const meta = readJson(metaPath, warnings) as {
      startTs?: number
      closedTs?: number | null
      nodes?: { status?: string }[]
    } | null
    if (!meta || !Array.isArray(meta.nodes) || typeof meta.startTs !== 'number') {
      if (meta) warnings.push(`${metaPath}: malformed meta.json`)
      continue
    }
    if ((meta.closedTs ?? meta.startTs) < sinceMs) continue
    out.runs++
    for (const n of meta.nodes) {
      const s = typeof n.status === 'string' ? n.status : 'unknown'
      out.nodes[s] = (out.nodes[s] ?? 0) + 1
    }
  }
  return out
}

export function summarizeFleetMetrics({
  stateDir,
  sinceHours = 24,
  nowMs = Date.now(),
}: {
  stateDir: string
  sinceHours?: number
  nowMs?: number
}): FleetMetrics {
  const sinceMs = nowMs - sinceHours * MS_PER_HOUR
  const warnings: string[] = []
  const logDir = join(stateDir, 'worker-logs')
  const jobs: JobRecord[] = []
  let dispatchLogs = 0
  for (const name of listDir(logDir, warnings)) {
    if (!COORDINATOR_LOG_RE.test(name)) continue
    const path = join(logDir, name)
    let mtimeMs: number
    let text: string
    try {
      mtimeMs = statSync(path).mtimeMs
      if (mtimeMs < sinceMs) continue
      text = readFileSync(path, 'utf8')
    } catch (err) {
      warnings.push(`${path}: ${errText(err)}`)
      continue
    }
    dispatchLogs++
    const span = Math.max(0, mtimeMs - (logNameStartMs(name) ?? mtimeMs))
    jobs.push(...parseCoordinatorLog(text, span))
  }

  const buckets = new Map<FailureBucket, BucketStat>(
    FAILURE_BUCKETS.map(b => [b, { bucket: b, jobs: 0, wastedMin: 0, reasons: {} }]),
  )
  for (const job of jobs.filter(j => j.exit !== 0 || j.repaired > 0)) {
    const { bucket, reason } = classifyJob(job)
    const stat = buckets.get(bucket) as BucketStat
    const wastedMs =
      job.exit !== 0 ? job.durationMs : (job.durationMs * job.repaired) / (job.repaired + 1)
    stat.jobs++
    stat.wastedMin += wastedMs / MS_PER_MIN
    stat.reasons[reason] = (stat.reasons[reason] ?? 0) + 1
  }
  const ranked = [...buckets.values()]
    .map(b => ({ ...b, wastedMin: round(b.wastedMin) }))
    .sort(
      (a, b) => b.jobs - a.jobs || b.wastedMin - a.wastedMin || a.bucket.localeCompare(b.bucket),
    )

  const byNode = new Map<string, JobRecord[]>()
  for (const j of jobs) byNode.set(j.node, [...(byNode.get(j.node) ?? []), j])
  const nodes = [...byNode.entries()]
    .map(([node, list]) => {
      const ok = list.filter(j => j.exit === 0).length
      const clean = list.filter(j => j.exit === 0 && j.repaired === 0).length
      return {
        node,
        jobs: list.length,
        ok,
        clean,
        cleanRate: round(clean / list.length, 3),
        medianMin: round(median(list.map(j => j.durationMs)) / MS_PER_MIN),
      }
    })
    .sort((a, b) => b.jobs - a.jobs || a.node.localeCompare(b.node))

  const ok = jobs.filter(j => j.exit === 0).length
  const dag = dagSummary(join(stateDir, 'dag-runs'), sinceMs, warnings)
  return {
    windowHours: sinceHours,
    sinceMs,
    nowMs,
    stateDir,
    sources: {
      dispatchLogs,
      dagRuns: dag.runs,
      durationFallbacks: jobs.filter(j => j.fromSpan).length,
    },
    jobs: {
      total: jobs.length,
      ok,
      failed: jobs.length - ok,
      repaired: jobs.filter(j => j.repaired > 0).length,
      firstTryClean: jobs.filter(j => j.exit === 0 && j.repaired === 0).length,
    },
    wastedMin: round(ranked.reduce((n, b) => n + b.wastedMin, 0)),
    buckets: ranked,
    nodes,
    dag,
    warnings,
  }
}

/** The `<= 18`-line text report (full detail stays in `--json`). */
export function formatFleetMetrics(m: FleetMetrics): string {
  const dagNodes = Object.entries(m.dag.nodes)
    .map(([s, n]) => `${s}=${n}`)
    .join(' ')
  const lines = [
    `fleet-metrics: window=${m.windowHours}h jobs=${m.jobs.total} ok=${m.jobs.ok} failed=${m.jobs.failed} ` +
      `repaired=${m.jobs.repaired} wasted=${m.wastedMin}m logs=${m.sources.dispatchLogs} ` +
      `dag_runs=${m.dag.runs}${dagNodes ? ` (${dagNodes})` : ''}${m.warnings.length ? ` warnings=${m.warnings.length}` : ''}`,
  ]
  const hit = m.buckets.filter(b => b.jobs > 0)
  if (hit.length) {
    lines.push(`${'FAILURE BUCKET'.padEnd(22)}${'JOBS'.padStart(6)}${'WASTED_MIN'.padStart(12)}`)
    for (const b of hit)
      lines.push(
        `${b.bucket.padEnd(22)}${String(b.jobs).padStart(6)}${b.wastedMin.toFixed(1).padStart(12)}`,
      )
  } else lines.push('no failed or repaired jobs in window')
  if (m.nodes.length) {
    const head = `${'NODE'.padEnd(22)}${'JOBS'.padStart(6)}${'CLEAN%'.padStart(8)}${'MEDIAN_MIN'.padStart(12)}`
    lines.push(head)
    const room = 18 - lines.length
    const shown = m.nodes.length > room ? m.nodes.slice(0, room - 1) : m.nodes
    for (const n of shown)
      lines.push(
        `${n.node.padEnd(22)}${String(n.jobs).padStart(6)}` +
          `${(n.cleanRate * 100).toFixed(0).padStart(8)}${n.medianMin.toFixed(1).padStart(12)}`,
      )
    if (shown.length < m.nodes.length)
      lines.push(`+${m.nodes.length - shown.length} more node(s): see --json`)
  }
  return `${lines.join('\n')}\n`
}

function main(): void {
  let values: { 'since-hours'?: string; 'state-dir'?: string; json?: boolean }
  try {
    ;({ values } = parseArgs({
      options: {
        'since-hours': { type: 'string' },
        'state-dir': { type: 'string' },
        json: { type: 'boolean' },
      },
      strict: true,
    }))
  } catch (err) {
    process.stderr.write(`fleet-metrics: ${errText(err)}\n`)
    process.exit(2)
  }
  const sinceHours = values['since-hours'] === undefined ? 24 : Number(values['since-hours'])
  if (!Number.isFinite(sinceHours) || sinceHours <= 0) {
    process.stderr.write(`fleet-metrics: --since-hours must be a positive number\n`)
    process.exit(2)
  }
  const stateDir = resolve(values['state-dir'] ?? resolveKovoStateDir(process.env))
  const m = summarizeFleetMetrics({ stateDir, sinceHours })
  process.stdout.write(values.json ? `${JSON.stringify(m, null, 2)}\n` : formatFleetMetrics(m))
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
