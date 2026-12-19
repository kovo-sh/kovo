/**
 * run-batch-report: run-batch's end-of-batch reporting — per-job log tails and status lines, the summary table,
 * the batch exit code, and the per-job env handed to `--on-job-done` hooks and pool-placed jobs.
 *
 * Pure helpers over the batch's job records (scripts/run-batch.mjs owns launching, pacing and teardown and
 * re-exports these, so callers keep importing them from run-batch.mjs).
 */

import { closeSync, openSync, readSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { resolveLocalPath } from './lib/kovo-paths.mts'

type Env = Record<string, string | undefined>

/** The slice of a run-batch job record the reporting helpers read. */
export type ReportJob = {
  readonly name: string
  readonly state?: string
  readonly exit?: number
  readonly startedAt?: number
  readonly endedAt?: number
  readonly last?: string
  readonly tail?: string
  readonly logPath?: string
  readonly node?: string
}

export type ReportNode = { readonly name: string; readonly host?: string; readonly local?: boolean }

export type TableOptions = {
  readonly exitCode?: number
  readonly startedAt?: number
  readonly now?: number
  readonly logDir?: string
  readonly reason?: string
  readonly pool?: string
}

export const HANDOFF_EXIT_CODE = 42
export const FAILED_TAIL_LINES = 10
const STATUS_LINE_RE = /^(?:\[[\w.-]+\] DONE\b|merge-stream: [A-Z_]+\b)/

export function resolveLogDir(opts: { readonly logDir?: string }, env: Env = process.env): string {
  if (opts.logDir) return resolve(opts.logDir)
  if (env.KOVO_DISPATCH_LOG_DIR?.trim()) return resolve(env.KOVO_DISPATCH_LOG_DIR.trim())
  return join(resolveLocalPath('state', { node: null, env }), 'worker-logs')
}

/** Batch exit code: first failing code; else 42 if any handoff; else 0. */
export function batchExitCode(jobs: readonly ReportJob[]): number | undefined {
  const done = jobs
    .filter(j => j.state === 'done')
    .sort((a, b) => (a.endedAt as number) - (b.endedAt as number))
  const failed = done.find(j => j.exit !== 0 && j.exit !== HANDOFF_EXIT_CODE)
  if (failed) return failed.exit
  if (done.some(j => j.exit === HANDOFF_EXIT_CODE)) return HANDOFF_EXIT_CODE
  return 0
}

/** Read at most the last `maxBytes` of a file as UTF-8 (never loads huge logs whole). */
export function readTail(path: string, maxBytes = 65536): string {
  let fd: number | undefined
  try {
    const size = statSync(path).size
    const start = Math.max(0, size - maxBytes)
    const buf = Buffer.alloc(size - start)
    fd = openSync(path, 'r')
    readSync(fd, buf, 0, buf.length, start)
    return buf.toString('utf8')
  } catch {
    return ''
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

function nonEmptyLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map(l => l.trimEnd())
    .filter(l => l.trim())
}

/** Status line of a log: last `[x] DONE …` / `merge-stream: STATUS …` line, else the last non-empty line. */
export function statusLine(text: string): string {
  const lines = nonEmptyLines(text)
  for (let i = lines.length - 1; i >= 0; i--) if (STATUS_LINE_RE.test(lines[i])) return lines[i]
  return lines.at(-1) ?? ''
}

export function formatDuration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`
}

function clip(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s
}

/** Render the final summary (header line, aligned table, failed-job tails). */
export function formatTable(
  jobs: readonly ReportJob[],
  { exitCode, startedAt, now = Date.now(), logDir, reason, pool }: TableOptions = {},
): string {
  const count = (pred: (j: ReportJob) => boolean) => jobs.filter(pred).length
  const ok = count(j => j.state === 'done' && j.exit === 0)
  const handoff = count(j => j.state === 'done' && j.exit === HANDOFF_EXIT_CODE)
  const failed = count(j => j.state === 'done' && j.exit !== 0 && j.exit !== HANDOFF_EXIT_CODE)
  const other = (state: string) => count(j => j.state === state)
  const header =
    `[run-batch] ${reason ? `${reason} ` : ''}DONE jobs=${jobs.length} ok=${ok} failed=${failed} handoff=${handoff}` +
    `${other('killed') ? ` killed=${other('killed')}` : ''}${other('running') ? ` running=${other('running')}` : ''}` +
    `${other('pending') ? ` skipped=${other('pending')}` : ''} exit=${exitCode} dur=${formatDuration(now - (startedAt as number))} logs=${logDir}` +
    (pool ? ` pool=${pool} nodes=${poolPlacementSummary(jobs) || '-'}` : '')
  const rows = jobs.map(j => {
    const exit =
      j.state === 'done' ? String(j.exit) : j.state === 'pending' ? 'skipped' : (j.state as string)
    const dur = j.startedAt ? formatDuration((j.endedAt ?? now) - j.startedAt) : '-'
    return [j.name, exit, dur, clip(j.last || '-', 240), j.logPath ?? '-']
  })
  const head = ['NAME', 'EXIT', 'DUR', 'LAST', 'LOG']
  const widths = head.map((h, c) =>
    c >= 3 ? 0 : Math.max(h.length, ...rows.map(r => r[c].length)),
  )
  const fmt = (r: string[]) =>
    r.map((cell, c) => (c >= 3 ? cell : cell.padEnd(widths[c]))).join('  ')
  const out = [header, fmt(head), ...rows.map(fmt)]
  for (const j of jobs) {
    if (j.state !== 'done' || j.exit === 0 || j.exit === HANDOFF_EXIT_CODE) continue
    out.push(`--- ${j.name} (exit ${j.exit}) last ${FAILED_TAIL_LINES} lines:`)
    for (const l of nonEmptyLines(j.tail ?? '').slice(-FAILED_TAIL_LINES))
      out.push(`  ${clip(l, 240)}`)
  }
  return `${out.join('\n')}\n`
}

/** `local:3,kovo-worker-1:2` (jobs launched per node, pool order of first launch). */
export function poolPlacementSummary(jobs: readonly ReportJob[]): string {
  const counts = new Map<string, number>()
  for (const j of jobs) if (j.node) counts.set(j.node, (counts.get(j.node) ?? 0) + 1)
  return [...counts].map(([n, c]) => `${n}:${c}`).join(',')
}

/** The immediate stderr line for a dispatch-worker handoff (exit 42). */
export function handoffLine(job: ReportJob): string {
  const dur = formatDuration((job.endedAt ?? Date.now()) - (job.startedAt ?? Date.now()))
  return `[run-batch] HANDOFF_IMMEDIATE job=${job.name} exit=${job.exit} dur=${dur} log=${job.logPath}\n`
}

/** Env passed to the --on-job-done hook. */
export function jobDoneEnv(job: ReportJob, env: Env = process.env): Env {
  const durMs = Math.max(
    0,
    (job.endedAt ?? Date.now()) - (job.startedAt ?? job.endedAt ?? Date.now()),
  )
  return {
    ...env,
    JOB_NAME: job.name,
    JOB_EXIT: String(job.exit),
    JOB_LOG: job.logPath ?? '',
    JOB_DUR_SEC: String(Math.round(durMs / 1000)),
    ...(job.node ? { JOB_NODE: job.node } : {}),
  }
}

/** Env added to a pool-placed job. */
export function poolJobEnv(node: ReportNode, kind: string): Record<string, string> {
  return {
    KOVO_POOL_NODE: node.name,
    KOVO_POOL_HOST: node.local ? '' : (node.host ?? node.name),
    KOVO_POOL_REMOTE: node.local ? '0' : '1',
    KOVO_POOL_JOB_KIND: kind,
  }
}
