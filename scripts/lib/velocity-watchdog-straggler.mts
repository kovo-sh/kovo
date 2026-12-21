/**
 * velocity-watchdog `critical_path_straggler` signal ($0, COUNCIL-WAVE-SPEED option (c) part 1): a running DAG job
 * that has gone `>= stragglerThresholdMs` (default 25m) since its start or last commit while `>= 2` downstream jobs
 * wait on it is a critical-path blocker worth a checkpoint or a split.
 *
 * `detectCriticalPathStragglers` is pure (live DAG views in, findings out) so `bottleneck-radar.mts` can reuse it.
 * Downstream = every node reachable from the running job through `dependsOn` / `leaseWait` (same run; `pending`
 * waiters only: a started node already passed them) or a cross-DAG `afterBranches` entry naming the job's branch as
 * `agents/<stream>` or bare `<stream>` (kovo-dispatch-lease-queue `branchCandidates`, the waiter's own resolution).
 * An `afterBranches` waiter counts while `pending` or `active`: a started node parked in `queueWait` is persisted as
 * `active` (kovo-dispatch-dag-inbox `statusOf`). Transitive: a waiter's waiters are blocked by the same straggler.
 * A job with no attested start time is never flagged (no evidence, no finding).
 *
 * `scanCriticalPathStragglers` is the watchdog's reader: live (`!closed`, owner pid alive) runs from
 * `<state>/dag-runs/<run>/meta.json` (shape-checked by `readDagRunMeta`), enriched with `startedAt` from the worker
 * registry row of the job's stream and `lastCommitAt` from that worker worktree's `HEAD` committer time.
 */
import { spawnSync } from 'node:child_process'
import { lstatSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { type BootIdentity, sameOwner } from './boot-safe-lock.mts'
import { readDagRunMeta } from './kovo-dispatch-dag-inbox.mts'
import { branchCandidates } from './kovo-dispatch-lease-queue.mts'

/** Default straggler trip point: 25 minutes without a commit on a job others wait for. */
export const CRITICAL_PATH_STRAGGLER_THRESHOLD_MS = 25 * 60 * 1000
const MIN_BLOCKED_DOWNSTREAM = 2
const RUNNING = 'active'
const WAITING = 'pending'
const HINT = 'checkpoint or split critical-path blocker'

type Instant = number | string | null | undefined

export interface StragglerDagNode {
  id: string
  stream: string | null
  status: string
  dependsOn: readonly string[]
  leaseWait?: readonly string[]
  afterBranches: readonly string[]
  startedAt?: Instant
  lastCommitAt?: Instant
}

export interface StragglerDagRun {
  runId: string
  closed?: boolean
  nodes: readonly StragglerDagNode[]
}

export interface CriticalPathStraggler {
  kind: 'CRITICAL_PATH_STRAGGLER'
  runId: string
  jobId: string
  stream: string | null
  elapsedMin: number
  blockedDownstreamCount: number
  /** Same-run waiters by node id; cross-run (`afterBranches`) waiters as `<runId>/<id>`. */
  blockedIds: string[]
  hint: string
}

const toMs = (v: Instant): number | null => {
  const ms = typeof v === 'number' ? v : typeof v === 'string' ? Date.parse(v) : Number.NaN
  return Number.isFinite(ms) ? ms : null
}
const keyOf = (runId: string, id: string) => `${runId}\0${id}`

export function detectCriticalPathStragglers(
  dagRuns: readonly StragglerDagRun[],
  nowMs: number,
  opts: { stragglerThresholdMs?: number } = {},
): CriticalPathStraggler[] {
  const thresholdMs = opts.stragglerThresholdMs ?? CRITICAL_PATH_STRAGGLER_THRESHOLD_MS
  const live = dagRuns.filter(r => !r.closed)
  // upstream node key -> waiting node keys; branch `agents/<stream>` -> node keys carrying that stream.
  const waiters = new Map<string, Set<string>>()
  const byBranch = new Map<string, string[]>()
  const label = new Map<string, { runId: string; id: string }>()
  const link = (up: string, down: string) => {
    const set = waiters.get(up) ?? new Set<string>()
    waiters.set(up, set.add(down))
  }
  for (const run of live) {
    for (const n of run.nodes) {
      const k = keyOf(run.runId, n.id)
      label.set(k, { runId: run.runId, id: n.id })
      if (n.stream)
        byBranch.set(`agents/${n.stream}`, [...(byBranch.get(`agents/${n.stream}`) ?? []), k])
    }
  }
  for (const run of live) {
    for (const n of run.nodes) {
      const down = keyOf(run.runId, n.id)
      if (n.status === WAITING)
        for (const up of [...n.dependsOn, ...(n.leaseWait ?? [])]) link(keyOf(run.runId, up), down)
      if (n.status !== WAITING && n.status !== RUNNING) continue
      for (const branch of n.afterBranches) {
        for (const ref of branchCandidates(branch))
          for (const up of byBranch.get(ref) ?? []) if (up !== down) link(up, down)
      }
    }
  }
  const findings: CriticalPathStraggler[] = []
  for (const run of live) {
    for (const n of run.nodes) {
      if (n.status !== RUNNING) continue
      const anchors = [toMs(n.startedAt), toMs(n.lastCommitAt)].filter(
        (m): m is number => m !== null,
      )
      if (anchors.length === 0) continue
      const elapsedMs = nowMs - Math.max(...anchors)
      if (elapsedMs < thresholdMs) continue
      const root = keyOf(run.runId, n.id)
      const blocked = new Set<string>()
      const queue = [root]
      for (let i = 0; i < queue.length; i++) {
        for (const w of waiters.get(queue[i]!) ?? []) {
          if (w === root || blocked.has(w)) continue
          blocked.add(w)
          queue.push(w)
        }
      }
      if (blocked.size < MIN_BLOCKED_DOWNSTREAM) continue
      const blockedIds = [...blocked].map(k => {
        const l = label.get(k)!
        return l.runId === run.runId ? l.id : `${l.runId}/${l.id}`
      })
      findings.push({
        kind: 'CRITICAL_PATH_STRAGGLER',
        runId: run.runId,
        jobId: n.id,
        stream: n.stream,
        elapsedMin: Math.floor(elapsedMs / 60_000),
        blockedDownstreamCount: blocked.size,
        blockedIds,
        hint: HINT,
      })
    }
  }
  return findings
}

/** One worker-registry row as the watchdog reconciled it (keyed by stream). */
export interface StragglerRegistryRow {
  stream?: string
  worktree?: string
  startedAt?: string
  status?: string
}

export interface StragglerScanOptions {
  dagRunsDir: string
  registryRows: readonly StragglerRegistryRow[]
  nowMs: number
  /** The owner probe, judged with the run's recorded boot identity (null = pre-boot-id meta: the PID probe). */
  isAlive: (pid: number, owner: BootIdentity | null) => boolean
  stragglerThresholdMs: number
  /** HEAD committer time (ms) of a worker worktree; null when the worktree is gone. */
  commitProbe?: (worktree: string) => number | null
}

export interface CriticalPathStragglerSignal {
  signal: 'critical_path_straggler'
  job: string
  code: 'CRITICAL_PATH_STRAGGLER'
  elapsedSec: number
  turns: null
  detail: Omit<CriticalPathStraggler, 'kind'> & { thresholdMin: number }
}

const missing = (err: unknown) => {
  const code = (err as NodeJS.ErrnoException)?.code
  return code === 'ENOENT' || code === 'ENOTDIR'
}

/** `git -C <worktree> log -1 --format=%ct HEAD` in ms; null when the worktree no longer exists. */
export function gitHeadCommitMs(worktree: string): number | null {
  try {
    lstatSync(worktree)
  } catch (err) {
    if (missing(err)) return null
    throw err
  }
  const r = spawnSync('git', ['-C', worktree, 'log', '-1', '--format=%ct', 'HEAD'], {
    encoding: 'utf8',
  })
  if (r.error)
    throw new Error(
      `git unavailable: ${(r.error as NodeJS.ErrnoException).code ?? r.error.message}`,
    )
  if (r.status !== 0)
    throw new Error(`git log in ${worktree} exited ${r.status}: ${String(r.stderr).trim()}`)
  const sec = Number.parseInt(r.stdout.trim(), 10)
  if (!Number.isFinite(sec)) throw new Error(`git log in ${worktree}: unparsable committer time`)
  return sec * 1000
}

/** Live DAG runs under `dagRunsDir`, enriched from the registry, mapped to watchdog signals. */
export function scanCriticalPathStragglers(o: StragglerScanOptions): CriticalPathStragglerSignal[] {
  let names: string[]
  try {
    names = readdirSync(o.dagRunsDir).sort()
  } catch (err) {
    if (missing(err)) return []
    throw err
  }
  const probe = o.commitProbe ?? gitHeadCommitMs
  const rowByStream = new Map(
    o.registryRows.filter(r => r.status === 'running' && r.stream).map(r => [r.stream!, r]),
  )
  const runs: StragglerDagRun[] = []
  for (const name of names) {
    if (name.startsWith('.')) continue // mid-init (published by rename)
    const read = readDagRunMeta(join(o.dagRunsDir, name))
    if (!read.ok) {
      if (read.why === 'no meta.json') continue
      throw new Error(`dag run ${name}: ${read.why}`)
    }
    const { meta } = read
    if (meta.closed || !o.isAlive(meta.pid, meta.owner) || !sameOwner(meta.pid, meta.owner))
      continue // boot-safe
    const nodes = meta.nodes.map(n => {
      const row = n.status === RUNNING && n.stream ? rowByStream.get(n.stream) : undefined
      if (!row) return n
      const lastCommitAt = row.worktree ? probe(row.worktree) : null
      return { ...n, startedAt: row.startedAt ?? null, lastCommitAt }
    })
    runs.push({ runId: meta.runId, closed: meta.closed, nodes })
  }
  const thresholdMin = Math.round(o.stragglerThresholdMs / 60_000)
  return detectCriticalPathStragglers(runs, o.nowMs, {
    stragglerThresholdMs: o.stragglerThresholdMs,
  }).map(({ kind: _kind, ...f }) => ({
    signal: 'critical_path_straggler',
    job: f.stream ?? `${f.runId}/${f.jobId}`,
    code: 'CRITICAL_PATH_STRAGGLER',
    elapsedSec: f.elapsedMin * 60,
    turns: null,
    detail: { ...f, thresholdMin },
  }))
}
