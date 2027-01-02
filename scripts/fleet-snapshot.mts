#!/usr/bin/env node
// @coord-callable: read fleet worker and queue snapshot
/**
 * fleet-snapshot (FLEET-OPS-AUTOMATIONS: c): one `$0`, local-only call that prints the whole fleet status --
 * pool load per node, live `--dag` runs, merge-train queue depth, `main-red.lock`, `origin/main`, and the optional
 * wave ledger -- as a fixed ~11-line readout, or the full document with `--json`.
 *
 * Every section reads local state through the same readers its writers use (no SSH, no network, no gh):
 *   pool       loadPoolConfig (pool-registry.mts) + readLeaseSnapshot (pool-leases.mjs: live leases, dead owners pruned)
 *              + online core capacity from the scheduler probe journal (cluster-capacity.mts readClusterCapacity)
 *   dag        `<state>/dag-runs/<run-id>/meta.json` (kovo-dispatch-dag-inbox.mts); live = !closed && pid alive
 *   train      queuePath + readQueue (merge-train-queue.mjs; corrupt schema is an error, never an empty queue)
 *   redLock    `<gate>/main-red.lock` (resolveKovoStatePath('gate')) parsed by parseRedLock
 *   git        `git rev-parse --short origin/main` (+ local `main`) in the repo dir
 *   waves      `<state>/wave-ledger.json` when present: an array, `{ waves | entries: [...] }` of `{ id, status }`, or
 *              an object map `{ <id>: { status } }` (also under `waves` / `entries`; `{}` = 0 waves; scalar values
 *              such as `schema` / `updatedAt` are metadata, not waves)
 *   backlog    `<state>/coord-backlog.jsonl` via parseBacklogJsonl + summarizeBacklog (coord-backlog.mts); absent = empty;
 *              open rows the repeat-patch tripwire holds back (count + P0 ids; unreadable git history is reported in
 *              the section, never as a snapshot error)
 *   radar      queue-wait / idle-core / shard-skew alerts (fanin-contention.mts) over the kovo-dispatch logs
 *              (`<state>/worker-logs/kovo-dispatch-*.log`, where kovo-dispatch.mjs writes them; `$KOVO_DISPATCH_LOG_DIR`
 *              without --state-dir; plus a legacy `<state>/dispatch-logs/`) and `<gate>/merge-logs` (absent dirs = no
 *              source), pool capacity (`KOVO_CLUSTER_CORES` when set, else the probed online cores) and open backlog
 *              items; full radar + test fan-in: scripts/bottleneck-radar.mts
 *
 * A section whose read fails is reported in `errors` (section + exact message) and the CLI exits 1 after printing
 * everything else; a clean snapshot exits 0.
 *
 * `--no-radar` skips the radar section (`radar: null`, no error): fleet-saturation-check reads only pool / dag / train /
 * backlog / git, and the radar reads every recent dispatch and merge log.
 *
 * CLI: node scripts/fleet-snapshot.mts [--json] [--no-radar] [--state-dir <dir>] [--repo <dir>]
 * API: collectFleetSnapshot({ stateDir, repoDir, readFile, exec, env, now, radar }),
 *      formatFleetSnapshot(snap)
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  clusterLoadEvent,
  formatRadarLine,
  readRadarLogEvents,
  summarizeQueueWaitBottlenecks,
} from './lib/fanin-contention.mts'
import type { BottleneckSummary, DispatchLogDir, RadarEvent } from './lib/fanin-contention.mts'
import { CAPACITY_PROBE_WINDOW_MS, readClusterCapacity } from './lib/cluster-capacity.mts'
import type { ClusterCapacity } from './lib/cluster-capacity.mts'
import { defaultBacklogPath, parseBacklogJsonl, summarizeBacklog } from './lib/coord-backlog.mts'
import type { BacklogItem, BacklogSummary } from './lib/coord-backlog.mts'
import {
  formatRepeatPatchSkipped,
  repeatPatchSkipOf,
  summarizeRepeatPatchSkips,
} from './lib/coord-backlog-drainer-brief.mts'
import type { RepeatPatchSkipped } from './lib/coord-backlog-drainer-brief.mts'
import { ownerAlive } from './lib/boot-safe-lock.mts'
import { readDagRuns } from './lib/dag-run-dir-reap.mts'
import { resolveKovoStateDir, resolveKovoStatePath, suiteStateEnv } from './lib/kovo-state-dir.mts'
import { parseRedLock } from './lib/merge-train-queue.mjs'
import { queuePath, readQueue } from './lib/merge-train-queue-store.mts'
import { readLeaseSnapshot } from './lib/pool-leases.mjs'
import { loadPoolConfig } from './lib/pool-registry.mts'
import type { PoolNodeConfig } from './lib/pool-registry.mts'
import type { LedgerLease } from './lib/pool-leases.mjs'

type Env = Record<string, string | undefined>
type Counts = Record<string, number>
type ReadFile = (path: string) => string
type ExecResult = { status: number; stdout: string; stderr: string }
type Exec = (cmd: string, args: readonly string[]) => ExecResult
type SectionError = { section: string; message: string }
type Writable = { write(chunk: string): unknown }

export interface FleetPaths {
  env: Env
  stateDir: string
  leases: string | null
  dagRuns: string
  queue: string
  redLock: string
  waveLedger: string
  backlog: string
  dispatchLogs: readonly DispatchLogDir[]
  mergeLogs: string
}
export interface GitSection {
  repoDir: string
  originMain: string | null
  main: string | null
}
export type RedLockSection =
  | { present: false; path: string }
  | {
      present: true
      path: string
      lockedAt: string | null
      base: string | null
      sha: string | null
      source: string | null
      reason: string | null
      failedJobs: readonly string[]
      failedTests: readonly string[]
      /** Named by an older stamp, not proven green since, unknown on `sha`. */
      heldJobs: readonly string[]
      heldTests: readonly string[]
    }
export interface PoolNodeSummary {
  name: string
  configured: boolean
  leases: number
  cores: number
  ramGb: number
  containers: number
  jobKinds: Counts
}
export interface PoolSection {
  nodes: PoolNodeSummary[]
  totals: { leases: number; cores: number; ramGb: number; containers: number }
  capacity: ClusterCapacity
  gateDemand: { readonly ts: number; readonly label?: string | null } | null
}
type DagState = 'live' | 'stale' | 'closed'
export interface DagRun {
  runId: string
  state: DagState
  pid: number | null
  startTs: unknown
  waveTitle: string | null
  ownerRoom: string | null
  baseRef: string | null
  nodeStatus: Counts
  nodes: { id: unknown; stream: unknown; status: string }[]
}
export interface DagSection {
  runs: DagRun[]
  live: number
  stale: number
  closed: number
  nodeStatus: Counts
}
export interface TrainSection {
  path: string
  depth: number
  counts: Counts
  entries: {
    branch: string
    sha: string
    state: string
    priority: string | null
    attempts: number
    status: string | null
    enqueuedAt: string | null
    updatedAt: string | null
  }[]
}
export type WavesSection =
  | { present: false; path: string }
  | { present: true; path: string; total: number; statusCounts: Counts; ready: string[] }
type RepeatPatchSection =
  | ({ kind: 'read' } & RepeatPatchSkipped)
  | { kind: 'unreadable'; message: string }
export type BacklogSection = {
  present: boolean
  path: string
  repeatPatchSkipped: RepeatPatchSection
} & BacklogSummary
export interface FleetSnapshot {
  schema: typeof FLEET_SNAPSHOT_SCHEMA
  generatedAt: string
  stateDir: string
  git: GitSection | null
  redLock: RedLockSection | null
  pool: PoolSection | null
  dag: DagSection | null
  train: TrainSection | null
  waves: WavesSection | null
  backlog: BacklogSection | null
  radar: BottleneckSummary | null
  errors: SectionError[]
}
type WaveEntry = {
  status?: unknown
  state?: unknown
  id?: unknown
  wave?: unknown
  name?: unknown
} | null

export const FLEET_SNAPSHOT_SCHEMA = 'kovo.fleet-snapshot/v1' as const

const REPO_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))

const isMissing = (err: unknown): boolean =>
  typeof err === 'object' && err !== null && (err as { code?: unknown }).code === 'ENOENT'
const errText = (err: unknown): string =>
  String(typeof err === 'object' && err !== null && 'message' in err ? err.message : err)

/** Every path the snapshot reads. An explicit `stateDir` points all of them (and the lease ledger) at that dir. */
export function resolveFleetPaths({
  stateDir = null,
  env = process.env,
}: { stateDir?: string | null; env?: Env } = {}): FleetPaths {
  const e: Env = stateDir
    ? {
        ...env,
        ...suiteStateEnv(stateDir),
        KOVO_POOL_LEASES_PATH: join(resolve(stateDir), 'pool-leases.json'),
        KOVO_POOL_EVENTS_PATH: join(resolve(stateDir), 'pool-events.jsonl'),
      }
    : env
  const root = resolveKovoStateDir(e)
  // Same dir dispatch-worker's resolveWorkerLogPath writes kovo-dispatch logs to; --state-dir pins it under <state>.
  const workerLogs = (!stateDir && e.KOVO_DISPATCH_LOG_DIR?.trim()) || join(root, 'worker-logs')
  return {
    env: e,
    stateDir: root,
    leases: e.KOVO_POOL_LEASES_PATH || null, // null: pool-leases.mjs resolves its own default
    dagRuns: join(root, 'dag-runs'),
    queue: queuePath(e),
    redLock: join(resolveKovoStatePath('gate', e), 'main-red.lock'),
    waveLedger: join(root, 'wave-ledger.json'),
    backlog: defaultBacklogPath(e),
    dispatchLogs: [
      { dir: resolve(workerLogs), files: 'kovo-dispatch' },
      { dir: join(root, 'dispatch-logs'), files: 'all' },
    ],
    mergeLogs: join(resolveKovoStatePath('gate', e), 'merge-logs'),
  }
}

function defaultExec(cmd: string, args: readonly string[]): ExecResult {
  const r = spawnSync(cmd, [...args], { encoding: 'utf8' })
  return {
    status: r.status ?? 1,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? errText(r.error ?? ''),
  }
}

function collectGit(repoDir: string, exec: Exec): GitSection {
  const short = (ref: string): string | null => {
    const r = exec('git', [
      '-C',
      repoDir,
      'rev-parse',
      '--verify',
      '--quiet',
      '--short',
      `${ref}^{commit}`,
    ])
    return r.status === 0 ? r.stdout.trim() || null : null
  }
  return { repoDir, originMain: short('origin/main'), main: short('main') }
}

function collectRedLock(file: string, readFile: ReadFile): RedLockSection {
  let text: string
  try {
    text = readFile(file)
  } catch (err) {
    if (isMissing(err)) return { present: false, path: file }
    throw err
  }
  const l = parseRedLock(text)
  return {
    present: true,
    path: file,
    lockedAt: l.locked_at ?? null,
    base: l.base ?? null,
    sha: l.sha ?? null,
    source: l.source ?? null,
    reason: l.reason || text.trim().split('\n')[0] || null,
    failedJobs: l.failedJobs,
    failedTests: l.failedTests,
    heldJobs: l.heldJobs,
    heldTests: l.heldTests,
  }
}

function collectPool(
  paths: FleetPaths,
  readFile: ReadFile,
  now: number,
  errors: SectionError[],
): PoolSection {
  let configured: PoolNodeConfig[] = []
  try {
    configured = loadPoolConfig({ env: paths.env, readFile, warn: () => {} })
  } catch (err) {
    errors.push({ section: 'pool', message: `pool config: ${errText(err)}` })
  }
  let capacity: ClusterCapacity
  try {
    capacity = readClusterCapacity({ nodes: configured, env: paths.env, now })
  } catch (err) {
    errors.push({ section: 'pool', message: `probe journal: ${errText(err)}` })
    capacity = { status: 'no_fresh_probe', windowMs: CAPACITY_PROBE_WINDOW_MS }
  }
  const snap = readLeaseSnapshot({
    env: paths.env,
    now,
    ...(paths.leases ? { path: paths.leases } : {}),
  })
  type NodeAcc = { name: string; configured: boolean; leases: LedgerLease[] }
  const byNode = new Map<string, NodeAcc>(
    configured.map(n => [n.name, { name: n.name, configured: true, leases: [] }]),
  )
  for (const l of snap.leases) {
    let acc = byNode.get(l.node)
    if (!acc) {
      acc = { name: l.node, configured: false, leases: [] }
      byNode.set(l.node, acc)
    }
    acc.leases.push(l)
  }
  const nodes = [...byNode.values()].map((n): PoolNodeSummary => {
    const jobKinds: Counts = {}
    for (const l of n.leases) jobKinds[l.jobKind] = (jobKinds[l.jobKind] ?? 0) + 1
    return {
      name: n.name,
      configured: n.configured,
      leases: n.leases.length,
      cores: n.leases.reduce((s, l) => s + (Number(l.cores) || 0), 0),
      ramGb: n.leases.reduce((s, l) => s + (Number(l.ramGb) || 0), 0),
      containers: n.leases.reduce((s, l) => s + (Number(l.containers) || 0), 0),
      jobKinds,
    }
  })
  const sum = (key: 'leases' | 'cores' | 'ramGb' | 'containers'): number =>
    nodes.reduce((s, n) => s + n[key], 0)
  return {
    nodes,
    totals: {
      leases: sum('leases'),
      cores: sum('cores'),
      ramGb: sum('ramGb'),
      containers: sum('containers'),
    },
    capacity,
    gateDemand: snap.gateDemand,
  }
}

/** `dag-runs` via `readDagRuns`: an abandoned run dir (unreadable, owner dead) is skipped; one whose owner may be
 * live fails the section closed. */
function collectDag(dir: string): DagSection {
  const runs: DagRun[] = []
  for (const e of readDagRuns(dir, ownerAlive)) {
    if (e.kind === 'unjudgeable')
      throw new Error(`dag-runs/${e.name}/meta.json: ${e.why} (owner=${e.source})`)
    if (e.kind === 'abandoned') continue
    const { meta } = e
    const nodeStatus: Counts = {}
    for (const n of meta.nodes) nodeStatus[n.status] = (nodeStatus[n.status] ?? 0) + 1
    runs.push({
      runId: meta.runId,
      state: meta.closed ? 'closed' : e.ownerLive ? 'live' : 'stale',
      pid: meta.pid,
      startTs: meta.startTs ?? null,
      waveTitle: meta.waveTitle ?? null,
      ownerRoom: meta.ownerRoom,
      baseRef: meta.baseRef ?? null,
      nodeStatus,
      nodes: meta.nodes.map(n => ({ id: n.id, stream: n.stream, status: n.status })),
    })
  }
  const live = runs.filter(r => r.state === 'live')
  const nodeStatus: Counts = {}
  for (const r of live)
    for (const [k, v] of Object.entries(r.nodeStatus)) nodeStatus[k] = (nodeStatus[k] ?? 0) + v
  const count = (s: DagState): number => runs.filter(r => r.state === s).length
  return { runs, live: live.length, stale: count('stale'), closed: count('closed'), nodeStatus }
}

function collectTrain(file: string): TrainSection {
  const q = readQueue(file)
  const counts: Counts = {}
  for (const e of q.entries) counts[e.state] = (counts[e.state] ?? 0) + 1
  return {
    path: file,
    depth: (counts.queued ?? 0) + (counts.in_flight ?? 0),
    counts,
    entries: q.entries.map(e => ({
      branch: e.branch,
      sha: e.sha,
      state: e.state,
      priority: e.priority ?? null,
      attempts: e.attempts ?? 0,
      status: e.status ?? null,
      enqueuedAt: e.enqueuedAt ?? null,
      updatedAt: e.updatedAt ?? null,
    })),
  }
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** `[mapKey | null, entry]` rows of a wave ledger (array or id-keyed map, bare or under `waves` / `entries`). */
function waveList(data: unknown): [string | null, WaveEntry][] | null {
  const inner = isPlainObject(data) ? (data.waves ?? data.entries ?? data) : data
  if (Array.isArray(inner))
    return inner.map(w => [null, (isPlainObject(w) ? w : null) as WaveEntry])
  if (!isPlainObject(inner)) return null
  return Object.entries(inner)
    .filter(([, w]) => isPlainObject(w))
    .map(([key, w]) => [key, w as WaveEntry])
}

function collectWaves(file: string, readFile: ReadFile): WavesSection {
  let text: string
  try {
    text = readFile(file)
  } catch (err) {
    if (isMissing(err)) return { present: false, path: file }
    throw err
  }
  const list = waveList(JSON.parse(text))
  if (!list)
    throw new Error(`${file}: expected an array, { waves | entries: [...] }, or an object map`)
  const statusCounts: Counts = {}
  const ready: string[] = []
  list.forEach(([key, w], i) => {
    const status = String(w?.status ?? w?.state ?? 'unknown')
    statusCounts[status] = (statusCounts[status] ?? 0) + 1
    if (status === 'ready') ready.push(String(w?.id ?? w?.wave ?? w?.name ?? key ?? `#${i}`))
  })
  return { present: true, path: file, total: list.length, statusCounts, ready }
}

/** The open rows the drainer's repeat-patch tripwire holds back, judged live; unreadable history fails open. */
function collectRepeatPatch(items: readonly BacklogItem[], repoDir: string): RepeatPatchSection {
  const skipOf = repeatPatchSkipOf(repoDir)
  try {
    const skips = items.filter(i => i.status === 'open').flatMap(i => skipOf(i) ?? [])
    return { kind: 'read', ...summarizeRepeatPatchSkips(skips) }
  } catch (err) {
    return { kind: 'unreadable', message: errText(err) }
  }
}

function collectBacklog(file: string, readFile: ReadFile, repoDir: string): BacklogSection {
  const section = (present: boolean, items: readonly BacklogItem[]): BacklogSection => ({
    present,
    path: file,
    ...summarizeBacklog(items),
    repeatPatchSkipped: collectRepeatPatch(items, repoDir),
  })
  let text: string
  try {
    text = readFile(file)
  } catch (err) {
    if (isMissing(err)) return section(false, [])
    throw err
  }
  return section(true, parseBacklogJsonl(text, file))
}

function collectRadar(
  paths: FleetPaths,
  now: number,
  pool: PoolSection | null,
  backlog: BacklogSection | null,
  env: Env,
): BottleneckSummary {
  const logs = readRadarLogEvents({
    dispatchLogDirs: paths.dispatchLogs,
    dispatchLogs: [],
    mergeLogDir: paths.mergeLogs,
    nowMs: now,
  })
  return summarizeQueueWaitBottlenecks([
    ...logs,
    ...fleetLoadEvents(pool, backlog, env.KOVO_CLUSTER_CORES),
  ])
}

/** Cluster load (declared, else probed capacity) + open backlog items: the idle check's fleet inputs (radar too). */
export function fleetLoadEvents(
  pool: PoolSection | null,
  backlog: BacklogSection | null,
  declaredCores: string | undefined,
): RadarEvent[] {
  const probed = pool?.capacity.status === 'probed' ? pool.capacity.totalCores : null
  return [
    ...(pool ? [clusterLoadEvent(pool.totals.cores, declaredCores, probed)] : []),
    ...(backlog?.open ? [{ kind: 'queued_work' as const, openBacklog: backlog.open }] : []),
  ]
}

/** Collect the full snapshot. Each section is independent: a failing read lands in `errors`, the rest still report. */
export function collectFleetSnapshot({
  stateDir = null,
  repoDir = REPO_DIR,
  readFile = p => readFileSync(p, 'utf8'),
  exec = defaultExec,
  env = process.env,
  now = Date.now(),
  radar = true,
}: {
  stateDir?: string | null
  repoDir?: string
  readFile?: ReadFile
  exec?: Exec
  env?: Env
  now?: number
  radar?: boolean
} = {}): FleetSnapshot {
  const paths = resolveFleetPaths({ stateDir, env })
  const errors: SectionError[] = []
  const section = <T,>(name: string, fn: () => T): T | null => {
    try {
      return fn()
    } catch (err) {
      errors.push({ section: name, message: errText(err) })
      return null
    }
  }
  const pool = section('pool', () => collectPool(paths, readFile, now, errors))
  const backlog = section('backlog', () => collectBacklog(paths.backlog, readFile, repoDir))
  return {
    schema: FLEET_SNAPSHOT_SCHEMA,
    generatedAt: new Date(now).toISOString(),
    stateDir: paths.stateDir,
    git: section('git', () => collectGit(repoDir, exec)),
    redLock: section('redLock', () => collectRedLock(paths.redLock, readFile)),
    pool,
    dag: section('dag', () => collectDag(paths.dagRuns)),
    train: section('train', () => collectTrain(paths.queue)),
    waves: section('waves', () => collectWaves(paths.waveLedger, readFile)),
    backlog,
    radar: radar
      ? section('radar', () => collectRadar(paths, now, pool, backlog, paths.env))
      : null,
    errors,
  }
}

const counts = (obj: Counts | null | undefined): string =>
  Object.entries(obj ?? {})
    .map(([k, v]) => `${k} ${v}`)
    .join(' · ') || 'none'

const tildify = (p: string): string => {
  const home = homedir()
  return home && p.startsWith(`${home}/`) ? `~${p.slice(home.length)}` : p
}

/** The human readout: a fixed set of lines (one per section plus one detail line each), never per-item rows. */
export function formatFleetSnapshot(s: FleetSnapshot): string {
  const fail = (name: string): string =>
    `unavailable (${s.errors.find(e => e.section === name)?.message ?? 'error'})`
  const lines = [`fleet snapshot ${s.generatedAt} · state ${tildify(s.stateDir)}`]

  const g = s.git
  lines.push(
    `main      ${g ? `origin/main=${g.originMain ?? 'none'} · main=${g.main ?? 'none'}` : fail('git')}`,
  )

  const r = s.redLock
  if (!r) lines.push(`red-lock  ${fail('redLock')}`)
  else if (!r.present) lines.push('red-lock  CLEAR')
  else {
    const extra = [
      r.failedJobs.length ? `failed_jobs=${r.failedJobs.join(',')}` : '',
      r.failedTests.length ? `failed_tests=${r.failedTests.join(',')}` : '',
      r.heldJobs.length ? `held_jobs=${r.heldJobs.join(',')}` : '',
      r.heldTests.length ? `held_tests=${r.heldTests.join(',')}` : '',
    ].filter(Boolean)
    lines.push(
      `red-lock  RED since ${r.lockedAt ?? '?'} sha=${r.sha ?? '?'} source=${r.source ?? 'manual'} · ` +
        [r.reason ?? 'no reason recorded', ...extra].join('; '),
    )
  }

  const p = s.pool
  if (!p) lines.push(`pool      ${fail('pool')}`)
  else {
    const t = p.totals
    const gate = p.gateDemand ? ` · gate demand: ${p.gateDemand.label ?? 'pending'}` : ''
    const c = p.capacity
    const cap =
      c.status === 'probed'
        ? `capacity ${c.totalCores} cores online (${c.nodes.length} probed)`
        : `capacity unknown (no probe in ${Math.round(c.windowMs / 60_000)}m)`
    lines.push(
      `pool      ${t.leases} leases · ${t.cores} cores · ${t.ramGb} GB · ${t.containers} containers ` +
        `on ${p.nodes.length} nodes${gate} · ${cap}`,
    )
    const node = (n: PoolNodeSummary): string =>
      `${n.name}${n.configured ? '' : '?'} ${n.leases ? `${n.leases}j/${n.cores}c (${Object.keys(n.jobKinds).join(',')})` : 'idle'}`
    lines.push(`  nodes   ${p.nodes.map(node).join(' · ') || 'none'}`)
  }

  const d = s.dag
  if (!d) lines.push(`dag       ${fail('dag')}`)
  else {
    lines.push(
      `dag       ${d.live} live · ${d.stale} stale · ${d.closed} closed · live nodes: ${counts(d.nodeStatus)}`,
    )
    const live = d.runs.filter(x => x.state === 'live')
    const run = (x: DagRun): string =>
      `${x.runId}${x.waveTitle ? ` "${x.waveTitle}"` : ''} pid=${x.pid} [${counts(x.nodeStatus)}]`
    lines.push(`  live    ${live.map(run).join(' | ') || 'none'}`)
  }

  const t = s.train
  if (!t) lines.push(`train     ${fail('train')}`)
  else {
    lines.push(`train     depth ${t.depth} · ${counts(t.counts)}`)
    const pending = t.entries.filter(e => e.state === 'queued' || e.state === 'in_flight')
    const entry = (e: TrainSection['entries'][number]): string =>
      `${e.branch}@${String(e.sha).slice(0, 9)}${e.state === 'in_flight' ? '*' : ''}`
    lines.push(`  pending ${pending.map(entry).join(', ') || 'none'}`)
  }

  const w = s.waves
  if (!w) lines.push(`waves     ${fail('waves')}`)
  else if (!w.present) lines.push('waves     no wave-ledger.json')
  else {
    lines.push(`waves     ${w.ready.length} ready of ${w.total} · ${counts(w.statusCounts)}`)
    if (w.ready.length) lines.push(`  ready   ${w.ready.join(', ')}`)
  }

  const b = s.backlog
  if (!b) lines.push(`backlog   ${fail('backlog')}`)
  else if (!b.open && !b.claimed) lines.push('backlog   empty')
  else {
    const tracks = Object.entries(b.openByTrack)
      .sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
      .map(([k, v]) => `${k}=${v}`)
    lines.push(
      `backlog   open=${b.open}${tracks.length ? ` (${tracks.join(', ')})` : ''}` +
        (b.claimed ? ` · claimed=${b.claimed}` : ''),
    )
    const patch = b.repeatPatchSkipped
    if (patch.kind === 'unreadable')
      lines.push(`  repeat-patch unavailable (${patch.message.split('\n')[0]})`)
    else if (patch.count) lines.push(`  repeat-patch ${formatRepeatPatchSkipped(patch)}`)
  }

  const radarFailed = s.errors.some(e => e.section === 'radar')
  lines.push(
    s.radar
      ? formatRadarLine(s.radar, null)
      : `radar: ${radarFailed ? fail('radar') : 'skipped (--no-radar)'}`,
  )

  if (s.errors.length)
    lines.push(`errors    ${s.errors.map(e => `${e.section}: ${e.message}`).join(' | ')}`)
  return `${lines.join('\n')}\n`
}

const USAGE =
  'usage: node scripts/fleet-snapshot.mts [--json] [--no-radar] [--state-dir <dir>] [--repo <dir>]\n'

export interface CliOptions {
  json: boolean
  radar: boolean
  stateDir: string | null
  repoDir: string
  help: boolean
}

export function parseArgs(argv: readonly string[]): CliOptions {
  const o: CliOptions = {
    json: false,
    radar: true,
    stateDir: null,
    repoDir: REPO_DIR,
    help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const value = (): string => {
      const v = argv[++i]
      if (!v || v.startsWith('--')) throw new Error(`${a} needs a value`)
      return v
    }
    if (a === '--json') o.json = true
    else if (a === '--no-radar') o.radar = false
    else if (a === '--state-dir') o.stateDir = resolve(value())
    else if (a === '--repo') o.repoDir = resolve(value())
    else if (a === '--help' || a === '-h') o.help = true
    else throw new Error(`unknown argument ${JSON.stringify(a)}`)
  }
  return o
}

export function main(
  argv = process.argv.slice(2),
  {
    stdout = process.stdout,
    stderr = process.stderr,
  }: { stdout?: Writable; stderr?: Writable } = {},
): number {
  let o: CliOptions
  try {
    o = parseArgs(argv)
  } catch (err) {
    stderr.write(`fleet-snapshot: ${errText(err)}\n${USAGE}`)
    return 2
  }
  if (o.help) {
    stdout.write(USAGE)
    return 0
  }
  const snap = collectFleetSnapshot({ stateDir: o.stateDir, repoDir: o.repoDir, radar: o.radar })
  stdout.write(o.json ? `${JSON.stringify(snap, null, 2)}\n` : formatFleetSnapshot(snap))
  return snap.errors.length ? 1 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
