#!/usr/bin/env node
/**
 * fleet-snapshot (FLEET-OPS-AUTOMATIONS: c): one `$0`, local-only call that prints the whole fleet status --
 * pool load per node, live `--dag` runs, merge-train queue depth, `main-red.lock`, `origin/main`, and the optional
 * wave ledger -- as a fixed ~11-line readout, or the full document with `--json`.
 *
 * Every section reads local state through the same readers its writers use (no SSH, no network, no gh):
 *   pool       loadPoolConfig (pool-registry.mts) + readLeaseSnapshot (pool-leases.mjs: live leases, dead owners pruned)
 *   dag        `<state>/dag-runs/<run-id>/meta.json` (kovo-dispatch-dag-inbox.mts); live = !closed && pid alive
 *   train      queuePath + readQueue (merge-train-queue.mjs; corrupt schema is an error, never an empty queue)
 *   redLock    `<gate>/main-red.lock` (resolveKovoStatePath('gate')) parsed by parseRedLock
 *   git        `git rev-parse --short origin/main` (+ local `main`) in the repo dir
 *   waves      `<state>/wave-ledger.json` when present (an array, or `{ waves | entries: [...] }` of `{ id, status }`)
 *
 * A section whose read fails is reported in `errors` (section + exact message) and the CLI exits 1 after printing
 * everything else; a clean snapshot exits 0.
 *
 * CLI: node scripts/fleet-snapshot.mts [--json] [--state-dir <dir>] [--repo <dir>]
 * API: collectFleetSnapshot({ stateDir, repoDir, readFile, exec, env, now, pidAlive }), formatFleetSnapshot(snap)
 */
import { spawnSync } from 'node:child_process'
import { readFileSync, readdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveKovoStateDir, resolveKovoStatePath, suiteStateEnv } from './lib/kovo-state-dir.mts'
import { parseRedLock, queuePath, readQueue } from './lib/merge-train-queue.mjs'
import { pidAlive as defaultPidAlive } from './lib/pid-claim.mts'
import { readLeaseSnapshot } from './lib/pool-leases.mjs'
import { loadPoolConfig } from './lib/pool-registry.mts'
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
  errors: SectionError[]
}
interface DagMetaNode {
  id?: unknown
  stream?: unknown
  status: string
}
interface DagMeta {
  runId?: string
  pid?: unknown
  closed?: unknown
  startTs?: unknown
  waveTitle?: string
  ownerRoom?: string
  baseRef?: string
  nodes?: unknown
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
      }
    : env
  const root = resolveKovoStateDir(e)
  return {
    env: e,
    stateDir: root,
    leases: e.KOVO_POOL_LEASES_PATH || null, // null: pool-leases.mjs resolves its own default
    dagRuns: join(root, 'dag-runs'),
    queue: queuePath(e),
    redLock: join(resolveKovoStatePath('gate', e), 'main-red.lock'),
    waveLedger: join(root, 'wave-ledger.json'),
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
  }
}

function collectPool(
  paths: FleetPaths,
  readFile: ReadFile,
  now: number,
  errors: SectionError[],
): PoolSection {
  let configured: { name: string }[] = []
  try {
    configured = loadPoolConfig({ env: paths.env, readFile, warn: () => {} })
  } catch (err) {
    errors.push({ section: 'pool', message: `pool config: ${errText(err)}` })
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
    gateDemand: snap.gateDemand,
  }
}

function collectDag(
  dir: string,
  readFile: ReadFile,
  pidAlive: (pid: number) => boolean,
): DagSection {
  let ids: string[]
  try {
    ids = readdirSync(dir).sort()
  } catch (err) {
    if (isMissing(err)) return { runs: [], live: 0, stale: 0, closed: 0, nodeStatus: {} }
    throw err
  }
  const runs: DagRun[] = []
  for (const runId of ids) {
    let meta: DagMeta
    try {
      meta = JSON.parse(readFile(join(dir, runId, 'meta.json')))
    } catch (err) {
      if (isMissing(err)) continue // a run dir mid-creation has no meta.json yet
      throw new Error(`dag-runs/${runId}/meta.json: ${errText(err)}`)
    }
    const nodes: DagMetaNode[] = Array.isArray(meta.nodes) ? (meta.nodes as DagMetaNode[]) : []
    const nodeStatus: Counts = {}
    for (const n of nodes) nodeStatus[n.status] = (nodeStatus[n.status] ?? 0) + 1
    const pid = typeof meta.pid === 'number' && Number.isInteger(meta.pid) ? meta.pid : null
    const alive = pid !== null && pid > 0 && pidAlive(pid)
    runs.push({
      runId: meta.runId ?? runId,
      state: meta.closed ? 'closed' : alive ? 'live' : 'stale',
      pid: (meta.pid ?? null) as number | null,
      startTs: meta.startTs ?? null,
      waveTitle: meta.waveTitle ?? null,
      ownerRoom: meta.ownerRoom ?? null,
      baseRef: meta.baseRef ?? null,
      nodeStatus,
      nodes: nodes.map(n => ({ id: n.id, stream: n.stream ?? null, status: n.status })),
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

function collectWaves(file: string, readFile: ReadFile): WavesSection {
  let text: string
  try {
    text = readFile(file)
  } catch (err) {
    if (isMissing(err)) return { present: false, path: file }
    throw err
  }
  const data: unknown = JSON.parse(text)
  const obj = (data ?? null) as { waves?: unknown; entries?: unknown } | null
  const list: unknown = Array.isArray(data) ? data : (obj?.waves ?? obj?.entries)
  if (!Array.isArray(list))
    throw new Error(`${file}: expected an array or { waves | entries: [...] }`)
  const statusCounts: Counts = {}
  const ready: string[] = []
  ;(list as WaveEntry[]).forEach((w, i) => {
    const status = String(w?.status ?? w?.state ?? 'unknown')
    statusCounts[status] = (statusCounts[status] ?? 0) + 1
    if (status === 'ready') ready.push(String(w?.id ?? w?.wave ?? w?.name ?? `#${i}`))
  })
  return { present: true, path: file, total: list.length, statusCounts, ready }
}

/** Collect the full snapshot. Each section is independent: a failing read lands in `errors`, the rest still report. */
export function collectFleetSnapshot({
  stateDir = null,
  repoDir = REPO_DIR,
  readFile = p => readFileSync(p, 'utf8'),
  exec = defaultExec,
  env = process.env,
  now = Date.now(),
  pidAlive = defaultPidAlive,
}: {
  stateDir?: string | null
  repoDir?: string
  readFile?: ReadFile
  exec?: Exec
  env?: Env
  now?: number
  pidAlive?: (pid: number) => boolean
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
  return {
    schema: FLEET_SNAPSHOT_SCHEMA,
    generatedAt: new Date(now).toISOString(),
    stateDir: paths.stateDir,
    git: section('git', () => collectGit(repoDir, exec)),
    redLock: section('redLock', () => collectRedLock(paths.redLock, readFile)),
    pool: section('pool', () => collectPool(paths, readFile, now, errors)),
    dag: section('dag', () => collectDag(paths.dagRuns, readFile, pidAlive)),
    train: section('train', () => collectTrain(paths.queue)),
    waves: section('waves', () => collectWaves(paths.waveLedger, readFile)),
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
    lines.push(
      `pool      ${t.leases} leases · ${t.cores} cores · ${t.ramGb} GB · ${t.containers} containers ` +
        `on ${p.nodes.length} nodes${gate}`,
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

  if (s.errors.length)
    lines.push(`errors    ${s.errors.map(e => `${e.section}: ${e.message}`).join(' | ')}`)
  return `${lines.join('\n')}\n`
}

const USAGE = 'usage: node scripts/fleet-snapshot.mts [--json] [--state-dir <dir>] [--repo <dir>]\n'

export interface CliOptions {
  json: boolean
  stateDir: string | null
  repoDir: string
  help: boolean
}

export function parseArgs(argv: readonly string[]): CliOptions {
  const o: CliOptions = { json: false, stateDir: null, repoDir: REPO_DIR, help: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const value = (): string => {
      const v = argv[++i]
      if (!v || v.startsWith('--')) throw new Error(`${a} needs a value`)
      return v
    }
    if (a === '--json') o.json = true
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
  const snap = collectFleetSnapshot({ stateDir: o.stateDir, repoDir: o.repoDir })
  stdout.write(o.json ? `${JSON.stringify(snap, null, 2)}\n` : formatFleetSnapshot(snap))
  return snap.errors.length ? 1 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
