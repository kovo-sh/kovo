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
 * CLI: node scripts/fleet-snapshot.mjs [--json] [--state-dir <dir>] [--repo <dir>]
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

export const FLEET_SNAPSHOT_SCHEMA = 'kovo.fleet-snapshot/v1'

const REPO_DIR = resolve(fileURLToPath(new URL('..', import.meta.url)))

const isMissing = err => err?.code === 'ENOENT'
const errText = err => String(err?.message ?? err)

/** Every path the snapshot reads. An explicit `stateDir` points all of them (and the lease ledger) at that dir. */
export function resolveFleetPaths({ stateDir = null, env = process.env } = {}) {
  const e = stateDir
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

function defaultExec(cmd, args) {
  const r = spawnSync(cmd, args, { encoding: 'utf8' })
  return {
    status: r.status ?? 1,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? errText(r.error ?? ''),
  }
}

function collectGit(repoDir, exec) {
  const short = ref => {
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

function collectRedLock(file, readFile) {
  let text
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

function collectPool(paths, readFile, now, errors) {
  let configured = []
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
  const byNode = new Map(
    configured.map(n => [n.name, { name: n.name, configured: true, leases: [] }]),
  )
  for (const l of snap.leases) {
    if (!byNode.has(l.node)) byNode.set(l.node, { name: l.node, configured: false, leases: [] })
    byNode.get(l.node).leases.push(l)
  }
  const nodes = [...byNode.values()].map(n => {
    const jobKinds = {}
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
  const sum = key => nodes.reduce((s, n) => s + n[key], 0)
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

function collectDag(dir, readFile, pidAlive) {
  let ids
  try {
    ids = readdirSync(dir).sort()
  } catch (err) {
    if (isMissing(err)) return { runs: [], live: 0, stale: 0, closed: 0, nodeStatus: {} }
    throw err
  }
  const runs = []
  for (const runId of ids) {
    let meta
    try {
      meta = JSON.parse(readFile(join(dir, runId, 'meta.json')))
    } catch (err) {
      if (isMissing(err)) continue // a run dir mid-creation has no meta.json yet
      throw new Error(`dag-runs/${runId}/meta.json: ${errText(err)}`)
    }
    const nodes = Array.isArray(meta.nodes) ? meta.nodes : []
    const nodeStatus = {}
    for (const n of nodes) nodeStatus[n.status] = (nodeStatus[n.status] ?? 0) + 1
    const alive = Number.isInteger(meta.pid) && meta.pid > 0 && pidAlive(meta.pid)
    runs.push({
      runId: meta.runId ?? runId,
      state: meta.closed ? 'closed' : alive ? 'live' : 'stale',
      pid: meta.pid ?? null,
      startTs: meta.startTs ?? null,
      waveTitle: meta.waveTitle ?? null,
      ownerRoom: meta.ownerRoom ?? null,
      baseRef: meta.baseRef ?? null,
      nodeStatus,
      nodes: nodes.map(n => ({ id: n.id, stream: n.stream ?? null, status: n.status })),
    })
  }
  const live = runs.filter(r => r.state === 'live')
  const nodeStatus = {}
  for (const r of live)
    for (const [k, v] of Object.entries(r.nodeStatus)) nodeStatus[k] = (nodeStatus[k] ?? 0) + v
  const count = s => runs.filter(r => r.state === s).length
  return { runs, live: live.length, stale: count('stale'), closed: count('closed'), nodeStatus }
}

function collectTrain(file) {
  const q = readQueue(file)
  const counts = {}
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

function collectWaves(file, readFile) {
  let text
  try {
    text = readFile(file)
  } catch (err) {
    if (isMissing(err)) return { present: false, path: file }
    throw err
  }
  const data = JSON.parse(text)
  const list = Array.isArray(data) ? data : (data?.waves ?? data?.entries)
  if (!Array.isArray(list))
    throw new Error(`${file}: expected an array or { waves | entries: [...] }`)
  const statusCounts = {}
  const ready = []
  list.forEach((w, i) => {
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
} = {}) {
  const paths = resolveFleetPaths({ stateDir, env })
  const errors = []
  const section = (name, fn) => {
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

const counts = obj =>
  Object.entries(obj ?? {})
    .map(([k, v]) => `${k} ${v}`)
    .join(' · ') || 'none'

const tildify = p => {
  const home = homedir()
  return home && p.startsWith(`${home}/`) ? `~${p.slice(home.length)}` : p
}

/** The human readout: a fixed set of lines (one per section plus one detail line each), never per-item rows. */
export function formatFleetSnapshot(s) {
  const fail = name => `unavailable (${s.errors.find(e => e.section === name)?.message ?? 'error'})`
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
    const node = n =>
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
    const run = x =>
      `${x.runId}${x.waveTitle ? ` "${x.waveTitle}"` : ''} pid=${x.pid} [${counts(x.nodeStatus)}]`
    lines.push(`  live    ${live.map(run).join(' | ') || 'none'}`)
  }

  const t = s.train
  if (!t) lines.push(`train     ${fail('train')}`)
  else {
    lines.push(`train     depth ${t.depth} · ${counts(t.counts)}`)
    const pending = t.entries.filter(e => e.state === 'queued' || e.state === 'in_flight')
    const entry = e =>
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

const USAGE = 'usage: node scripts/fleet-snapshot.mjs [--json] [--state-dir <dir>] [--repo <dir>]\n'

export function parseArgs(argv) {
  const o = { json: false, stateDir: null, repoDir: REPO_DIR, help: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const value = () => {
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
  { stdout = process.stdout, stderr = process.stderr } = {},
) {
  let o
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
