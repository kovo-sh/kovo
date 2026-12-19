/**
 * docker-node-gc: idle per-node Docker garbage collection for the compute pool.
 *
 * When a probed node's free disk (`diskAvailGb`, scripts/lib/pool-disk-quota.mjs) drops below
 * `POOL_ADMISSION_LIMITS.gcBelowDiskGb` (45 GiB) and no Docker-kind placement lease is live on it, ONE POSIX sh
 * script (locally, or over the caller's BatchMode ssh executor) reclaims:
 *   - BuildKit builder cache older than `BUILDER_PRUNE_UNTIL`;
 *   - unused networks and volumes labelled `dev.kovo.lab=1` (orphans of torn-down lab witnesses / Flash scans).
 * Nothing else is touched: no images, no running containers, no unlabelled networks or volumes. Each prune's
 * exit status and the free disk after GC come back on one marker line; a failed prune never throws.
 *
 * Callers: `node scripts/pool-scheduler.mjs gc` and scripts/oss-fleet-split.mjs (before each worker lane).
 *
 * Orphan containers (`gcOrphanPool`, scripts/lib/docker-orphan-gc.mts): on every pool node holding no live
 * Docker-kind lease, list leaked containers (unlabelled, not warm-* / kovo-dogfood-*, up > 6h, burning CPU). Dry-run
 * by default; `--stop` runs `docker stop` on them (never `rm`):
 *   node scripts/lib/docker-node-gc.mjs --orphans [--stop] [--node-name <name>] [--json]
 */

import { spawn } from 'node:child_process'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  ORPHAN_SCAN_SCRIPT,
  ORPHAN_SCRIPT_TIMEOUT_MS,
  buildOrphanStopScript,
  classifyContainer,
  parseOrphanScan,
  parseOrphanStopRc,
} from './docker-orphan-gc.mts'
import { leasesDisabled, readLeaseSnapshot } from './pool-leases.mjs'
import {
  POOL_ADMISSION_LIMITS,
  REMOTE_DISK_PROBE_SH,
  parseRemoteDiskFields,
} from './pool-disk-quota.mjs'
import { JOB_PROFILES } from './pool-profiles.mjs'

export const LAB_LABEL = 'dev.kovo.lab=1'
export const BUILDER_PRUNE_UNTIL = '24h'
export const GC_MARKER = '__KOVO_DOCKER_GC__='
/** Wall-clock ceiling of one node's GC script (a cold builder-cache prune on a 2 TB disk takes minutes). */
export const GC_TIMEOUT_MS = 10 * 60_000

export const DOCKER_GC_SCRIPT = [
  'PATH="$HOME/.local/bin:$PATH"; export PATH',
  `command -v docker >/dev/null 2>&1 || { echo "${GC_MARKER}no_docker"; exit 0; }`,
  `b=0; docker builder prune -f --filter until=${BUILDER_PRUNE_UNTIL} >/dev/null 2>&1 || b=$?`,
  `n=0; docker network prune -f --filter label=${LAB_LABEL} >/dev/null 2>&1 || n=$?`,
  `v=0; docker volume prune -a -f --filter label=${LAB_LABEL} >/dev/null 2>&1 || v=$?`,
  REMOTE_DISK_PROBE_SH[0],
  `echo "${GC_MARKER}builder=$b network=$n volume=$v diskKb=$dk"`,
].join('; ')

/** Live Docker-kind placement leases per node name (a node with any is busy: never GC under a build). */
export function dockerLeasesByNode(leases = []) {
  const out = {}
  for (const l of leases) {
    if (l?.node && JOB_PROFILES[l.jobKind]?.requiresDocker) out[l.node] = (out[l.node] ?? 0) + 1
  }
  return out
}

/** Decide GC for one probed node -> { node, action: 'gc' | 'skip', reason, diskAvailGb }. */
export function planNodeGc(node, dockerLeases = 0, limits = POOL_ADMISSION_LIMITS) {
  const row = (action, reason) => ({
    node: node.name,
    action,
    reason,
    diskAvailGb: node.diskAvailGb ?? null,
  })
  if (!node.online) return row('skip', 'offline')
  if (!node.hasDocker) return row('skip', 'no_docker')
  if (!Number.isFinite(node.diskAvailGb)) return row('skip', 'disk_unknown')
  if (node.diskAvailGb >= limits.gcBelowDiskGb) return row('skip', 'disk_ok')
  if (dockerLeases > 0) return row('skip', 'busy')
  return row('gc', 'disk_below_gc_floor')
}

/** Parse the GC marker line -> { ok, builder, network, volume, diskAfterGb } (null when absent). */
export function parseGcOutput(stdout) {
  const line = String(stdout ?? '')
    .split('\n')
    .find(l => l.startsWith(GC_MARKER))
  if (!line) return null
  const body = line.slice(GC_MARKER.length).trim()
  if (body === 'no_docker') return { ok: false, reason: 'no_docker' }
  const kv = Object.fromEntries(body.split(/\s+/).map(p => p.split('=')))
  const rc = k => (/^\d+$/.test(kv[k] ?? '') ? Number(kv[k]) : null)
  const res = { builder: rc('builder'), network: rc('network'), volume: rc('volume') }
  const { diskAvailGb } = parseRemoteDiskFields([Number(kv.diskKb)])
  return {
    ok: res.builder === 0 && res.network === 0 && res.volume === 0,
    ...res,
    diskAfterGb: diskAvailGb,
  }
}

function runLocalScript(script, { timeoutMs = GC_TIMEOUT_MS } = {}) {
  return new Promise(done => {
    let stdout = ''
    let child
    try {
      child = spawn('bash', ['-c', script], { stdio: ['ignore', 'pipe', 'ignore'] })
    } catch (err) {
      done({ code: null, stdout: '', error: err?.code ?? 'spawn_failed' })
      return
    }
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs)
    timer.unref?.()
    child.stdout.on('data', c => {
      if (stdout.length < 4096) stdout += c
    })
    child.on('error', err => done({ code: null, stdout, error: err?.code ?? 'spawn_failed' }))
    child.on('close', code => {
      clearTimeout(timer)
      done({ code, stdout, error: code === 0 ? undefined : `exit_${code}` })
    })
  })
}

/**
 * GC every eligible node of a probed pool state in parallel.
 * deps: { exec(host, script, { sshTimeoutMs }) (remote; required for remote nodes), runLocal, dryRun, only }.
 * -> [{ node, action, reason, diskAvailGb, result? }] in pool order.
 */
export async function gcPool(state, leases = [], deps = {}) {
  const busy = dockerLeasesByNode(leases)
  const nodes = (Array.isArray(state) ? state : (state?.nodes ?? [])).filter(
    n => !deps.only || n.name === deps.only,
  )
  const runLocal = deps.runLocal ?? runLocalScript
  return Promise.all(
    nodes.map(async n => {
      const plan = planNodeGc(n, busy[n.name] ?? 0)
      if (plan.action !== 'gc' || deps.dryRun) return plan
      const res = n.local
        ? await runLocal(DOCKER_GC_SCRIPT, { timeoutMs: GC_TIMEOUT_MS })
        : await deps.exec(n.host ?? n.name, DOCKER_GC_SCRIPT, { sshTimeoutMs: GC_TIMEOUT_MS })
      const parsed = parseGcOutput(res.stdout)
      return { ...plan, result: parsed ?? { ok: false, reason: res.error ?? 'unparseable' } }
    }),
  )
}

/** Run one script on node `n` (local bash, else the caller's ssh executor) -> { code, stdout, error }. */
function runOnNode(n, script, deps) {
  const runLocal = deps.runLocal ?? runLocalScript
  return n.local
    ? runLocal(script, { timeoutMs: ORPHAN_SCRIPT_TIMEOUT_MS })
    : deps.exec(n.host ?? n.name, script, { sshTimeoutMs: ORPHAN_SCRIPT_TIMEOUT_MS })
}

/**
 * Orphan-container pass over configured pool nodes. A node with a live Docker-kind lease is skipped (`busy`).
 * deps: { exec, runLocal, stop (default false = dry-run), only }. -> [{ node, action, reason, orphans, spared,
 * stopRc? }] where `action` is `skip` | `scan` (dry-run) | `stop`; `spared` counts every non-orphan verdict.
 */
export async function gcOrphanPool(nodes, leases = [], deps = {}) {
  const busy = dockerLeasesByNode(leases)
  const picked = nodes.filter(n => !deps.only || n.name === deps.only)
  return Promise.all(
    picked.map(async n => {
      const row = { node: n.name, orphans: [], spared: {} }
      if (busy[n.name]) return { ...row, action: 'skip', reason: 'busy' }
      const res = await runOnNode(n, ORPHAN_SCAN_SCRIPT, deps)
      const scan = parseOrphanScan(res.stdout)
      if (!scan.ok) return { ...row, action: 'skip', reason: res.error ?? scan.reason }
      // Labelled containers are filtered on the node (stdout ceiling) and only counted here.
      if (scan.total > scan.containers.length)
        row.spared.labelled = scan.total - scan.containers.length
      for (const c of scan.containers) {
        const verdict = classifyContainer(c, scan.nowSec)
        if (verdict !== 'orphan') row.spared[verdict] = (row.spared[verdict] ?? 0) + 1
        else
          row.orphans.push({
            id: c.id,
            name: c.name,
            upSec: scan.nowSec - c.startedAtSec,
            cpuPct: c.cpuPct,
          })
      }
      if (!deps.stop || row.orphans.length === 0)
        return { ...row, action: 'scan', reason: row.orphans.length ? 'dry_run' : 'no_orphans' }
      const stopped = await runOnNode(n, buildOrphanStopScript(row.orphans.map(o => o.id)), deps)
      const stopRc = parseOrphanStopRc(stopped.stdout)
      return {
        ...row,
        action: 'stop',
        reason: stopRc === 0 ? 'stopped' : (stopped.error ?? 'stop_failed'),
        stopRc,
      }
    }),
  )
}

const ORPHAN_USAGE = 'usage: docker-node-gc.mjs --orphans [--stop] [--node-name <name>] [--json]'

/** CLI: orphan-container pass over the registered pool. Exit 0 ok, 1 a stop failed, 2 usage. */
export async function main(
  argv = process.argv.slice(2),
  { env = process.env, write = t => process.stdout.write(t) } = {},
) {
  const o = { orphans: false, stop: false, json: false, only: null }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--orphans' || a === '--stop' || a === '--json') o[a.slice(2)] = true
    else if (a === '--node-name' && argv[i + 1]) o.only = argv[++i]
    else return (process.stderr.write(`${ORPHAN_USAGE}\n`), 2)
  }
  if (!o.orphans)
    return (
      process.stderr.write(`${ORPHAN_USAGE}\n(disk GC: node scripts/pool-scheduler.mjs gc)\n`), 2
    )
  const { loadPoolConfig } = await import('./pool-registry.mts')
  // Dynamic: pool-scheduler imports this module (its `gc` command), so a static import would be a cycle.
  const { sshExec } = await import('../pool-scheduler.mjs')
  const leases = leasesDisabled(env) ? [] : readLeaseSnapshot().leases
  const rows = await gcOrphanPool(loadPoolConfig({ env }), leases, {
    exec: sshExec,
    stop: o.stop,
    only: o.only,
  })
  const line = r =>
    `${r.node} ${r.action} ${r.reason} orphans=${r.orphans.map(c => `${c.name}:${c.id.slice(0, 12)}`).join(',') || '-'}`
  write(o.json ? `${JSON.stringify({ orphans: rows })}\n` : `${rows.map(line).join('\n')}\n`)
  return rows.some(r => r.action === 'stop' && r.stopRc !== 0) ? 1 : 0
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().then(code => void (process.exitCode = code))
}
