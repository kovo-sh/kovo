/**
 * pool-events: append-only cluster telemetry journal (`pool-events.jsonl`) + the pure cluster-skew math
 * and formatters behind `scripts/parallel-pulse.sh`'s cluster bar (`scripts/lib/pulse-cluster.mjs`).
 *
 * Writers append one sanitized JSON object per line: pool-leases `transactPlacement` (`place` / `wait`) and
 * `releasePlacementLease` (`release`) for every placer, and pool-scheduler `probePool` (`probe`, one per
 * online node). Readers tail a bounded byte window, so the journal never needs a lock.
 *
 * File: `KOVO_POOL_EVENTS_PATH`, else `${KOVO_STATE_DIR:-~/.config/kovo}/pool-events.jsonl`.
 * Off: `KOVO_POOL_EVENTS_OFF=1`, or under `node --test` without an explicit path (mirrors pool-leases).
 * Rotation: once the file exceeds MAX_EVENTS_BYTES it is renamed to `<file>.1` (one generation kept).
 *
 * Event schema v1 (allowlisted keys only; anything else is dropped before write):
 *   { v: 1, ts, type: 'place'|'wait'|'release'|'probe', node?, jobKind?, leaseId?, leased?, cores?, queueWaitMs?,
 *     waitId?, asks?: 'first'|'more', jobId?, psi?: { cpu?, mem?, io? }  (PSI `some` peak, percent), queues?: { running?, blocked? }  (/proc/stat R / D
 *     thread counts), containers?: { standing?, active? } }
 * `waitId` = the job's wait (pool-critical-waiter.mts `JobWait`): the same in each of its `wait` events and in the
 * `place` that ends it. `queueWaitMs` = first refusal to placement of that wait, whatever process picked; 0 = never refused.
 * `asks` (`wait` / `place`) = what the job's wait asks for: `first`, the job has no machine yet; `more`, it has one and wants
 * another beside it. Stated by the job's own wait, never read off the leases. Absent = the pick carried no wait, or the
 * wait's maker cannot tell: it never means `first`. It speaks for the one wait: each suite of a landing asks for its
 * `first`, also while another suite of the same `jobId` runs.
 * `jobId` (`wait` / `place`) = one id for all picks of one job, each with a `waitId` of its own (the Docker suites of one
 * landing check). Absent = whoever picked handed none on: the pick may still belong to a larger job.
 * `cores` = a probed node's nproc (probe events only): the online capacity scripts/lib/cluster-capacity.mts sums.
 * `containers` = standing warm-farm vs active ephemeral counts from the probe's cgroup classification
 * (scripts/lib/pool-disk-quota.mjs); probes carry no app names, so the journal stays per node.
 * No hosts, paths, commands, target URLs, or findings ever enter the journal.
 *
 * Zero dependencies.
 */

import {
  appendFileSync,
  closeSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  statSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveLocalPath } from './kovo-paths.mts'

export const POOL_EVENTS_VERSION = 1
export const POOL_EVENT_TYPES = Object.freeze(['place', 'wait', 'release', 'probe'])
const MAX_EVENTS_BYTES = 4 * 1024 * 1024
const DEFAULT_TAIL_BYTES = 256 * 1024
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const LEASE_ID_RE = /^pl-[a-z0-9]+-[a-f0-9]{12}$/
const ASKS = ['first', 'more']
const PSI_KEYS = ['cpu', 'mem', 'io']
const QUEUE_KEYS = ['running', 'blocked']
const CONTAINER_KEYS = ['standing', 'active']

export function poolEventsPath(env = process.env) {
  if (env.KOVO_POOL_EVENTS_PATH) return env.KOVO_POOL_EVENTS_PATH
  return join(resolveLocalPath('state', { node: null, env }), 'pool-events.jsonl')
}

export function poolEventsDisabled(env = process.env) {
  if (/^(1|true|yes)$/i.test(String(env.KOVO_POOL_EVENTS_OFF ?? ''))) return true
  return !!env.NODE_TEST_CONTEXT && !env.KOVO_POOL_EVENTS_PATH
}

const nonNeg = v => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined)
const name = v => (typeof v === 'string' && NAME_RE.test(v) ? v : undefined)

/** Allowlisted non-negative integer counters (`containers`, `queues`), or undefined when none are present. */
function sanitizeCounts(raw, keys) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
  const out = {}
  for (const k of keys) if (Number.isInteger(raw[k]) && raw[k] >= 0) out[k] = raw[k]
  return Object.keys(out).length ? out : undefined
}

function sanitizePsi(raw) {
  if (!raw || typeof raw !== 'object') return undefined
  const out = {}
  for (const k of PSI_KEYS) if (nonNeg(raw[k]) !== undefined) out[k] = Math.min(100, raw[k])
  return Object.keys(out).length ? out : undefined
}

/** Allowlist one event; returns null for an unknown type or a missing/invalid timestamp. */
export function sanitizePoolEvent(raw, now = Date.now()) {
  if (!raw || typeof raw !== 'object' || !POOL_EVENT_TYPES.includes(raw.type)) return null
  const ts = raw.ts === undefined ? now : nonNeg(raw.ts)
  if (ts === undefined) return null
  const ev = {
    v: POOL_EVENTS_VERSION,
    ts,
    type: raw.type,
    node: name(raw.node),
    jobKind: name(raw.jobKind),
  }
  ev.leaseId =
    typeof raw.leaseId === 'string' && LEASE_ID_RE.test(raw.leaseId) ? raw.leaseId : undefined
  ev.leased = typeof raw.leased === 'boolean' ? raw.leased : undefined
  Object.assign(ev, {
    cores: Number.isInteger(raw.cores) && raw.cores > 0 ? raw.cores : undefined,
    queueWaitMs: nonNeg(raw.queueWaitMs),
    waitId: name(raw.waitId),
    asks: ASKS.includes(raw.asks) ? raw.asks : undefined,
    jobId: name(raw.jobId),
    psi: sanitizePsi(raw.psi),
    queues: sanitizeCounts(raw.queues, QUEUE_KEYS),
    containers: sanitizeCounts(raw.containers, CONTAINER_KEYS),
  })
  for (const k of Object.keys(ev)) if (ev[k] === undefined) delete ev[k]
  return ev
}

const warnStderr = line => process.stderr.write(`${line}\n`)

/**
 * Append one event (sanitized). Returns the written event, or null when disabled / rejected / unwritable.
 * Telemetry never blocks placement: an IO error is reported through `warn` (stderr by default) with its
 * error code only, never thrown and never swallowed.
 */
export function appendPoolEvent(
  event,
  { env = process.env, path, now = Date.now(), warn = warnStderr } = {},
) {
  const p = path ?? poolEventsPath(env)
  if (!path && poolEventsDisabled(env)) return null
  const ev = sanitizePoolEvent(event, now)
  if (!ev) return null
  try {
    mkdirSync(dirname(p), { recursive: true })
    try {
      if (statSync(p).size > MAX_EVENTS_BYTES) renameSync(p, `${p}.1`)
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err
    }
    appendFileSync(p, `${JSON.stringify(ev)}\n`, { mode: 0o600 })
    return ev
  } catch (err) {
    warn(
      `[pool-events] warn: ${ev.type} event not journaled (${err?.code ?? err?.name ?? 'Error'})`,
    )
    return null
  }
}

/**
 * Tail the journal: `{ events, malformed, truncated }` (oldest first). Missing file = no events.
 * Only the last `tailBytes` are read; a partial first line in that window is skipped, never parsed.
 */
export function readPoolEvents({
  env = process.env,
  path,
  sinceMs = 0,
  tailBytes = DEFAULT_TAIL_BYTES,
} = {}) {
  const p = path ?? poolEventsPath(env)
  let fd
  try {
    fd = openSync(p, 'r')
  } catch (err) {
    if (err?.code === 'ENOENT') return { events: [], malformed: 0, truncated: false }
    throw err
  }
  let text
  let truncated = false
  try {
    const size = statSync(p).size
    const start = Math.max(0, size - tailBytes)
    const buf = Buffer.alloc(size - start)
    readSync(fd, buf, 0, buf.length, start)
    text = buf.toString('utf8')
    if (start > 0) {
      truncated = true
      text = text.slice(text.indexOf('\n') + 1)
    }
  } finally {
    closeSync(fd)
  }
  const events = []
  let malformed = 0
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let raw = null
    try {
      raw = JSON.parse(line)
    } catch {
      raw = null // counted below: a torn/corrupt line surfaces as `malformed`, never silently
    }
    const ev = raw && typeof raw.ts === 'number' ? sanitizePoolEvent(raw) : null
    if (!ev) malformed++
    else if (ev.ts >= sinceMs) events.push(ev)
  }
  return { events, malformed, truncated }
}

function percentile(sorted, q) {
  if (sorted.length === 0) return null
  return sorted[Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1)]
}

/**
 * Cluster skew snapshot from live leases + recent events.
 * - jobsByNode: live placement leases per node (every pool node present, 0 when idle).
 * - headlessSkew: (max - min) / max over headless nodes' job counts (0 = perfectly balanced, 1 = one idle).
 * - queueWaitMs: { n, p50, p95, max } over `place` events in the window.
 * - containersByNode ({ standing, active }) / psi: from the latest `probe` event per node in the window.
 * - unleasedPlacements: `place` events with `leased: false` (placements that skipped the lease ledger).
 */
export function computeClusterSkew({
  nodes = [],
  leases = [],
  events = [],
  now = Date.now(),
  windowMs = 30 * 60_000,
} = {}) {
  const jobsByNode = {}
  for (const n of nodes) jobsByNode[n.name] = 0
  for (const l of leases) if (l?.node) jobsByNode[l.node] = (jobsByNode[l.node] ?? 0) + 1
  const headless = nodes.filter(n => !n.interactive).map(n => jobsByNode[n.name] ?? 0)
  const hMax = headless.length ? Math.max(...headless) : 0
  const hMin = headless.length ? Math.min(...headless) : 0
  const headlessSkew =
    hMax > 0 && headless.length > 1 ? Math.round(((hMax - hMin) / hMax) * 100) / 100 : 0
  const recent = events.filter(e => now - e.ts <= windowMs)
  const waits = recent
    .filter(e => e.type === 'place' && e.queueWaitMs !== undefined)
    .map(e => e.queueWaitMs)
  waits.sort((a, b) => a - b)
  const latestProbe = {}
  for (const e of recent) {
    if (e.type === 'probe' && e.node && (!latestProbe[e.node] || latestProbe[e.node].ts <= e.ts))
      latestProbe[e.node] = e
  }
  const containersByNode = {}
  const psi = {}
  for (const [node, e] of Object.entries(latestProbe)) {
    if (e.psi) psi[node] = e.psi
    if (e.containers) containersByNode[node] = { ...e.containers }
  }
  return {
    jobsByNode,
    headlessJobs: headless.reduce((a, b) => a + b, 0),
    headlessSkew,
    queueWaitMs: {
      n: waits.length,
      p50: percentile(waits, 0.5),
      p95: percentile(waits, 0.95),
      max: waits.at(-1) ?? null,
    },
    containersByNode,
    psi,
    unleasedPlacements: recent.filter(e => e.type === 'place' && e.leased === false).length,
  }
}

function fmtMs(ms) {
  if (ms === null || ms === undefined) return '-'
  if (ms < 1000) return `${ms}ms`
  return ms < 120_000 ? `${Math.round(ms / 1000)}s` : `${Math.round(ms / 60_000)}m`
}

/** One line per live lease: `  <node> <jobKind> age=<d> ttl=<d>` (no pids, no lease ids). */
export function formatPoolLeases(leases, now = Date.now()) {
  if (!leases.length) return ['  (no live placement leases)']
  const age = l => `age=${fmtMs(now - Number(l.startedAt))} ttl=${fmtMs(Number(l.expiresAt) - now)}`
  return leases.map(l => `  ${l.node} ${l.jobKind ?? 'generic'} ${age(l)}`)
}

/** Cluster bar: `cluster: local 1j | kovo-worker-1 3j psi(cpu 12 mem 0) 2+4w | ...  headlessSkew=0.67 qwait p95=12s (n=4)`. */
export function formatPoolTop(skew, nodes) {
  const cells = nodes.map(n => {
    const p = skew.psi[n.name]
    const psi = p ? ` psi(cpu ${p.cpu ?? '-'} mem ${p.mem ?? '-'})` : ''
    const c = skew.containersByNode[n.name]
    const ctrs = c ? ` ${c.active ?? '-'}+${c.standing ?? '-'}w` : ''
    return `${n.name} ${skew.jobsByNode[n.name] ?? 0}j${psi}${ctrs}`
  })
  const q = skew.queueWaitMs
  return `cluster: ${cells.join(' | ')}  headlessSkew=${skew.headlessSkew} qwait p95=${fmtMs(q.p95)} (n=${q.n})`
}

/** Compact event lines (newest last): `  -<age> <type> <node> <jobKind> [wait=<d>] [unleased]`. */
export function formatPoolEvents(events, now = Date.now()) {
  return events.map(e => {
    const parts = [`  -${fmtMs(now - e.ts)}`, e.type, e.node ?? '-', e.jobKind ?? '-']
    if (e.queueWaitMs !== undefined) parts.push(`wait=${fmtMs(e.queueWaitMs)}`)
    if (e.leased === false) parts.push('unleased')
    return parts.join(' ')
  })
}
