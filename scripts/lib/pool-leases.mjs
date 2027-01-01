/**
 * pool-leases: THE canonical cross-process placement lease ledger (v2) for the compute pool.
 *
 * Every placement path records a lease here: `pool-scheduler.mjs pick`, the `pool-daemon.mjs` HTTP
 * front end (stateless; its old in-process Map is gone), `pool-exec.mjs` (daemon or direct), and
 * `run-batch.mjs` (via scripts/lib/run-batch-leases.mjs). The next placement folds every live lease
 * into `inflightByNode` (+ pending container reservations) inside ONE locked transaction, so
 * concurrent callers in different processes never double-book a slot.
 *
 * File: `KOVO_POOL_LEASES_PATH`, else `${KOVO_STATE_DIR:-~/.config/kovo}/pool-leases.json`.
 * Disable: `KOVO_POOL_LEASES_OFF=1`; also off under the `node --test` runner unless
 * KOVO_POOL_LEASES_PATH (or an explicit `path`) points at a test ledger. Callers that must never place
 * lease-less (pool-daemon, run-batch) then pass `store: createMemoryLeaseStore()`: the SAME
 * transaction / prune / renew code over a process-local ledger instead of the file.
 *
 * Schema v2: { version: 2, lastPlacedAt: { [node]: epochMs }, gateDemand: { ts, label } | null (gate-first
 *   admission pause, scripts/lib/pool-gate-demand.mts), leases: [{ id, pid, pidStart, pgid,
 *   owner (BootIdentity), caller, node, host?, local?, jobKind, cores, ramGb, containers, startedAt, renewedAt, ttlMs,
 *   expiresAt }] }. v1 files are upgraded on read (containers 0, ttlMs = expiresAt - startedAt).
 *
 * Concurrency: every access (reads included) runs under an owner-checked `<file>.lock` (O_EXCL create
 * holding `pid:nonce:host:bootId:pidStart`, scripts/lib/file-lock.mts). A lock whose holder is dead, or stale (10s), is
 * reclaimed by atomic rename (only one reclaimer wins; a lock re-created meanwhile is put back), and
 * release only unlinks a lock still holding our own token. Writes go through temp-file + rename.
 * Liveness (pruned on every read, `leaseOwnerTreeAlive` in scripts/lib/lease-hang-policy.mts): `expiresAt > now`
 * (decided first: no probe keeps an expired lease) AND the owner tree is alive: the owner PID with a matching
 * start time (PID reuse cannot resurrect a lease; a lease without one trusts its live PID until TTL), or any live member
 * of the lease's process group `pgid` (detached job trees outlive the wrapper that placed them). Long jobs renew via
 * `renewPlacementLease` (heartbeat), so a >15m job never expires while its owner still heartbeats.
 * Lock/IO errors propagate to the caller.
 *
 * Telemetry: every placement decision (`place` / `wait`) and every effective release is journaled to
 * `pool-events.jsonl` (scripts/lib/pool-events.mjs) after the lock is dropped; the journal never blocks.
 *
 * Zero dependencies.
 */

import { randomBytes } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import {
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
  processGroupAlive,
} from './boot-safe-lock.mts'
import { pidStartTime, withFileLockSync } from './file-lock.mts'
import { resolveLocalPath } from './kovo-paths.mts'
import { appendPoolEvent } from './pool-events.mjs'
import {
  GATE_PRIORITY_REASON,
  freshGateDemand,
  formatGatePause,
  nextGateDemand,
  parseGateDemand,
} from './pool-gate-demand.mts'
import { INFLIGHT_RAMP_MS, leaseInflight } from './pool-headroom.mjs'
import { JOB_PROFILES } from './pool-profiles.mjs'
import { leaseOwnerTreeAlive } from './lease-hang-policy.mts'

const LEASES_VERSION = 2
// Coded I/O-class busy error, like the fs errors: pickWithLeases maps coded errors to a ledger-unavailable wait.
const LEASE_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'pool-leases',
  busyCode: 'ELEASELOCKBUSY',
})

/**
 * THE ledger-fault predicate: a coded error (an fs errno, the lock's ELEASELOCKBUSY) is the ledger being unavailable
 * right now, a transient wait re-probed by the caller; any uncoded throw (a TypeError, an unknown job kind, an invalid
 * lease spec) is a permanent fault that no re-probe can heal, so a polling caller must fail instead of waiting forever.
 */
export function isLedgerUnavailable(err) {
  return typeof err?.code === 'string'
}

export function leasesPath(env = process.env) {
  if (env.KOVO_POOL_LEASES_PATH) return env.KOVO_POOL_LEASES_PATH
  return join(resolveLocalPath('state', { node: null, env }), 'pool-leases.json')
}

/**
 * True under the `node --test` runner: NODE_TEST_CONTEXT (per-file child processes, inherited by the scripts
 * they spawn) or, for this process's own env, a `--test` execArgv (`--test-isolation=none` batches set no
 * NODE_TEST_CONTEXT).
 */
export function underTestRunner(
  env = process.env,
  execArgv = env === process.env ? process.execArgv : [],
) {
  return !!env.NODE_TEST_CONTEXT || execArgv.some(a => a === '--test' || a.startsWith('--test='))
}

/**
 * Off when KOVO_POOL_LEASES_OFF=1, or under the `node --test` runner without an explicit
 * KOVO_POOL_LEASES_PATH, so tests never touch the operator's real ledger.
 */
export function leasesDisabled(
  env = process.env,
  execArgv = env === process.env ? process.execArgv : [],
) {
  if (/^(1|true|yes)$/i.test(String(env.KOVO_POOL_LEASES_OFF ?? ''))) return true
  if (env.KOVO_POOL_LEASES_PATH) return false
  return underTestRunner(env, execArgv)
}

const emptyLedger = () => ({
  version: LEASES_VERSION,
  leases: [],
  lastPlacedAt: {},
  gateDemand: null,
})

/** Process-local ledger with the file ledger's exact semantics (used only when the file is disabled). */
export function createMemoryLeaseStore() {
  return { kind: 'memory', ledger: emptyLedger() }
}

/**
 * `lease`'s owner-tree probes: the owner PID through boot-safe `ownerAlive` (a PID recycled after a power cut, or
 * reused on this boot, is dead), a `-pgid` through `processGroupAlive(pgid)` (`kill(-pgid, 0)` succeeds or EPERM). A lease written before the
 * `owner` field keeps the PID probe plus its `pidStart` check in `leaseOwnerTreeAlive`.
 */
function leaseOwnerProbes(lease) {
  const owner = parseBootIdentity(lease.owner)
  return { signalable: t => (t > 0 ? ownerAlive(t, owner) : processGroupAlive(-t)), pidStartTime }
}

/** Keep only `{ [node]: finite epochMs }` entries so a hand-edited ledger cannot poison LRP ordering. */
function parseLastPlacedAt(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {}
  return Object.fromEntries(
    Object.entries(raw).filter(([, ts]) => typeof ts === 'number' && Number.isFinite(ts)),
  )
}

const num = (v, d = 0) => (Number.isFinite(Number(v)) ? Number(v) : d)

/** Normalise one v1/v2 lease record to the v2 shape (null = unusable). */
function upgradeLease(l) {
  if (!l || typeof l !== 'object' || typeof l.node !== 'string' || typeof l.id !== 'string')
    return null
  const startedAt = num(l.startedAt)
  const expiresAt = num(l.expiresAt)
  return {
    ...l,
    pidStart: l.pidStart ?? null,
    pgid: Number.isInteger(l.pgid) ? l.pgid : null,
    caller: typeof l.caller === 'string' ? l.caller : null,
    jobKind: l.jobKind ?? 'generic',
    cores: num(l.cores),
    ramGb: num(l.ramGb),
    containers: num(l.containers),
    startedAt,
    renewedAt: num(l.renewedAt, startedAt),
    ttlMs: num(l.ttlMs, Math.max(0, expiresAt - startedAt)),
    expiresAt,
  }
}

function ledgerOf(raw) {
  if (!raw || typeof raw !== 'object') return emptyLedger()
  return {
    version: LEASES_VERSION,
    leases: Array.isArray(raw.leases) ? raw.leases.map(upgradeLease).filter(Boolean) : [],
    lastPlacedAt: parseLastPlacedAt(raw.lastPlacedAt),
    gateDemand: parseGateDemand(raw.gateDemand),
  }
}

function parseLedger(text) {
  try {
    return ledgerOf(JSON.parse(text))
  } catch (err) {
    // Corrupt / partial legacy file: start a fresh ledger (leases are advisory, TTL-bounded), but
    // never silently: surface the reset so a recurring writer bug stays visible.
    const reason = err instanceof Error ? err.name : 'Error'
    process.stderr.write(
      `[pool-leases] corrupt ledger (${reason}, ${String(text ?? '').length} bytes); resetting to an empty ledger\n`,
    )
    return emptyLedger()
  }
}

function readLedgerFile(path, parse = parseLedger) {
  try {
    return parse(readFileSync(path, 'utf8'))
  } catch (err) {
    if (err?.code === 'ENOENT') return emptyLedger()
    throw err
  }
}

function writeLedgerFile(path, ledger) {
  mkdirSync(dirname(path), { recursive: true })
  const tmp = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  writeFileSync(tmp, `${JSON.stringify(ledger)}\n`, { mode: 0o600 })
  renameSync(tmp, path)
}

function pruneLeases(leases, now) {
  return leases.filter(l => leaseOwnerTreeAlive(l, now, leaseOwnerProbes(l)))
}

function resolveOpts(o = {}) {
  const env = o.env ?? process.env
  const store = o.store ?? null
  return {
    env,
    store,
    path: o.path ?? leasesPath(env),
    now: o.now ?? Date.now(),
    off: store
      ? false
      : o.path
        ? leasesDisabled({ ...env, KOVO_POOL_LEASES_PATH: o.path })
        : leasesDisabled(env),
  }
}

/** Lock, load, prune (expired + dead owner trees), run `mutate(ledger)`, persist when changed. */
function transact(o, mutate) {
  const run = (ledger, persist) => {
    const before = ledger.leases.length
    ledger.leases = pruneLeases(ledger.leases, o.now)
    const res = mutate(ledger)
    if (res?.dirty || ledger.leases.length !== before) persist(ledger)
    return res?.value
  }
  if (o.store) return run(o.store.ledger, () => {})
  return withFileLockSync(
    o.path,
    () => run(readLedgerFile(o.path), ledger => writeLedgerFile(o.path, ledger)),
    LEASE_LOCK,
  )
}

/**
 * One locked, consistent snapshot: live leases (pruned on read; the pruned ledger is persisted) plus
 * the `lastPlacedAt` map ({ [node]: epochMs }) for least-recently-placed tie-breaks, plus the fresh `gateDemand`.
 */
export function readLeaseSnapshot(opts = {}) {
  const o = resolveOpts(opts)
  if (o.off) return { leases: [], lastPlacedAt: {}, gateDemand: null }
  return transact(o, ledger => ({
    value: {
      leases: ledger.leases.map(l => ({ ...l })),
      lastPlacedAt: { ...ledger.lastPlacedAt },
      gateDemand: freshGateDemand(ledger.gateDemand, o.now),
    },
  }))
}

/**
 * One mark per node of `nodes` without a live lease; the node's next placement (a later millisecond) changes it. For a waiter that looks on
 * every change of the ledger (tests-only-wake.mts): it takes no lock and writes nothing, and the file is always whole
 * (written by rename). It decides no placement. Throws when the file cannot be read or is damaged.
 */
export function freeNodeMarks(nodes, { env = process.env, now = Date.now() } = {}) {
  const ledger = readLedgerFile(leasesPath(env), text => ledgerOf(JSON.parse(text)))
  const theirs = ledger.leases.filter(l => nodes.includes(l.node))
  const leased = new Set(pruneLeases(theirs, now).map(l => l.node))
  return nodes.filter(n => !leased.has(n)).map(n => `${n}@${ledger.lastPlacedAt[n] ?? 0}`)
}

/**
 * Fold leases into pool-scheduler's inflightByNode shape ({ [node]: { cores, ramGb, jobs, gates } }; `gates` = live
 * GATE_JOB_KINDS leases, read by the per-node gate cap) with THE shared
 * turbo model (pool-headroom `leaseInflight`: 45s decay-only CPU launch reservation, RAM ramp residual, I/O-bound
 * 0.5 core / 2 GiB `claude` billing), so pool-daemon, run-batch, warm-farm-placement and `pick` agree on headroom.
 * The pre-turbo per-caller `weight` override is retired: extra arguments are ignored.
 */
export function leasesToInflight(leases, now = Date.now()) {
  return leaseInflight(leases, now)
}

/**
 * Probed nodes with the containers of leases still inside the start-up ramp (placed, containers not
 * yet visible to the cgroup probe) added to `activeContainers` AND, when the probe reports it,
 * `activeEphemeralContainers` (pool-disk-quota `dockerAdmission` counts that one first), so
 * pool-scheduler's Docker admission (`containers_saturated`) counts reservations, not just running containers.
 */
export function withContainerReservations(nodes, leases, now = Date.now()) {
  const reserved = {}
  for (const l of leases ?? []) {
    if (!(l?.containers > 0) || now - Number(l.startedAt) >= INFLIGHT_RAMP_MS) continue
    reserved[l.node] = (reserved[l.node] ?? 0) + l.containers
  }
  return (nodes ?? []).map(n => {
    const add = reserved[n.name]
    if (!add || !Number.isFinite(n.activeContainers)) return n
    const ephemeral = Number.isFinite(n.activeEphemeralContainers)
      ? { activeEphemeralContainers: n.activeEphemeralContainers + add }
      : {}
    return {
      ...n,
      activeContainers: n.activeContainers + add,
      ...ephemeral,
      reservedContainers: add,
    }
  })
}

function newLease(ledger, decision, spec, now, callerKind) {
  const { node } = decision
  if (!node || typeof node !== 'string') throw new Error('pool-leases: node is required')
  const ttlMs = Number(spec.ttlMs)
  if (!(ttlMs > 0)) throw new Error('pool-leases: ttlMs must be > 0')
  const jobKind = requireJobKind(spec.jobKind ?? callerKind)
  const pid = Number.isInteger(spec.pid) && spec.pid > 0 ? spec.pid : process.pid
  const owner = bootIdentity(pid)
  const lease = {
    id: `pl-${now.toString(36)}-${randomBytes(6).toString('hex')}`,
    pid,
    pidStart: owner.pidStart,
    owner,
    pgid: Number.isInteger(spec.pgid) && spec.pgid > 1 ? spec.pgid : null,
    caller: typeof spec.caller === 'string' ? spec.caller.slice(0, 128) : null,
    node,
    ...(decision.host ? { host: decision.host } : {}),
    ...(decision.local !== undefined ? { local: !!decision.local } : {}),
    jobKind,
    cores: num(spec.cores),
    ramGb: num(spec.ramGb),
    containers: num(spec.containers, JOB_PROFILES[jobKind]?.containers ?? 0),
    ...(spec.alone === true ? { alone: true } : {}),
    startedAt: now,
    renewedAt: now,
    ttlMs,
    expiresAt: now + ttlMs,
  }
  ledger.leases.push(lease)
  ledger.lastPlacedAt[node] = now
  return lease
}

/** Drop one lease by id. Returns true when it existed (journaled as a `release` event). */
export function releasePlacementLease(id, opts = {}) {
  const o = resolveOpts(opts)
  if (o.off || !id) return false
  const dropped = transact(o, ledger => {
    const hit = ledger.leases.find(l => l.id === id) ?? null
    if (hit) ledger.leases = ledger.leases.filter(l => l.id !== id)
    return { dirty: !!hit, value: hit }
  })
  if (!dropped) return false
  const ev = { type: 'release', node: dropped.node, jobKind: dropped.jobKind, leaseId: id }
  appendPoolEvent({ ...ev, ts: o.now }, { env: o.env })
  return true
}

/** Every lease and `place` event names a known job kind: a missing / unknown kind is a hard error, never `generic`. */
function requireJobKind(kind) {
  if (typeof kind === 'string' && Object.hasOwn(JOB_PROFILES, kind)) return kind
  throw new TypeError(
    `pool-leases: placement needs a known jobKind (got ${JSON.stringify(kind ?? null)})`,
  )
}

/**
 * Journal one refusal of a job. `wait` is that job's own wait (pool-critical-waiter `JobWait`; null: a pick nobody
 * retries): its first refusal is kept there, where the job's next pick finds it, in this process or another. `jobId`: the
 * id all picks of that job share, when its caller has one.
 */
export function journalWait({ jobKind, wait = null, jobId, now = Date.now(), env = process.env }) {
  if (wait) wait.since ??= now
  const ev = { type: 'wait', ts: now, jobKind, waitId: wait?.id, asks: wait?.asks, jobId }
  appendPoolEvent(ev, { env })
}

function journalPlacement({ decision, rec, jobKind, wait, jobId, now, env }) {
  const kind = rec?.jobKind ?? jobKind
  if (decision?.action === 'wait') return journalWait({ jobKind: kind, wait, jobId, now, env })
  if (decision?.action !== 'place') return
  requireJobKind(kind)
  const queueWaitMs = Math.max(0, now - (wait?.since ?? now))
  if (wait) wait.since = null // over: a later refusal of the same job starts anew
  const ev = { type: 'place', ts: now, node: decision.node, jobKind: kind, leased: !!rec }
  const asked = { waitId: wait?.id, asks: wait?.asks, jobId }
  appendPoolEvent({ ...ev, leaseId: rec?.id, queueWaitMs, ...asked }, { env })
}

/**
 * Heartbeat: extend a live lease to `now + ttlMs` (default: its recorded ttlMs) and optionally bind
 * the process group `pgid` of the job it covers, or book other `cores` for what it runs from now on.
 * Returns the renewed lease, or null when it is gone (expired / owner dead / released): the caller must then re-place,
 * never run lease-less.
 */
export function renewPlacementLease(id, { ttlMs, pgid, cores, ...opts } = {}) {
  const o = resolveOpts(opts)
  if (o.off || !id) return null
  return transact(o, ledger => {
    const lease = ledger.leases.find(l => l.id === id)
    if (!lease) return { value: null }
    if (ttlMs !== undefined) {
      if (!(Number(ttlMs) > 0)) throw new Error('pool-leases: ttlMs must be > 0')
      lease.ttlMs = Number(ttlMs)
    }
    if (Number.isInteger(pgid) && pgid > 1) lease.pgid = pgid
    if (cores !== undefined) lease.cores = num(cores)
    lease.renewedAt = o.now
    lease.expiresAt = o.now + lease.ttlMs
    return { dirty: true, value: { ...lease } }
  })
}

/**
 * Read + select + record as ONE locked transaction, so N concurrent picks serialize and each sees the
 * leases of the picks before it (no stampede onto the same idle worker).
 * `select({ inflightByNode, lastPlacedAt, leases, gateDemand })` returns a selectNode() decision (`gateDemand`: the
 * fresh gate demand, forwarded to selectNode so non-gate jobs pause); `lease(decision)` returns
 * { jobKind, pid, pgid?, caller?, ttlMs, cores, ramGb, containers? } to record, or null to skip.
 * `trackGateDemand`: this merge-gate pick may record a gate demand (pool-gate-demand `nextGateDemand`); any
 * merge-gate placed on a remote node clears it. The decision is journaled (`place` with `leased`/`queueWaitMs`, or
 * `wait`) unless `journal: false` (a dry run that places nothing); `jobKind` labels `wait` events, which record no lease.
 * `wait`: the job's wait across its picks (`journalWait`); absent, the pick is the job's only one. `jobId`: `journalWait`.
 * `inflightByNode` is always the shared turbo fold (`leaseInflight`); a legacy `weight` option is ignored.
 */
export function transactPlacement({
  select,
  lease,
  jobKind,
  journal = true,
  trackGateDemand = false,
  wait = null,
  jobId,
  ...opts
}) {
  const o = resolveOpts(opts)
  const res = o.off
    ? {
        decision: select({ inflightByNode: {}, lastPlacedAt: {}, leases: [], gateDemand: null }),
        lease: null,
        activeLeases: 0,
      }
    : selectAndRecord(o, { select, lease, jobKind, track: trackGateDemand && journal })
  // A disabled ledger records nothing: the kind still comes from the caller or its lease spec (never dropped).
  const kind =
    jobKind ??
    (o.off && res.decision?.action === 'place' ? lease?.(res.decision)?.jobKind : undefined)
  if (journal) {
    logGatePause(res.decision, kind, o.now)
    journalPlacement({
      decision: res.decision,
      rec: res.lease,
      jobKind: kind,
      wait,
      jobId,
      now: o.now,
      env: o.env,
    })
  }
  return res
}

/** Last `<demand ts>:<kind>` this process reported, so one pause episode prints one stderr line per job kind. */
let lastGatePause = ''
function logGatePause(decision, jobKind, now) {
  const demand = decision?.reason === GATE_PRIORITY_REASON ? decision.gateDemand : null
  const key = demand ? `${demand.ts}:${jobKind}` : ''
  if (!demand || key === lastGatePause) return
  lastGatePause = key
  process.stderr.write(`[pool-leases] ${formatGatePause(jobKind, demand, now)}\n`)
}

function selectAndRecord(o, { select, lease, jobKind, track }) {
  return transact(o, ledger => {
    const leases = ledger.leases.map(l => ({ ...l }))
    const gateDemand = freshGateDemand(ledger.gateDemand, o.now)
    const decision = select({
      inflightByNode: leaseInflight(leases, o.now),
      lastPlacedAt: { ...ledger.lastPlacedAt },
      leases,
      gateDemand,
    })
    const spec = decision?.action === 'place' && lease ? lease(decision) : null
    const rec = spec ? newLease(ledger, decision, spec, o.now, jobKind) : null
    const next = nextGateDemand({ decision, jobKind, track, now: o.now })
    const demandMoved = next !== undefined && (next !== null || ledger.gateDemand !== null)
    if (demandMoved) ledger.gateDemand = next
    return {
      dirty: !!rec || demandMoved,
      value: { decision, lease: rec, activeLeases: leases.length },
    }
  })
}
