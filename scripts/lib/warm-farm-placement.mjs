/**
 * warm-farm-placement: topology-driven placement + renewable peak-RSS leases for every remote warm-farm scan,
 * replay, probe and KVM cert (scripts/lib/warm-farm-topology.mjs decides each pinned app's home node).
 *
 *  - Verify cap: every warm-farm scan runs with `KOVO_DOCKER_VERIFY_CONCURRENCY` <= 4
 *    (`verifyConcurrency` / `scanEnvPairs`; an operator value above 4 is clamped, never raised).
 *  - SANDBOX-RULE (fail closed): a job kind's pool-profiles `sandbox` consumer must be admitted by the node's
 *    registry-verified `sandboxRuntime` (pool-registry `sandboxAdmits`, discovered through `loadPoolConfig`):
 *    `untrusted_target` kinds (warm-farm / flash-scan / bench-scan / lab-witness) land ONLY on a verified
 *    `podman_rootless_delegated` node. Every other candidate is refused (`sandbox_runtime_unverified`, surfaced in
 *    the decision's `rejected`); with none left the reserve answers `refuse` and acquisition stops polling.
 *  - Runtime smoke (INFRA-GUARD: a, fail closed): every container-booting kind also needs the node's passing
 *    one-container smoke for its current `sandboxRuntime` + worker image (runtime-smoke-gate ledger, recorded by
 *    `kovo-runtime-smoke.mts --record` / `sync-warm-farm.sh --preflight`); a missing, failed, stale or unreadable
 *    record refuses the node (`runtime_smoke_unverified` / `_failed` / `_stale` + remediation) like the SANDBOX-RULE.
 *  - Peak-RSS leases (no slot counts): a lease reserves its app's empirical peak RSS (`warm-farm-peak-rss.json`,
 *    recorded by `withFarmPeakRssLease` from the app containers' cgroup v2 `memory.peak`), else for an unseen app the
 *    kind's container weight x the registered per-container cgroup ceiling (`MAX_LAB_CONTAINER_MEMORY_BYTES`,
 *    src/server/run-safety-budgets.ts), never below the kind's profile `ramGb`. Admission sums the FULL `ramGb` of
 *    every live ledger lease on a node (no ramp decay) and admits only while that plus the request fits the node's
 *    usable RAM (probed `MemTotal` minus its reserve), inside ONE canonical pool-leases `transactPlacement` lock:
 *    concurrent placements cannot both pass a stale free-RAM check (`peak_rss_headroom_exhausted`). An unprobed
 *    node has no known capacity and is never admitted (`node_capacity_unprobed`).
 *  - The admitted nodes then go through pool-scheduler `selectNode` (load + disk + container admission) with every
 *    ramping lease's container reservation folded in (`withContainerReservations`) and the shared turbo in-flight
 *    fold (pool-headroom `leaseInflight`); the lease records its profile's container weight.
 *  - Standing cap: a topology node's `maxStandingContainers` refuses a probed node whose resting warm
 *    containers (`standingWarmContainers`) exceed it (`standing_containers_over_cap`, surfaced in the
 *    decision's `rejected`); an unknown reading never refuses (pool-disk-quota convention).
 *  - Targets: a pinned `node`, else THIS machine's topology node, else (`anyNode`) every verified registry node the
 *    kind's sandbox consumer admits (dynamic discovery: no node list or scan count is hardcoded).
 *  - Leases are renewable: `startLeaseRenewal` heartbeats the SAME lease in place every TTL/3 through the
 *    canonical `renewPlacementLease` (startedAt, RSS reservation, container reservation and least-recently-placed
 *    order are untouched); only a lease already pruned under us is re-recorded on the same node.
 *    `withFarmPeakRssLease` acquires, renews, records the observed peak, and always stops + releases in `finally`.
 *  - Warm-farm power (warm-farm-pause.mts): a held slot wakes its app's resting `warm-<app>*` containers (the
 *    whole farm for an app-less lease; `docker start` stopped ones, `docker unpause` paused ones) before it
 *    resolves; release stamps the node's idle clock and reclaims the released app's containers while other app
 *    leases stay live, or the node's idle `warm-*` containers once no bench lease remains (`docker stop` by
 *    default, `KOVO_WARM_FARM_IDLE_MODE=pause` opt-in; fail-open). `createWarmFarmIdleSweep` is the coord-backlog-drainer daemon's
 *    standing 15-minute sweep over every headless node (stacks left by crashed / manual runs).
 */
import { readFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { MAX_LAB_CONTAINER_MEMORY_BYTES } from '../../src/server/core/budgets/run-safety-budgets-lab.ts'
import {
  DEFAULT_JOB_KIND,
  computeHeadroom,
  leaseTtlMs,
  loadPoolConfig,
  probePool,
  resolveProfile,
  selectNode,
  sshExec,
} from '../pool-scheduler.mjs'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { withFileLockSync } from './file-lock.mts'
import { resolveLocalPath } from './kovo-paths.mts'
import {
  readLeaseSnapshot,
  releasePlacementLease,
  renewPlacementLease,
  transactPlacement,
  withContainerReservations,
} from './pool-leases.mjs'
import { endJobWait, newJobWait, standJobWait } from './pool-critical-waiter.mts'
import { LIBPOD_SCOPE_GLOB } from './pool-podman-probe.mts'
import { sandboxAdmits } from './pool-registry.mts'
import { execFilePromise } from './pool-remote-run.mts'
import {
  readRuntimeSmokeRecords,
  runtimeSmokeRecordsPath,
  runtimeSmokeRefusals,
  smokeWorkerImage,
} from './runtime-smoke-gate.mts'
import { baseApp } from './arena-pair-eligibility.mts'
import {
  APP_NAME_RE,
  assertNoRemoteDockerHost,
  headlessNodes,
  loadWarmFarmTopology,
  standingContainerCaps,
} from './warm-farm-topology.mjs'
import {
  liveBenchLeases,
  markWarmFarmBusy,
  pauseIdleWarmFarm,
  reclaimAppWarmFarm,
  unpauseWarmFarm,
  warmLeaseCaller,
  warmScopeOf,
} from './warm-farm-pause.mts'

export const WARM_FARM_VERIFY_CONCURRENCY = 4
export const PLACEMENT_POLL_MS = 15_000
/** Standing idle-pause sweep period (matches warm-farm-pause's default idle window). */
export const WARM_FARM_SWEEP_INTERVAL_MS = 15 * 60_000
const PEAK_RSS_SCHEMA = 'warm-farm-peak-rss/v1'
const GIB = 1024 ** 3
const PEAK_RSS_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'warm-farm-peak-rss',
})
/** Wall-clock bound of one peak-RSS cgroup read on a node (ssh connect + podman ps + cat). */
const PEAK_RSS_READ_TIMEOUT_MS = 20_000

/** `KOVO_DOCKER_VERIFY_CONCURRENCY` for a warm-farm scan: the operator value clamped to [1, 4], else 4. */
export function verifyConcurrency(env = process.env) {
  const n = Number(String(env.KOVO_DOCKER_VERIFY_CONCURRENCY ?? '').trim())
  if (!Number.isFinite(n) || n < 1) return WARM_FARM_VERIFY_CONCURRENCY
  return Math.min(WARM_FARM_VERIFY_CONCURRENCY, Math.floor(n))
}

/** `KEY=VAL` pairs every warm-farm scan carries (`warm-oss-farm.sh scan --env <pair>`). */
export function scanEnvPairs(env = process.env) {
  return [`KOVO_DOCKER_VERIFY_CONCURRENCY=${verifyConcurrency(env)}`]
}

/** The local machine's pool node (`KOVO_POOL_NODE`, else the hostname) when it is a topology node. */
export function localPoolNode(topology, env = process.env, host = hostname()) {
  const nodes = headlessNodes(topology)
  return [env.KOVO_POOL_NODE, host].find(n => n && nodes.includes(n)) ?? null
}

/** Empirical peak-RSS ledger: `<state>/warm-farm-peak-rss.json` (beside pool-leases and warm-farm-idle). */
function peakRssPath(env) {
  return join(resolveLocalPath('state', { node: null, env }), 'warm-farm-peak-rss.json')
}

/** `{ [app]: { peakRssBytes, observedAt } }`; an absent ledger is empty, a malformed one throws (fail closed). */
function readPeakRss(path) {
  let text
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if (err?.code === 'ENOENT') return {}
    throw new Error(`warm-farm-peak-rss: ${path} unreadable (${err?.code ?? err?.message})`)
  }
  const doc = JSON.parse(text)
  if (doc?.schema !== PEAK_RSS_SCHEMA || !doc.apps || typeof doc.apps !== 'object')
    throw new Error(`warm-farm-peak-rss: ${path} is not ${PEAK_RSS_SCHEMA}`)
  for (const [app, rec] of Object.entries(doc.apps))
    if (!APP_NAME_RE.test(app) || !Number.isSafeInteger(rec?.peakRssBytes) || rec.peakRssBytes <= 0)
      throw new Error(`warm-farm-peak-rss: ${path} has a malformed entry`)
  return doc.apps
}

/** Fold one observation into the ledger under its file lock (monotonic max per app); returns the stored peak. */
function recordPeakRss(path, app, bytes, now) {
  return withFileLockSync(
    path,
    () => {
      const apps = readPeakRss(path)
      const peakRssBytes = Math.max(apps[app]?.peakRssBytes ?? 0, bytes)
      apps[app] = { peakRssBytes, observedAt: now }
      atomicWriteJsonSync(path, { schema: PEAK_RSS_SCHEMA, apps })
      return peakRssBytes
    },
    PEAK_RSS_LOCK,
  )
}

/**
 * RAM (GiB) one lease of `jobKind` for `app` reserves: the app's recorded empirical peak RSS, else (unseen app or
 * no app) the registered per-container cgroup ceiling `MAX_LAB_CONTAINER_MEMORY_BYTES`, never below the kind's
 * profile `ramGb` (an unseen stack is never reserved less than one full lab container nor its predicted cost).
 */
function peakRssReservation({ app = null, jobKind, env = process.env }) {
  const prof = resolveProfile(jobKind)
  const key = app ? baseApp(app) : null
  const seen = key ? readPeakRss(peakRssPath(env))[key]?.peakRssBytes : undefined
  if (seen) return { ramGb: seen / GIB, source: 'empirical' }
  return { ramGb: Math.max(prof.ramGb, MAX_LAB_CONTAINER_MEMORY_BYTES / GIB), source: 'ceiling' }
}

/** Full (undecayed) RAM reservation of every live ledger lease per node. */
function reservedRamGb(leases) {
  const out = {}
  for (const l of leases ?? [])
    if (l?.node) out[l.node] = (out[l.node] ?? 0) + (Number(l.ramGb) || 0)
  return out
}

const leaseSpec = (jobKind, ttlMs, ramGb, app) => {
  const prof = resolveProfile(jobKind)
  return {
    jobKind,
    pid: process.pid,
    caller: warmLeaseCaller(jobKind, app ? baseApp(app) : null),
    ttlMs,
    cores: prof.cores,
    ramGb,
    containers: prof.containers,
  }
}

/** Refusal for a probed node holding more resting warm containers than its topology cap (null = admitted / unknown). */
function standingCapRefusal(node, cap) {
  const standing = node?.standingWarmContainers
  if (!(cap > 0) || !Number.isFinite(standing) || standing <= cap) return null
  return { node: node.name, reason: 'standing_containers_over_cap', standing, cap }
}

/** Refusal when the node's committed peak-RSS reservations plus `needGb` exceed its usable RAM (null = fits). */
function peakRssRefusal(node, committedGb, needGb) {
  const capacityGb = Number.isFinite(node?.memTotalKb) ? computeHeadroom(node).usableRamGb : NaN
  if (!Number.isFinite(capacityGb))
    return { node: node.name, reason: 'node_capacity_unprobed', needGb }
  if (committedGb + needGb <= capacityGb) return null
  return { node: node.name, reason: 'peak_rss_headroom_exhausted', committedGb, needGb, capacityGb }
}

/** Refusals for candidate nodes whose registry-verified sandbox runtime does not admit `jobKind` (SANDBOX-RULE). */
function sandboxRefusals(nodes, jobKind, registry) {
  const consumer = resolveProfile(jobKind).sandbox
  const runtimes = Object.fromEntries(registry.map(n => [n.name, n.sandboxRuntime ?? 'none']))
  return nodes
    .filter(n => !sandboxAdmits(runtimes[n] ?? 'none', consumer))
    .map(n => ({
      node: n,
      reason: 'sandbox_runtime_unverified',
      sandboxRuntime: runtimes[n] ?? 'none',
      consumer,
    }))
}

/**
 * Refusals for sandbox-admitted candidates without a valid passing one-container runtime smoke (runtime-smoke-gate:
 * the node's current registry `sandboxRuntime` + worker image); only kinds that boot containers (`sandbox` consumer
 * other than `none`) are gated. An unreadable smoke ledger refuses every candidate (fail closed).
 */
function smokeRefusals(nodes, jobKind, registry, env) {
  if (resolveProfile(jobKind).sandbox === 'none') return []
  const ledger = readRuntimeSmokeRecords(runtimeSmokeRecordsPath(env))
  return runtimeSmokeRefusals(nodes, registry, ledger, smokeWorkerImage(env))
}

/**
 * ONE locked reserve through the canonical pool-leases `transactPlacement`. Candidates whose registry sandbox runtime
 * does not admit the kind, then those without a valid passing runtime smoke (`runtime_smoke_unverified` /
 * `_failed` / `_stale`, with remediation), are refused first (none left -> `refuse`). Inside the ledger lock, each probed candidate
 * must fit `ramGb` (default: `peakRssReservation`) on top of every live lease's full RAM reservation and pass its
 * topology standing cap; the admitted nodes go through pool-scheduler `selectNode` with ramping container
 * reservations folded in. Without `state` (no probe) no capacity is known: the reserve waits (`node_capacity_unprobed`).
 * `topology` defaults to the live warm-farm topology, `registry` to `loadPoolConfig`.
 * Returns `{ decision, lease }`; a ledger error propagates (callers fail the placement closed).
 */
export function reserveSlot({
  nodes,
  jobKind = DEFAULT_JOB_KIND,
  app = null,
  ramGb = null,
  ttlMs = leaseTtlMs(jobKind),
  state = null,
  topology = null,
  registry = null,
  wait = null,
  leaseOpts = {},
}) {
  const env = leaseOpts.env ?? process.env
  assertNoRemoteDockerHost(env)
  const caps = standingContainerCaps(topology ?? loadWarmFarmTopology({ env }))
  const pool = registry ?? loadPoolConfig({ env })
  const unsandboxed = sandboxRefusals(nodes, jobKind, pool)
  const sandboxed = nodes.filter(n => !unsandboxed.some(r => r.node === n))
  const unverified = [...unsandboxed, ...smokeRefusals(sandboxed, jobKind, pool, env)]
  const verified = nodes.filter(n => !unverified.some(r => r.node === n))
  const needGb = ramGb ?? peakRssReservation({ app, jobKind, env }).ramGb
  const now = leaseOpts.now ?? Date.now()
  const select = ({ inflightByNode, lastPlacedAt, leases, gateDemand }) => {
    if (verified.length === 0) {
      const reason = unverified.at(-1)?.reason ?? 'sandbox_runtime_unverified'
      return { action: 'refuse', reason, rejected: unverified }
    }
    const probed = (state?.nodes ?? []).filter(n => verified.includes(n.name))
    const unprobed = verified
      .filter(n => !probed.some(p => p.name === n))
      .map(n => ({ node: n, reason: 'node_capacity_unprobed', needGb }))
    const committed = reservedRamGb(leases)
    const refused = [
      ...unverified,
      ...unprobed,
      ...probed.map(n => peakRssRefusal(n, committed[n.name] ?? 0, needGb)).filter(Boolean),
      ...probed.map(n => standingCapRefusal(n, caps[n.name])).filter(Boolean),
    ]
    const admitted = probed.filter(n => !refused.some(r => r.node === n.name))
    if (admitted.length === 0) {
      const binding = refused.find(r => !unverified.includes(r))
      return { action: 'wait', reason: binding.reason, rejected: refused }
    }
    const candidates = { nodes: withContainerReservations(admitted, leases, now) }
    const d = selectNode(candidates, jobKind, inflightByNode, { lastPlacedAt, gateDemand })
    return refused.length > 0 ? { ...d, rejected: [...refused, ...(d.rejected ?? [])] } : d
  }
  const lease = () => leaseSpec(jobKind, ttlMs, needGb, app)
  const res = transactPlacement({ ...leaseOpts, now, jobKind, select, lease, wait })
  return { decision: res.decision, lease: res.lease }
}

const sleep = ms => new Promise(r => setTimeout(r, ms))

/**
 * Poll `reserveSlot` until a node admits the lease, `waitMs` passes, or the reserve answers `refuse` (no candidate
 * may ever host the kind: never polled). `probe()` (optional) returns a fresh probePool state per attempt. The RAM
 * reservation is resolved once (`ramGb`, else `peakRssReservation`). Resolves
 * `{ node, host, leaseId, jobKind, ttlMs, ramGb, app }` or `{ node: null, reason, rejected }`.
 */
export async function acquireSlot({ probe, waitMs = 0, pollMs = PLACEMENT_POLL_MS, ...spec }) {
  const jobKind = spec.jobKind ?? DEFAULT_JOB_KIND
  const ttlMs = spec.ttlMs ?? leaseTtlMs(jobKind)
  const app = spec.app ?? null
  const env = spec.leaseOpts?.env ?? process.env
  const ramGb = spec.ramGb ?? peakRssReservation({ app, jobKind, env }).ramGb
  const deadline = Date.now() + waitMs
  const wait = newJobWait(jobKind, true)
  try {
    for (;;) {
      const state = probe ? await probe() : null
      const { decision: d, lease } = reserveSlot({ ...spec, jobKind, ttlMs, ramGb, state, wait })
      if (d?.action === 'place') {
        const node = d.node
        const host = d.host ?? node
        return { node, host, leaseId: lease?.id ?? null, jobKind, ttlMs, ramGb, app }
      }
      if (d?.action === 'refuse' || Date.now() >= deadline)
        return { node: null, reason: d?.reason ?? 'pool_saturated', rejected: d?.rejected ?? [] }
      standJobWait(wait, { env })
      await sleep(pollMs)
    }
  } finally {
    endJobWait(wait, { env })
  }
}

/**
 * Heartbeat a slot's lease in place (`renewPlacementLease`: same id, fresh `expiresAt`, unchanged
 * startedAt / RSS + container reservation / placement order). A lease already pruned under us (TTL lapsed while
 * the event loop was blocked) is re-recorded on the same node, never left lease-less.
 */
export function renewSlotLease(slot, leaseOpts = {}) {
  if (!slot?.leaseId) return null
  if (renewPlacementLease(slot.leaseId, { ...leaseOpts, ttlMs: slot.ttlMs })) return slot.leaseId
  const select = () => ({
    action: 'place',
    node: slot.node,
    host: slot.host ?? slot.node,
    forced: true,
  })
  const res = transactPlacement({
    ...leaseOpts,
    jobKind: slot.jobKind,
    select,
    lease: () => leaseSpec(slot.jobKind, slot.ttlMs, slot.ramGb, slot.app),
  })
  if (!res.lease) return null
  slot.leaseId = res.lease.id
  return slot.leaseId
}

/**
 * Renew every TTL/3 until `stop()`. `stop()` clears the timer and releases the current lease; it is
 * idempotent. A failed renewal is reported through `onError` (the TTL still bounds the stale lease).
 */
export function startLeaseRenewal(slot, { leaseOpts = {}, intervalMs, onError } = {}) {
  const every = intervalMs ?? Math.max(1_000, Math.floor((slot?.ttlMs ?? 0) / 3))
  const report =
    onError ?? (e => process.stderr.write(`[warm-farm-placement] renew: ${e?.message}\n`))
  let timer = null
  if (slot?.leaseId) {
    timer = setInterval(() => {
      try {
        renewSlotLease(slot, leaseOpts)
      } catch (err) {
        report(err)
      }
    }, every)
    timer.unref?.()
  }
  let stopped = false
  return {
    stop() {
      if (stopped) return
      stopped = true
      if (timer) clearInterval(timer)
      try {
        if (slot?.leaseId) releasePlacementLease(slot.leaseId, leaseOpts)
      } catch (err) {
        report(err) // the lease TTL / dead-PID prune still bounds it; never mask the job's own result
      }
    },
  }
}

/** A `node --test` process (per-file child or `--test` execArgv): never SSH-probes the operator pool. */
const underTestRunner = env =>
  !!(env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT) ||
  process.execArgv.some(a => a === '--test' || a.startsWith('--test='))

/**
 * Default `holdFarmNodeSlot` probe: a fresh probePool of every candidate (its pool-registry entry, else a bare
 * headless ssh entry; THIS machine's own node is probed locally), so peak-RSS / standing-cap / headroom / container
 * admission apply. Hermetic under the test runner (same rule as the topology loader and pool-leases): tests inject
 * `probe`.
 */
function farmNodeProbe(targets, self, registry, env) {
  if (underTestRunner(env)) return null
  const entries = targets.map(name => {
    const entry = registry.find(n => n.name === name) ?? {
      name,
      host: name,
      local: false,
      interactive: false,
    }
    return name === self ? { ...entry, local: true } : entry
  })
  return () => probePool({ nodes: entries })
}

/**
 * Default peak-RSS reader: the summed cgroup v2 `memory.peak` of the app's running rootless `warm-<app>` containers
 * on `node` (ssh, or `/bin/sh` on THIS machine's node). Resolves bytes, or null when no container is running; a
 * failed / unparseable read throws. Inert under the test runner: tests inject `measurePeakRss`.
 */
function farmNodePeakRss(self, env) {
  if (underTestRunner(env)) return null
  return async (node, app) => {
    if (!APP_NAME_RE.test(app)) throw new Error(`invalid app name for a peak-RSS read`)
    const scope = LIBPOD_SCOPE_GLOB.replace('libpod-*.scope', 'libpod-$id.scope')
    const script =
      `ids=$(podman ps --no-trunc --filter 'name=^warm-${app}([-_].*)?$' --format '{{.ID}}') || exit 3\n` +
      `for id in $ids; do case $id in *[!0-9a-f]*) exit 5;; esac; cat ${scope}/memory.peak || exit 4; done`
    const timeoutMs = PEAK_RSS_READ_TIMEOUT_MS
    const r =
      node === self
        ? await execFilePromise('/bin/sh', ['-c', script], { timeoutMs })
        : await sshExec(node, script, { sshTimeoutMs: timeoutMs })
    if (r.code !== 0) throw new Error(`peak RSS read exit=${r.code} error=${r.error ?? 'none'}`)
    const lines = r.stdout
      .split('\n')
      .map(l => l.trim())
      .filter(Boolean)
    if (lines.some(l => !/^\d+$/.test(l))) throw new Error('peak RSS read: unparseable memory.peak')
    const bytes = lines.reduce((sum, l) => sum + Number(l), 0)
    return lines.length > 0 && Number.isSafeInteger(bytes) ? bytes : null
  }
}

/** Fold the app's observed peak RSS into the ledger after its run (a failed read keeps the prior / ceiling value). */
async function observePeakRss(slot, measure, env) {
  if (!slot?.app || !measure) return
  const app = baseApp(slot.app)
  try {
    const bytes = await measure(slot.node, app)
    if (!(bytes > 0))
      return void process.stderr.write(
        `WARM_FARM_PEAK_RSS_UNOBSERVED node=${slot.node} app=${app}\n`,
      )
    const stored = recordPeakRss(peakRssPath(env), app, bytes, Date.now())
    process.stderr.write(
      `WARM_FARM_PEAK_RSS node=${slot.node} app=${app} bytes=${bytes} stored=${stored}\n`,
    )
  } catch (err) {
    process.stderr.write(
      `WARM_FARM_PEAK_RSS_FAILED node=${slot.node} app=${app} error=${err?.message}\n`,
    )
  }
}

/**
 * Default warm-farm power hooks (scripts/lib/warm-farm-pause.mts): `unpause` (start/unpause the lease app's resting
 * `warm-<app>*` containers, the whole farm for an app-less lease) before a held slot returns, `reclaimApp` (stop
 * only the released app's containers while other bench leases stay live), `markIdle` on release (the node's idle
 * clock restarts), `pauseIdle` (idle `docker stop` by default) once the node's last bench lease dropped
 * (`idleMs: 0`: the release IS the observed idle edge; `KOVO_WARM_FARM_AUTO_PAUSE=0` still refuses).
 * Inert under the test runner: tests inject `power`.
 */
function farmNodePower(target, self, env, app) {
  if (underTestRunner(env)) return null
  const local = target === self
  return {
    unpause: () => unpauseWarmFarm(target, warmScopeOf(app), { env, local }),
    markIdle: () => markWarmFarmBusy(target, { env }),
    pauseIdle: () => pauseIdleWarmFarm(target, { env, local, idleMs: 0 }),
    reclaimApp: () => reclaimAppWarmFarm(target, app, { env, local }),
  }
}

/**
 * Release-time reclaim (stop/pause): the whole node farm once no bench lease is live on `node`, else (an app lease)
 * only the released app's containers (`reclaimApp`), else refused; never throws.
 */
async function pauseIfNodeIdle(hooks, node, leaseOpts, app) {
  try {
    const { leases } = readLeaseSnapshot(leaseOpts ?? {})
    if (liveBenchLeases(leases, node).length > 0)
      return app === null ? { refused: 'bench_lease_live' } : await hooks.reclaimApp()
    return await hooks.pauseIdle()
  } catch (err) {
    process.stderr.write(`[warm-farm-placement] idle pause ${node}: ${err?.message}\n`)
    return { refused: 'pause_failed', detail: err?.message }
  }
}

/**
 * Standing idle-reclaim sweep (coord-backlog-drainer `--daemon`): `maybeSweep()` starts ONE background
 * `pauseIdleWarmFarm` pass over every headless topology node once `intervalMs` has passed since the last pass
 * (the first pass waits a full interval after start) and returns its promise, else null; it never blocks the
 * caller and never rejects (per-node failures are logged `WARM_FARM_SWEEP_FAILED`). `KOVO_WARM_FARM_AUTO_PAUSE=0`
 * skips every pass. `settled()` resolves once no pass is in flight (shutdown disposal).
 */
export function createWarmFarmIdleSweep({
  env = process.env,
  intervalMs = WARM_FARM_SWEEP_INTERVAL_MS,
  clock = Date.now,
  nodes = () => {
    const topology = loadWarmFarmTopology({ env })
    const self = localPoolNode(topology, env)
    return headlessNodes(topology).map(name => ({ name, local: name === self }))
  },
  pauseIdle = pauseIdleWarmFarm,
  log = line => process.stderr.write(`${line}\n`),
} = {}) {
  let lastSweepAt = clock()
  let inflight = null
  const pass = async () => {
    let targets
    try {
      targets = nodes()
    } catch (err) {
      log(`WARM_FARM_SWEEP_FAILED error=${err?.message}`)
      return []
    }
    const results = await Promise.allSettled(
      targets.map(n => pauseIdle(n.name, { env, local: n.local })),
    )
    return targets.map((n, i) => {
      const r = results[i]
      if (r.status === 'rejected')
        log(`WARM_FARM_SWEEP_FAILED node=${n.name} error=${r.reason?.message ?? r.reason}`)
      return { node: n.name, ...(r.status === 'fulfilled' ? r.value : { error: String(r.reason) }) }
    })
  }
  return {
    maybeSweep() {
      if (env.KOVO_WARM_FARM_AUTO_PAUSE === '0' || inflight) return null
      const now = clock()
      if (now - lastSweepAt < intervalMs) return null
      lastSweepAt = now
      const run = pass().finally(() => {
        inflight = null
      })
      inflight = run
      return run
    },
    settled: () => inflight ?? Promise.resolve([]),
  }
}

/**
 * Hold a renewable `jobKind` peak-RSS lease on a warm-farm node: `node` (an ssh target), else THIS machine's
 * topology node, else (`anyNode: true`, no `node`) the best of EVERY non-interactive registry node (`loadPoolConfig`;
 * the SANDBOX-RULE refuses unverified ones). Off-topology pinned / self targets run unleased (`slot: null`).
 * Admission probes the candidates every attempt (`farmNodeProbe` unless the caller injects `probe`) and reserves
 * `app`'s empirical peak RSS (`peakRssReservation`). A placed slot wakes its app's stopped/paused `warm-*`
 * containers before resolving; a failed unpause releases the lease and fails closed (`warm_farm_unpause_failed`).
 * Resolves `{ held, slot, reason, rejected, release }`; `release()` stops renewal, drops the lease, stamps the node's
 * idle clock and reclaims its app's containers (other leases live) or the node's idle farm (idempotent; returns the
 * never-rejecting pause promise, or null when nothing was attempted).
 */
export async function holdFarmNodeSlot({
  topology,
  node = null,
  anyNode = false,
  app = null,
  env = process.env,
  jobKind = 'warm-farm',
  probe,
  power,
  ...rest
}) {
  if (anyNode && node) throw new Error('holdFarmNodeSlot: `node` and `anyNode` are exclusive')
  const self = localPoolNode(topology, env)
  const registry = loadPoolConfig({ env })
  const pinned = node ?? self
  const targets = anyNode
    ? registry.filter(n => !n.interactive).map(n => n.name)
    : [pinned].filter(n => n && headlessNodes(topology).includes(n))
  if (!anyNode && targets.length === 0)
    return { held: true, slot: null, rejected: [], release() {} }
  const slot = await acquireSlot({
    nodes: targets,
    jobKind,
    app,
    topology,
    registry,
    ...rest,
    probe: probe ?? farmNodeProbe(targets, self, registry, env),
  })
  if (!slot.node)
    return { held: false, slot: null, reason: slot.reason, rejected: slot.rejected, release() {} }
  const target = slot.node
  const renewal = startLeaseRenewal(slot, { leaseOpts: rest.leaseOpts })
  const scopedApp = app ? baseApp(app) : null
  const hooks = power === undefined ? farmNodePower(target, self, env, scopedApp) : power
  let released = false
  const stop = () => {
    if (released) return false
    released = true
    renewal.stop()
    try {
      hooks?.markIdle()
    } catch (err) {
      process.stderr.write(`[warm-farm-placement] idle mark ${target}: ${err?.message}\n`)
    }
    return true
  }
  const release = () =>
    stop() && hooks ? pauseIfNodeIdle(hooks, target, rest.leaseOpts, scopedApp) : null
  const woke = hooks
    ? await hooks.unpause().catch(err => ({ ok: false, error: err?.message }))
    : { ok: true }
  if (!woke.ok) {
    stop()
    return {
      held: false,
      slot: null,
      reason: 'warm_farm_unpause_failed',
      rejected: [],
      release() {},
    }
  }
  return { held: true, slot, rejected: [], release }
}

/**
 * `holdFarmNodeSlot`, run `fn(slot)`, then (before release, while the app's containers still run) fold the app's
 * observed peak RSS into the ledger (`measurePeakRss(node, app)`, default the node's cgroup v2 `memory.peak` read),
 * and always release. Resolves `{ placed, slot, value, reason, rejected }`; unplaced work never runs.
 */
export async function withFarmPeakRssLease({ measurePeakRss, ...spec }, fn) {
  const env = spec.env ?? process.env
  const hold = await holdFarmNodeSlot(spec)
  if (!hold.held) return { placed: false, slot: null, reason: hold.reason, rejected: hold.rejected }
  try {
    return { placed: true, slot: hold.slot, value: await fn(hold.slot) }
  } finally {
    const self = localPoolNode(spec.topology, env)
    await observePeakRss(
      hold.slot,
      measurePeakRss === undefined ? farmNodePeakRss(self, env) : measurePeakRss,
      env,
    )
    await hold.release()
  }
}

/** The pre-peak-RSS name existing callers (warm-farm-cassette-replay) still import: the SAME primitive. */
export const withFarmNodeLease = withFarmPeakRssLease
