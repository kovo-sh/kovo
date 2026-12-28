/**
 * pool-headroom: placement math for scripts/pool-scheduler.mjs (which re-exports every symbol here).
 * Pure functions over probed node state; zero dependencies beyond the sibling pool libs.
 *
 * Headroom (`computeHeadroom`):
 *  - reserve: interactive nodes (`local`) keep 40% of cores + 16 GiB for the desktop; headless keep 15% + 6 GiB.
 *  - CPU uses max(busy, untracked heavy reserve) + in-flight predicted cores, where busy = the measured instant busy
 *    cores (`pressure.cpuBusyRatio * nproc`, a 200ms `/proc/stat` delta; POOL-INSTANT-CPU a) and falls back to
 *    `load1` only when the probe could not sample it (the 1-minute EMA lags a finished gate by minutes). The untracked reserve is the per-kind
 *    ramped active-CPU weight of probed heavy groups (pool-heavy-procs.mjs `kindCores`) minus the `jobs` the caller
 *    already tracks in flight (the lightest groups are treated as tracked, so the estimate stays conservative).
 *    A legacy total-only census (old remote probes) falls back to HEAVY_PROC_BURST_CORES per group.
 *  - Fast pressure (`node.pressure`, pool-psi-probe.mts `computeFastPressureCeiling`): `/proc/pressure/{cpu,memory,io}`
 *    `some` (CPU: avg10 alone, so a finished burst stops capping in ~10s; memory / IO: max(avg10, avg60)) plus
 *    `/proc/stat` procs_running / procs_blocked (local + remote) cap the ratios:
 *    cpu <= min(1 - cpu%, 1 - (R - 1) / cores), ram <= 1 - MEM_PSI_WEIGHT * mem%, and the IO ceiling
 *    min(1 - io%, 1 - D / cores) caps the effective ratio. A host without /proc/pressure fails open (never caps).
 *
 * SCHEDULER-TURBO (real-utilization headroom, all placement paths share it through `billedProfile`/`selectNode`):
 *  - I/O-bound billing: `requiresClaude` kinds (coding / research workers) spend ~85% of wall clock waiting on API
 *    tokens, so they are billed IO_BOUND_JOB_COST (0.5 core / 2 GiB) for fit checks AND recorded leases, and a
 *    probed `claude` group never reserves more than that either. CPU-heavy kinds (tsc, node --test, docker, gates)
 *    keep their profile cost.
 *  - Expanded RAM admission for remote coding and review retains the live memory and PSI floor, OS reserve,
 *    and room for a gate. Nodes with a tighter gate reserve than the standard RAM floor use standard admission.
 *  - Decay-only launch reservation (`leaseInflight`): a lease's predicted CPU counts 100% at placement and decays
 *    linearly to 0% at LAUNCH_CPU_DECAY_MS (45s): by then load1 / the heavy census carry the job, so nothing is
 *    deducted twice; pool-lease-cpu-floor keeps each live lease's billed cores as a floor under that load until the
 *    probe sees the job (max, never sum). RAM keeps the INFLIGHT_RAMP_MS -> INFLIGHT_RESIDUAL curve (working sets grow after launch).
 *  - Headless gate floor: GATE_JOB_KINDS on headless nodes are admitted down to HEADLESS_GATE_FLOOR (15% actual
 *    headroom, 4 free cores, 8 GiB free RAM; 4 cores so the 15% ratio binds first on 32-core workers) and prefer any headless node at that floor over `local`.
 *
 * Priority-ordered reservation (pool-admission-order.mts, c89 M1): there is no per-node gate count cap. A gate-class
 * job is refused on a node whose `io` PSI `some avg10` is hot, and a static check (non-merge-gate GATE_JOB_KINDS) is
 * refused where it would eat a fresh merge-gate demand's reservation. Both refusals are the transient
 * `gates_saturated`: the job spills to a sibling or waits. A fresh demand holds `worker`-class jobs (`gate_priority`).
 * Live gate-core reservation (pool-gate-core-reserve.mts, GATE-SLO-TAIL b): every class below `merge-gate` sees a
 * node's free cores less its live merge-gate leases' cores (undecayed, capped at the node's usable cores); a node that
 * fits the job only by eating them refuses it (`gate_cores_reserved`, transient). Merge gates never see it.
 *
 * Admission (`admissionRefusal`): registry lifecycle (`not_online:<state>`: a draining / terminated / preempted node takes
 * no new job by ANY placement path; jobs already running there finish) -> probe online -> capabilities -> `headlessOnly` kinds never land on interactive nodes
 * (`headless_only`) -> disk floor (pool-disk-quota.mjs `diskAdmission`) -> Docker container ceiling (active ephemeral
 * containers only; resting warm-farm containers do not count).
 *
 * Selection (`selectNodeForProfile`): highest effectiveFreeRatio among nodes where the job fits; headless-first
 * while a headless node keeps >= HEADLESS_FIRST_MIN_RATIO (the gate floor ratio for gates); near-ties -> fewest slots,
 * LRP, fewest in-flight cores,
 * pool order. Wait reasons: `no_eligible_node` (every node permanently refused), `gates_saturated` (no node admitted
 * and at least one refused by priority admission; no `bestNode`), `nodes_unavailable` (nothing
 * admitted, but some node refused only for a TRANSIENT_REFUSAL_REASONS reason), `pool_saturated` (best capable node
 * below the healthy bar), `insufficient_cores` / `insufficient_ram` (a healthy node exists but the job does not fit,
 * or the remote worker RAM budget refused every available node), `gate_priority` (fresh merge-gate demand).
 */

import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { HEAVY_KINDS, HEAVY_RAMP_MS } from './pool-heavy-procs.mjs'
import { diskAdmission, dockerAdmission } from './pool-disk-quota.mjs'
import { JOB_PROFILES, RESERVES } from './pool-profiles.mjs'
import { GATE_PRIORITY_REASON } from './pool-gate-demand.mts'
import {
  GATE_CORES_RESERVED_REASON,
  foldGateCoreLease,
  gateBusyRefusal,
  respectsGateCores,
  withGateCoreReserve,
} from './pool-gate-core-reserve.mts'
import { nodeLifecycle } from './pool-registry.mts'
import { leaseCpuDemand } from './pool-lease-cpu-floor.mts'
import { capacityWait } from './pool-cpu-floor.mts'
import {
  admitByPriorityReservation,
  priorityHold,
  workloadClassOf,
} from './pool-admission-order.mts'
import { MEM_PSI_WEIGHT, computeFastPressureCeiling } from './pool-psi-probe.mts'
import { dropForeignOverloaded, foreignLoadCheck } from './pool-shard-floor-foreign.mts'

export { MEM_PSI_WEIGHT }
export {
  REMOTE_FAST_PSI_PROBE_FIELDS,
  REMOTE_FAST_PSI_PROBE_SH,
  parseRemotePressureFields,
} from './pool-psi-probe.mts'

export const MIN_HEADROOM = 0.15
/** Admission floor for standard jobs. */
export const STANDARD_ADMISSION_RATIO = 0.22
/** Admission floor for priority gates. */
export const GATE_PRIORITY_ADMISSION_RATIO = 0.08
/** A job's predicted cost counts in full until load1 / MemAvailable catch up with it ... */
export const INFLIGHT_RAMP_MS = 60_000
/** ... then fades to this share, which stays reserved for its bursts (no double counting). */
export const INFLIGHT_RESIDUAL = 0.5
/** Billed cost of an I/O-bound (`requiresClaude`) worker: it waits on API tokens, not cores. */
export const IO_BOUND_JOB_COST = Object.freeze({ cores: 0.5, ramGb: 2 })
/** Flat per-group reserve for a legacy total-only heavy census (unknown kind: the pre-turbo coding-worker residual). */
export const HEAVY_PROC_BURST_CORES = JOB_PROFILES['coding-worker'].cores * INFLIGHT_RESIDUAL
/** Headless nodes at or above this headroom are preferred over interactive nodes (desktop protection). */
export const HEADLESS_FIRST_MIN_RATIO = 0.3
/** At or above this headroom a node is healthy: a job that does not fit is a sizing shortfall, not saturation. */
export const HEALTHY_HEADROOM_RATIO = HEADLESS_FIRST_MIN_RATIO
/** Candidates whose effectiveFreeRatio is within this of the best are tie-broken (slots, then LRP). */
export const NEAR_TIE_RATIO = 0.05
/**
 * A fresh lease's predicted CPU decays linearly from 100% to 0% over this window (load1 absorbs it). One window with
 * the untracked heavy-census ramp (HEAVY_RAMP_MS), so tracked and untracked launches leave the load1 lag together.
 */
export const LAUNCH_CPU_DECAY_MS = HEAVY_RAMP_MS
/**
 * Merged-tree / worker gates, the pre-enqueue merged-tree check, and KVM certs: admitted on headless nodes down to
 * HEADLESS_GATE_FLOOR and never paused by gate demand (a finished branch's check must not queue behind merge-gate).
 */
export const GATE_JOB_KINDS = Object.freeze([
  'merge-gate',
  'worker-gate',
  'pre-enqueue-check',
  'kvm-cert',
])
/**
 * Headless gate admission floor: actual headroom ratio and free cores (CPU is elastic: the need is min(profile, floor)),
 * plus a free-RAM minimum (RAM is not elastic: the need is max(profile, floor), so a 16 GiB KVM cert still needs 16).
 */
export const HEADLESS_GATE_FLOOR = Object.freeze({ ratio: 0.15, cores: 4, ramGb: 8 })
/**
 * Sharded merge gate (remote-sharded-gate.mts) per-node floor: >= 5% effective headroom after the merge-gate
 * profile lands. Shards run in `kovo-gates.slice` (CPUWeight 400, worker-memcap SLICE_CAPS), which outweighs the
 * coding-worker slice 4:1, so worker load no longer starves a shard; the floor only orders the picks (nodes passing
 * it first, at their probed weight); `selectShardFloorNode` then adds every other eligible node, weighted at this floor.
 */
export const SHARD_GATE_MIN_HEADROOM = 0.05
/** A static check on a `gateDisabled` node that runs a warm-farm scan: the check would skew the scan's timings. */
const SCAN_RUNNING_REASON = 'scan_running'
/**
 * Admission refusals that clear on their own (an SSH probe miss, disk freed by GC, active containers exiting):
 * the refused node may take the job on a later probe. Every other refusal (missing capability, `headless_only`)
 * is permanent for this job. The ONE classifier behind `selectNodeForProfile`'s `nodes_unavailable` wait.
 */
export const TRANSIENT_REFUSAL_REASONS = Object.freeze([
  'offline',
  'disk_low',
  'containers_saturated',
  'gates_saturated',
  GATE_CORES_RESERVED_REASON,
  SCAN_RUNNING_REASON,
])
/**
 * Transient capacity waits: callers wait / apply their progress floor instead of failing the job.
 * `nodes_unavailable` (no node scores, but at least one was refused only transiently) carries no `bestNode`,
 * so no progress floor or lightweight force can circumvent the refusal; callers just re-probe.
 */
/**
 * Gate-first admission pause (pool-gate-demand.mts): a fresh merge-gate demand in the lease ledger holds every
 * non-gate, non-lightweight job. Like `nodes_unavailable` it carries no `bestNode`, so nothing circumvents it.
 */
export const CAPACITY_WAIT_REASONS = Object.freeze([
  'pool_saturated',
  'insufficient_cores',
  'insufficient_ram',
  'nodes_unavailable',
  'gates_saturated',
  GATE_CORES_RESERVED_REASON,
  GATE_PRIORITY_REASON,
])
/**
 * The eligible nodes of a `nodes_unavailable` wait in which every one is `offline` (permanently refused nodes are not
 * eligible), else null: up-but-busy or capacity waits clear on their own (run-batch POOL_NODES_OFFLINE deadline).
 */
export function offlineEligibleNodes(decision) {
  if (decision?.reason !== 'nodes_unavailable') return null
  const eligible = (decision.rejected ?? []).filter(r =>
    TRANSIENT_REFUSAL_REASONS.includes(r.reason),
  )
  return eligible.length > 0 && eligible.every(r => r.reason === 'offline')
    ? eligible.map(r => r.node)
    : null
}

const KB_PER_GB = 1024 * 1024
const clamp01 = v => (Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : 0)
const round = (v, d = 3) => Math.round(v * 10 ** d) / 10 ** d
const finite = v => (Number.isFinite(v) ? v : null)

// ---------------------------------------------------------------------------------------------
// Pressure stall information (PSI)
// ---------------------------------------------------------------------------------------------

/**
 * Fast pressure ceilings of one probed node; a node without `pressure` (no /proc/pressure) never caps. CPU reads the
 * 10s window (`avg10`, `peak` only when avg10 is unknown) so headroom recovers ~10s after a burst exits; memory and IO
 * keep `peak = max(avg10, avg60)` because thrashing and IO lock storms linger.
 */
export function nodePressureCeiling(node) {
  const p = node.pressure
  return computeFastPressureCeiling({
    cpuPeak: p?.cpu?.avg10 ?? p?.cpu?.peak,
    memPeak: p?.memory?.peak,
    ioPeak: p?.io?.peak,
    procsRunning: p?.procsRunning,
    procsBlocked: p?.procsBlocked,
    cores: node.nproc,
  })
}

// ---------------------------------------------------------------------------------------------
// Headroom
// ---------------------------------------------------------------------------------------------

function reserveFor(node) {
  const base = node.interactive ? RESERVES.interactive : RESERVES.headless
  return {
    coresRatio: node.reserveCoresRatio ?? base.coresRatio,
    ramGb: node.reserveRamGb ?? base.ramGb,
  }
}

/** Per-group reserve of a probed heavy kind: `claude` groups are I/O-bound (capped at IO_BOUND_JOB_COST). */
const groupCores = (kind, avg) => (kind === 'claude' ? Math.min(avg, IO_BOUND_JOB_COST.cores) : avg)

/**
 * Untracked heavy reserve (cores): per-kind ramped weights with the `trackedJobs` lightest groups removed, or the
 * flat legacy burst when the census has no per-kind breakdown.
 */
export function untrackedHeavyCores(heavyProcs, trackedJobs = 0) {
  const total = finite(heavyProcs?.total) ?? 0
  const kindCores = heavyProcs?.kindCores
  if (!kindCores) return Math.max(0, total - trackedJobs) * HEAVY_PROC_BURST_CORES
  const groups = HEAVY_KINDS.filter(k => heavyProcs[k] > 0)
    .map(k => ({
      n: heavyProcs[k],
      avg: groupCores(k, (finite(kindCores[k]) ?? 0) / heavyProcs[k]),
    }))
    .sort((a, b) => a.avg - b.avg)
  let skip = trackedJobs
  let cores = 0
  for (const g of groups) {
    const dropped = Math.min(g.n, skip)
    skip -= dropped
    cores += (g.n - dropped) * g.avg
  }
  return cores
}

/** Measured busy cores (`pressure.cpuBusyRatio * nproc`), or null when the probe did not sample a valid ratio. */
function measuredBusyCores(node) {
  const ratio = node.pressure?.cpuBusyRatio
  if (!(Number.isFinite(ratio) && ratio >= 0 && ratio <= 1 && node.nproc > 0)) return null
  return ratio * node.nproc
}

/** Weight of the 1-minute load average (capped at nproc) as a floor under the 200 ms busy-core sample. */
export const LOAD1_FLOOR_WEIGHT = 0.65

/**
 * Dual-horizon CPU load of one node: `max(busyCores, min(load1, nproc) * LOAD1_FLOOR_WEIGHT)` so a 200 ms I/O lull
 * on a loaded node cannot masquerade as free cores; whichever horizon is present stands alone, else 0.
 */
export function dualHorizonCpuLoad(node, busyCores = measuredBusyCores(node)) {
  const load1 = finite(node.load1)
  if (load1 === null || load1 < 0) return busyCores ?? 0
  const floor = (node.nproc > 0 ? Math.min(load1, node.nproc) : load1) * LOAD1_FLOOR_WEIGHT
  return busyCores === null ? load1 : Math.max(busyCores, floor)
}

/**
 * Headroom of one node after its reserve, live load (dualHorizonCpuLoad: busy cores floored by load1),
 * predicted in-flight cost ({ cores, ramGb, jobs }), the live leases' undecayed `leasedCores` floor
 * (pool-lease-cpu-floor), the untracked heavy reserve, and the fast pressure ceilings (cpu / mem cap their ratios, IO caps the effective one).
 */
export function computeHeadroom(node, inflight = {}) {
  const reserve = reserveFor(node)
  const inflightCores = inflight?.cores ?? 0
  const inflightRamGb = inflight?.ramGb ?? 0
  const trackedJobs = inflight?.jobs ?? 0
  const heavyProcs = finite(node.heavyProcs?.total) ?? 0
  const untrackedHeavy = Math.max(0, heavyProcs - trackedJobs)
  const heavyBurstCores = untrackedHeavyCores(node.heavyProcs, trackedJobs)
  const usableCores = node.nproc * (1 - reserve.coresRatio)
  const busyCores = measuredBusyCores(node)
  const cpuLoad = dualHorizonCpuLoad(node, busyCores)
  const leasedCores = inflight?.leasedCores ?? 0
  const measuredCores = Math.max(cpuLoad, heavyBurstCores)
  const cpu = leaseCpuDemand({
    measuredCores,
    launchCores: inflightCores,
    untrackedHeavyCores: heavyBurstCores,
    leasedCores,
  })
  const freeCores = usableCores - cpu.demandCores
  const usableRamGb = node.memTotalKb / KB_PER_GB - reserve.ramGb
  const freeRamGb = node.memAvailKb / KB_PER_GB - reserve.ramGb - inflightRamGb
  const fast = nodePressureCeiling(node)
  const psiCpuCeiling = fast.cpuCeiling
  const psiMemCeiling = fast.memCeiling
  const freeCpuRatio = Math.min(
    usableCores > 0 ? clamp01(freeCores / usableCores) : 0,
    psiCpuCeiling,
  )
  const freeRamRatio = Math.min(
    usableRamGb > 0 ? clamp01(freeRamGb / usableRamGb) : 0,
    psiMemCeiling,
  )
  return {
    reserveCoresRatio: reserve.coresRatio,
    reserveRamGb: reserve.ramGb,
    usableCores: round(usableCores, 2),
    freeCores: round(freeCores, 2),
    usableRamGb: round(usableRamGb, 2),
    freeRamGb: round(freeRamGb, 2),
    inflightCores: round(inflightCores, 2),
    leasedCores: round(leasedCores, 2),
    leaseFloorCores: round(cpu.leaseFloorCores, 2),
    inflightRamGb: round(inflightRamGb, 2),
    heavyProcs,
    heavyBurstCores: round(heavyBurstCores, 2),
    cpuBusyCores: busyCores == null ? null : round(busyCores, 2),
    activeSlots: untrackedHeavy + trackedJobs,
    psiCpuCeiling: round(psiCpuCeiling),
    psiMemCeiling: round(psiMemCeiling),
    ioCeiling: fast.ioCeiling,
    ioSomeAvg10: finite(node.pressure?.io?.avg10),
    pressureBottleneck: fast.bottleneck,
    freeCpuRatio: round(freeCpuRatio),
    freeRamRatio: round(freeRamRatio),
    effectiveFreeRatio: round(Math.min(freeCpuRatio, freeRamRatio, fast.ioCeiling)),
  }
}

/** Weight of an in-flight job's predicted cost at `ageMs` (full, then fading to INFLIGHT_RESIDUAL). */
export function inflightWeight(
  ageMs,
  { rampMs = INFLIGHT_RAMP_MS, residual = INFLIGHT_RESIDUAL } = {},
) {
  if (!(ageMs > 0)) return 1
  return Math.max(residual, 1 - (ageMs / rampMs) * (1 - residual))
}

/** Weight of a lease's predicted CPU at `ageMs`: 1 at placement, linearly 0 at `decayMs` (no load1 double count). */
export function launchCpuWeight(ageMs, decayMs = LAUNCH_CPU_DECAY_MS) {
  if (!(ageMs > 0)) return 1
  return Math.max(0, 1 - ageMs / decayMs)
}

/**
 * The placement cost model of one job profile (`kind` = its JOB_PROFILES name, when known): I/O-bound billing for
 * `requiresClaude` kinds and the headless gate floor for GATE_JOB_KINDS. Every placement path resolves profiles
 * through this (pool-scheduler `resolveProfile`), so fit checks and recorded leases agree.
 */
export function billedProfile(prof, kind) {
  const io = prof.requiresClaude
    ? {
        cores: Math.min(prof.cores, IO_BOUND_JOB_COST.cores),
        ramGb: Math.min(prof.ramGb, IO_BOUND_JOB_COST.ramGb),
        billing: 'io-bound',
      }
    : {}
  const gateJob = GATE_JOB_KINDS.includes(kind)
  const gate = gateJob ? { headlessFloor: HEADLESS_GATE_FLOOR, gateJob } : {}
  return Object.freeze({ ...prof, ...io, ...gate, workloadClass: workloadClassOf(kind, gateJob) })
}

/** The billed merge-gate profile: gate-demand eligibility, the shard floor pick, and the static-check reservation. */
const MERGE_GATE_PROFILE = billedProfile(JOB_PROFILES['merge-gate'], 'merge-gate')

/** Billed { cores, ramGb } of one recorded lease (pre-turbo Claude leases recorded the full profile cost). */
function leaseCost(lease) {
  const prof = JOB_PROFILES[lease.jobKind]
  const cost = { cores: Number(lease.cores) || 0, ramGb: Number(lease.ramGb) || 0 }
  if (!prof?.requiresClaude) return cost
  return {
    cores: Math.min(cost.cores, IO_BOUND_JOB_COST.cores),
    ramGb: Math.min(cost.ramGb, IO_BOUND_JOB_COST.ramGb),
  }
}

/**
 * Fold live pool-leases into `inflightByNode` ({ [node]: { cores, ramGb, jobs, gates, leasedCores, gateCoresLeased,
 * gateCoresLaunch } }) with the turbo model: CPU decays to 0 over LAUNCH_CPU_DECAY_MS (`leasedCores`: the undecayed
 * non-merge-gate sum, computeHeadroom's pool-lease-cpu-floor), RAM follows `inflightWeight`,
 * Claude leases are billed I/O-bound. `gates` counts the node's live GATE_JOB_KINDS leases (informational for
 * leasesToInflight callers; no admission cap). `gateCoresLeased` / `gateCoresLaunch`: the live merge-gate leases'
 * undecayed cores and their decayed share inside `cores` (pool-gate-core-reserve `foldGateCoreLease`, their only
 * owner: never also in `leasedCores`, so `withoutGateCoreFold` releases them whole). `cpuFloorJobs`: live leases of
 * `cpuFloor` kinds (pool-cpu-floor spreads its picks by it).
 */
export function leaseInflight(leases, now = Date.now()) {
  const out = {}
  for (const l of leases ?? []) {
    if (!l?.node) continue
    const age = l.startedAt ? now - Number(l.startedAt) : 0
    const cost = leaseCost(l)
    const acc = (out[l.node] ??= {
      cores: 0,
      ramGb: 0,
      jobs: 0,
      gates: 0,
      leasedCores: 0,
      gateCoresLeased: 0,
      gateCoresLaunch: 0,
      cpuFloorJobs: 0,
    })
    const launch = launchCpuWeight(age)
    acc.cores += cost.cores * launch
    foldGateCoreLease(acc, l.jobKind, cost.cores, launch)
    acc.ramGb += cost.ramGb * inflightWeight(age)
    acc.jobs++
    if (GATE_JOB_KINDS.includes(l.jobKind)) acc.gates++
    if (JOB_PROFILES[l.jobKind]?.cpuFloor) acc.cpuFloorJobs++
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Admission + selection
// ---------------------------------------------------------------------------------------------

/**
 * The ONE gate-demand eligibility rule (pool-gate-demand): the remotes a merge gate could drain to (non-local, not
 * gateDisabled, online and admitted for the billed merge-gate profile). pool-scheduler `pickWithLeases` and the sharded gate's
 * `placeHeadlessNodes` both record demand only over this set, so offline / refused remotes never renew the pause.
 */
export function gateDemandRemotes(nodes) {
  return nodes.filter(
    n =>
      n && !n.local && n.gateDisabled !== true && admissionRefusal(n, MERGE_GATE_PROFILE) === null,
  )
}

/**
 * The waiting merge gate can only drain to `gateDemandRemotes`: a pick is held (`gate_priority`) only when one of its
 * own candidate nodes is among them, so a pick only a gateDisabled (or local) node could take never parks pool-wide.
 */
function sharesGateDemandNode(nodes, prof) {
  const waiter = new Set(gateDemandRemotes(nodes).map(n => n.name))
  return nodes.some(n => waiter.has(n.name) && admissionRefusal(n, prof) === null)
}

/**
 * Sharded gate floor pick (remote-sharded-gate, every lane, after the SHARD_GATE_MIN_HEADROOM pass): the most-free of
 * `nodes` that can take one more merge-gate shard now — admitted (`admissionRefusal`), past priority admission (the
 * `io` PSI invariant), with the billed merge-gate RAM free — but without the CPU headroom floor: shards run in kovo-gates.slice, which
 * outweighs worker load 4:1, so a busy node still beats fewer shards (gate shards outrank worker dispatch load). Load
 * outside the pool's slices does not yield: a node whose non-yielding load leaves no core for the shard is skipped while
 * another node can take it (`fitHeldShards` > 0 or a fitting candidate; pool-shard-floor-foreign.mts, `foreignSkips`).
 * Fewest live gate leases first (a gate's billed CPU decays after launch while its shards keep running, so a concurrent
 * sharded gate spreads onto idle siblings), then most free; ties go to the least recently placed node.
 * Returns selectNodeForProfile's place / wait shapes.
 */
export function selectShardFloorNode(
  nodes,
  inflightByNode,
  { lastPlacedAt, cleanHeldShards, fitHeldShards },
) {
  // Required held-shard counts (every caller computes both): an omitted count is a contract error, never a silent 0.
  for (const [k, v] of Object.entries({ cleanHeldShards, fitHeldShards }))
    if (!Number.isInteger(v) || v < 0)
      throw new TypeError(`selectShardFloorNode: ${k} must be a held-shard count`)
  const prof = MERGE_GATE_PROFILE
  const needRamGb = Math.max(prof.ramGb, prof.headlessFloor.ramGb)
  const rejected = []
  const rows = []
  // Straggler guard: only once the gate already holds enough clean shards (>= SHARD_FLOOR_SKIP_MIN_HELD_SHARDS, itself
  // >= SHARD_MIN_NODES), so a skip never leaves the gate below 2 shards.
  const guard = cleanHeldShards >= SHARD_FLOOR_SKIP_MIN_HELD_SHARDS
  const floorChecks = []
  for (const node of nodes) {
    const why = admissionRefusal(node, prof)
    if (why) {
      rejected.push({ node: node.name, reason: why })
      continue
    }
    const h = computeHeadroom(node, inflightByNode?.[node.name])
    const priority = priorityRefusal(node, prof, h, null)
    if (priority) {
      rejected.push(priority)
      continue
    }
    if (h.freeRamGb < Math.min(needRamGb, h.usableRamGb)) {
      rejected.push({ node: node.name, reason: 'insufficient_ram' })
      continue
    }
    if (guard) {
      const check = shardFloorStragglerCheck(node)
      if (check.verdict !== 'clean') floorChecks.push(check)
      if (check.verdict === 'skip') {
        rejected.push({ node: node.name, reason: 'straggler_floor' })
        continue
      }
    }
    // Live gate leases (leaseInflight `gates`); pool-headroom cannot import pool-placement-spread (it loads us).
    const gates = Math.max(0, Number(inflightByNode?.[node.name]?.gates) || 0)
    const foreign = shardForeignLoadCheck(node)
    rows.push({ node, h, gates, foreign, placedAt: Number(lastPlacedAt?.[node.name]) || 0 })
  }
  const { rows: fit, skipped: foreignSkips } = dropForeignOverloaded(rows, fitHeldShards)
  for (const c of foreignSkips) rejected.push({ node: c.node, reason: 'foreign_load' })
  if (fit.length === 0) {
    const reason = foreignSkips.length
      ? 'foreign_load'
      : rejected.some(r => r.reason === 'gates_saturated')
        ? 'gates_saturated'
        : rejected.some(r => r.reason === 'insufficient_ram')
          ? 'insufficient_ram'
          : rejected.some(r => r.reason === 'straggler_floor')
            ? 'straggler_floor'
            : 'no_eligible_node'
    const wait = { action: 'wait', reason, bestHeadroom: null, bestNode: null, rejected }
    return { ...wait, floorChecks, foreignSkips }
  }
  fit.sort(
    (a, b) =>
      a.gates - b.gates ||
      b.h.effectiveFreeRatio - a.h.effectiveFreeRatio ||
      a.placedAt - b.placedAt,
  )
  const best = fit[0]
  return {
    action: 'place',
    node: best.node.name,
    local: !!best.node.local,
    ...(best.node.host ? { host: best.node.host } : {}),
    effectiveFreeRatio: best.h.effectiveFreeRatio,
    headroom: best.h,
    rejected,
    floorChecks,
    foreignSkips,
    foreignLoad: best.foreign,
  }
}

/** One node's non-yielding load verdict for one billed merge-gate shard (the floor pick's guard). */
export function shardForeignLoadCheck(node) {
  return foreignLoadCheck(node, dualHorizonCpuLoad(node), MERGE_GATE_PROFILE.cores)
}

/**
 * Straggler floor guard thresholds (SCHEDULER-SURGICAL-FIXES: a): operator-specified tunables, not truncations. While a
 * sharded gate holds >= SHARD_FLOOR_SKIP_MIN_HELD_SHARDS clean shards, a floor candidate running
 * >= SHARD_FLOOR_SKIP_CONTAINERS active ephemeral containers or at CPU PSI `some avg10` >= SHARD_FLOOR_SKIP_CPU_PSI_PCT
 * would be the gate's straggler shard: it is skipped (the held shards' tail queue absorbs its work).
 */
// kovo-cap: physical:SHARD_FLOOR_STRAGGLER_CONTAINERS (SCHEDULER-SURGICAL-FIXES)
const SHARD_FLOOR_SKIP_CONTAINERS = 12
// kovo-cap: physical:SHARD_FLOOR_STRAGGLER_CPU_PSI (SCHEDULER-SURGICAL-FIXES)
const SHARD_FLOOR_SKIP_CPU_PSI_PCT = 25
// kovo-cap: physical:SHARD_FLOOR_STRAGGLER_MIN_HELD (SCHEDULER-SURGICAL-FIXES; >= SHARD_MIN_NODES = 2)
const SHARD_FLOOR_SKIP_MIN_HELD_SHARDS = 3

/**
 * Straggler verdict of one probed node: `skip` when a KNOWN reading crosses a threshold, `unknown` when neither
 * crosses and at least one reading is missing (never skipped, but reported so the caller logs it), else `clean`.
 * Containers: active ephemeral containers (`activeContainers` when the probe lacks the split, as `dockerAdmission`).
 */
export function shardFloorStragglerCheck(node) {
  const raw = Number.isFinite(node?.activeEphemeralContainers)
    ? node.activeEphemeralContainers
    : node?.activeContainers
  const containers = Number.isFinite(raw) ? raw : null
  const psi = node?.pressure?.cpu?.avg10
  const cpuPsi = Number.isFinite(psi) ? psi : null
  const hot =
    (containers !== null && containers >= SHARD_FLOOR_SKIP_CONTAINERS) ||
    (cpuPsi !== null && cpuPsi >= SHARD_FLOOR_SKIP_CPU_PSI_PCT)
  const verdict = hot ? 'skip' : containers === null || cpuPsi === null ? 'unknown' : 'clean'
  return { node: node?.name, containers, cpuPsi, verdict }
}

/**
 * Why `node` can never take a job of profile `prof` right now (null = admitted). The ONE admission rule of every
 * placement path (selectNode, gateDemandRemotes, the sharded-gate floor pick): a registry `state` other than `online`
 * refuses first (`not_online:<state>`, permanent for this pick), before the transient probe `offline`.
 */
export function admissionRefusal(node, prof) {
  const lifecycle = nodeLifecycle(node)
  if (lifecycle !== 'online') return `not_online:${lifecycle}`
  if (!node.online) return 'offline'
  if (prof.requiresClaude && !node.hasClaude) return 'requires_claude'
  if (prof.requiresDocker && !node.hasDocker) return 'requires_docker'
  if (prof.requiresKvm && !node.hasKvm) return 'requires_kvm'
  if (prof.headlessOnly && node.interactive) return 'headless_only'
  // The gate nodes run scans and checks side by side; only the node kept out of landings waits for its scan to end.
  // Every class but `worker` waits: the shard floor pick places static checks under the billed merge-gate profile.
  const worker = (prof.workloadClass ?? 'worker') === 'worker'
  if (node.gateDisabled === true && !worker && node.scanLocks > 0) return SCAN_RUNNING_REASON
  return diskAdmission(node, prof) ?? (prof.requiresDocker ? dockerAdmission(node) : null)
}

/** A profile's need on one node: headless gates are admitted at HEADLESS_GATE_FLOOR (elastic CPU, floor RAM). */
function nodeNeed(node, prof) {
  const floor = node.interactive ? null : (prof.headlessFloor ?? null)
  const cores = floor ? Math.min(prof.cores, floor.cores) : prof.cores
  return { floor, cores, ramGb: floor ? Math.max(prof.ramGb, floor.ramGb) : prof.ramGb }
}

/**
 * `admitByPriorityReservation` on one node (`gates_saturated` row, or null = admitted; an unstamped profile is a `worker`).
 * No merge gate lands on a gateDisabled node, so it holds no reservation there; the hot `io` PSI refusal still applies.
 */
function priorityRefusal(node, prof, h, gateDemand) {
  const v = admitByPriorityReservation({
    workloadClass: prof.workloadClass ?? 'worker',
    gateDemand: node.gateDisabled === true ? null : gateDemand,
    view: { ioSomeAvg10: h.ioSomeAvg10, freeCores: h.freeCores, freeRamGb: h.freeRamGb },
    need: nodeNeed(node, prof),
    mergeGateReserve: nodeNeed(node, MERGE_GATE_PROFILE),
  })
  if (v.verdict === 'admit') return null
  const { verdict: _verdict, ...refusal } = v
  return { node: node.name, ...refusal }
}

const GATE_RAM_GB = Math.max(
  JOB_PROFILES['merge-gate'].ramGb,
  JOB_PROFILES['pre-enqueue-check'].ramGb,
)

/**
 * Check expanded RAM admission against the live probe and the projected gate reserve. Return null to use
 * standard admission when reserving a gate would make the RAM floor stricter on this node.
 */
function remoteWorkerRamFits(node, inflight, headroom, needRamGb, minRatio) {
  const available = node.memAvailKb / KB_PER_GB
  const total = node.memTotalKb / KB_PER_GB
  const usable = total - headroom.reserveRamGb
  const free = available - headroom.reserveRamGb
  const gateReserve = Math.max(GATE_RAM_GB, usable * GATE_PRIORITY_ADMISSION_RATIO)
  const pending = inflight?.ramGb ?? 0
  if (
    !Number.isFinite(available) ||
    !Number.isFinite(total) ||
    available > total ||
    usable <= 0 ||
    !Number.isFinite(pending) ||
    pending < 0 ||
    !Number.isFinite(needRamGb) ||
    needRamGb < 0
  )
    return false
  if (gateReserve + needRamGb > usable * STANDARD_ADMISSION_RATIO) return null
  return (
    Math.min(free / usable, headroom.psiMemCeiling) >= minRatio &&
    free - pending - needRamGb >= gateReserve
  )
}

/**
 * Pick the node for one resolved job profile. `inflightByNode` maps node name -> { cores, ramGb, jobs }.
 * `lastPlacedAt` maps node name -> epoch ms of its last placement (LRP tie-break).
 * `gateDemand`: the ledger's fresh merge-gate demand. pool-admission-order `priorityHold` turns it into a
 * `gate_priority` wait for `worker`-class jobs (never `lightweight` ones) whose candidate nodes overlap the gate's
 * (`sharesGateDemandNode`); `admitByPriorityReservation` refuses gate classes per node (`gates_saturated`: hot `io` PSI, or a static check eating the merge-gate reservation).
 * Returns { action: 'place', node, ... } or { action: 'wait', reason, bestHeadroom, bestNode, rejected }. A `cpuFloor`
 * profile's wait also names the least loaded node short of CPU only (`cpuFloor`, pool-cpu-floor.mts); pool-scheduler
 * `selectNode` places the job there. Every refusal above, RAM and the memory / IO pressure ceilings still hold.
 */
export function selectNodeForProfile(
  nodes,
  prof,
  inflightByNode = {},
  { minHeadroom = MIN_HEADROOM, lastPlacedAt = {}, gateDemand = null, lightweight = false } = {},
) {
  const workloadClass = prof.workloadClass ?? 'worker'
  const gateHold = priorityHold({ workloadClass, gateDemand, lightweight })
  if (gateHold && sharesGateDemandNode(nodes, prof)) {
    const pause = { reason: GATE_PRIORITY_REASON, bestHeadroom: null, bestNode: null, rejected: [] }
    return { action: 'wait', ...pause, gateDemand: gateHold }
  }
  const rejected = []
  const rows = []
  nodes.forEach((node, order) => {
    const why = admissionRefusal(node, prof)
    if (why) {
      rejected.push({ node: node.name, reason: why })
      return
    }
    const inflight = inflightByNode?.[node.name]
    const gateBusy = gateBusyRefusal(prof, inflight)
    if (gateBusy) {
      rejected.push({ node: node.name, reason: GATE_CORES_RESERVED_REASON, ...gateBusy })
      return
    }
    const raw = computeHeadroom(node, inflight)
    const priority = priorityRefusal(node, prof, raw, gateDemand)
    if (priority) {
      rejected.push(priority)
      return
    }
    const { floor, cores: needCores, ramGb: needRamGb } = nodeNeed(node, prof)
    const minRatio = floor ? Math.min(minHeadroom, floor.ratio) : minHeadroom
    const remoteRamFit =
      prof.remoteWorkerRamBudget && node.local === false && node.interactive === false
        ? remoteWorkerRamFits(node, inflight, raw, needRamGb, minRatio)
        : null
    if (remoteRamFit === false) {
      // No bestNode for a RAM safety refusal: the run-batch progress floor must wait as well.
      rejected.push({ node: node.name, reason: 'insufficient_ram' })
      return
    }
    const fit = hv => {
      const coresFit = hv.freeCores >= Math.min(needCores, hv.usableCores)
      const ramFit = remoteRamFit === true || hv.freeRamGb >= Math.min(needRamGb, hv.usableRamGb)
      const minResourceRatio =
        remoteRamFit === true ? Math.min(hv.freeCpuRatio, hv.ioCeiling) : hv.effectiveFreeRatio
      const cpuShortOnly = ramFit && Math.min(hv.freeRamRatio, hv.ioCeiling) >= minRatio
      return {
        coresFit,
        cpuShortOnly,
        eligible: coresFit && ramFit && minResourceRatio >= minRatio,
      }
    }
    // Live merge-gate cores stay off-limits to lower classes (pool-gate-core-reserve.mts).
    const h = respectsGateCores(workloadClass) ? withGateCoreReserve(raw, inflight) : raw
    const { coresFit, cpuShortOnly, eligible } = fit(h)
    if (!eligible && h !== raw && fit(raw).eligible) {
      // No bestNode: no progress floor may place onto the reserved gate cores.
      const reserved = { gateCoresReserved: h.gateCoresReserved, freeCores: h.freeCores }
      rejected.push({ node: node.name, reason: GATE_CORES_RESERVED_REASON, ...reserved })
      return
    }
    const placedAt = Number(lastPlacedAt?.[node.name]) || 0
    const headlessFirstRatio = floor ? floor.ratio : HEADLESS_FIRST_MIN_RATIO
    const cpuFloorJobs = inflight?.cpuFloorJobs ?? 0
    const verdict = { coresFit, cpuShortOnly, eligible, cpuFloorJobs }
    rows.push({ node, order, h, placedAt, headlessFirstRatio, ...verdict })
  })
  if (rows.length === 0)
    return {
      action: 'wait',
      reason: rejected.some(r => r.reason === 'gates_saturated')
        ? 'gates_saturated'
        : rejected.some(r => r.reason === GATE_CORES_RESERVED_REASON)
          ? GATE_CORES_RESERVED_REASON
          : rejected.some(r => r.reason === 'insufficient_ram')
            ? 'insufficient_ram'
            : rejected.some(r => TRANSIENT_REFUSAL_REASONS.includes(r.reason))
              ? 'nodes_unavailable'
              : 'no_eligible_node',
      bestHeadroom: null,
      bestNode: null,
      rejected,
    }
  const tieBreak = (a, b) =>
    a.h.activeSlots - b.h.activeSlots ||
    a.placedAt - b.placedAt ||
    a.h.inflightCores - b.h.inflightCores ||
    a.order - b.order
  rows.sort((a, b) => b.h.effectiveFreeRatio - a.h.effectiveFreeRatio || tieBreak(a, b))
  let pool = rows.filter(r => r.eligible)
  if (pool.length === 0) {
    const healthyRatio = Math.max(minHeadroom, HEALTHY_HEADROOM_RATIO)
    return capacityWait(rows, { healthyRatio, cpuFloor: prof.cpuFloor === true, rejected })
  }
  const headlessFirst = pool.filter(
    r => !r.node.interactive && r.h.effectiveFreeRatio >= r.headlessFirstRatio,
  )
  if (headlessFirst.length > 0) pool = headlessFirst
  const top = pool[0].h.effectiveFreeRatio
  const best = pool
    .filter(r => top - r.h.effectiveFreeRatio <= NEAR_TIE_RATIO + 1e-9)
    .sort(tieBreak)[0]
  return {
    action: 'place',
    node: best.node.name,
    local: !!best.node.local,
    ...(best.node.host ? { host: best.node.host } : {}),
    effectiveFreeRatio: best.h.effectiveFreeRatio,
    headroom: best.h,
    rejected,
  }
}

// The local-first gate uses the scheduler's normal admission and lease transaction
// with a local-only probe, so the fast path never waits for SSH.
async function pickLocalGate(args) {
  const { loadPoolConfig, parseCliArgs, pickWithLeases, probePool } =
    await import('../pool-scheduler.mjs')
  const opts = parseCliArgs(args)
  const nodes = loadPoolConfig().filter(node => node.local)
  const procRoot = process.env.KOVO_PROC_ROOT
  const local = procRoot ? localProcFixture(procRoot) : undefined
  const state = await probePool({ nodes, deps: { local } })
  const { decision, lease } = pickWithLeases(state, opts)
  console.log(JSON.stringify({ ...decision, ...(lease ? { leaseId: lease.id } : {}) }))
}

function localProcFixture(root) {
  const readFile = path => readFileSync(join(root, path.slice('/proc/'.length)), 'utf8')
  return {
    readFile,
    loadavg: () => readFile('/proc/loadavg').trim().split(/\s+/).slice(0, 2).map(Number),
    cpuCount: readFile('/proc/stat').match(/^cpu\d+ /gm)?.length ?? 0,
    ps: () => null, // ps reports the host's process census instead of the supplied proc tree.
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  pickLocalGate(process.argv.slice(2)).catch(err => {
    console.error(`pool-headroom: ${err.message}`)
    process.exitCode = 1
  })
}
