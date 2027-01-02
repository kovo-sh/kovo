/**
 * pool-headroom: placement math for scripts/pool-scheduler.mjs (which re-exports every symbol here).
 * Pure functions over probed node state; zero dependencies beyond the sibling pool libs. Split out and re-exported here:
 * pool-headroom-limits.mts (ratios, billing constants, reasons), pool-headroom-cost.mts (billed profiles, lease
 * weights) and pool-headroom-straggler.mts (the shard floor's straggler guard).
 *
 * Headroom (`computeHeadroom`):
 *  - reserve: interactive nodes (`local`) keep 40% of cores + 16 GiB for the desktop; headless keep 15% + 6 GiB.
 *    compute-pool.json `reserveCoresRatio` sets the cores per machine. On a headless node it is the ONE dial for how full
 *    standard jobs may make the CPU (`cpuMargin: 'reserve'`): 0.15 lets the node get about 85% busy; 0.34 gives back the
 *    limit from before 2026-12-31 (about 66% busy: 0.15 plus a 22% free share of the rest).
 *  - CPU uses max(busy, untracked heavy reserve) + in-flight predicted cores, where busy = the measured busy cores
 *    (`pressure.cpuBusyRatio * nproc`, a `/proc/stat` delta over several seconds; pool-psi-probe) and falls back to
 *    `load1` only when the probe could not sample it (the 1-minute EMA lags a finished gate by minutes). The untracked reserve is the per-kind
 *    ramped active-CPU weight of probed heavy groups (pool-heavy-procs.mjs `kindCores`) minus the `jobs` the caller
 *    already tracks in flight (the lightest groups are treated as tracked, so the estimate stays conservative).
 *    A legacy total-only census (old remote probes) falls back to HEAVY_PROC_BURST_CORES per group.
 *  - Fast pressure (`node.pressure`, pool-psi-probe.mts `computeFastPressureCeiling`): `/proc/pressure/{cpu,memory,io}`
 *    `some` (CPU: avg10 alone, so a finished burst stops capping in ~10s; memory / IO: max(avg10, avg60)) plus
 *    `/proc/stat` procs_blocked (local + remote) cap the ratios:
 *    cpu <= 1 - cpu%, ram <= 1 - MEM_PSI_WEIGHT * mem%, and the IO ceiling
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
import { join } from 'node:path'
import { HEAVY_KINDS } from './pool-heavy-procs.mjs'
import { diskAdmission, dockerAdmission } from './pool-disk-quota.mjs'
import { JOB_PROFILES, RESERVES } from './pool-profiles.mjs'
import { GATE_PRIORITY_REASON } from './pool-gate-demand.mts'
import {
  GATE_CORES_RESERVED_REASON,
  gateBusyRefusal,
  respectsGateCores,
  withGateCoreReserve,
} from './pool-gate-core-reserve.mts'
import { nodeLifecycle } from './pool-registry.mts'
import { leaseCpuDemand } from './pool-lease-cpu-floor.mts'
import { tasksPerCore } from './pool-cpu-pressure-rank.mts'
import { capacityWait, roomIsOverShared } from './pool-cpu-floor.mts'
import { byPlacementTier } from './pool-placement-tier.mts'
import { admitByPriorityReservation, priorityHold } from './pool-admission-order.mts'
import { MEM_PSI_WEIGHT, computeFastPressureCeiling } from './pool-psi-probe.mts'
import {
  CHECKS_OVER_CAPACITY_REASON,
  checkFloorLoad,
  dropForeignOverloaded,
  foreignLoadCheck,
  rankCheckFloor,
} from './pool-shard-floor-foreign.mts'
import { billedProfile } from './pool-headroom-cost.mts'
import {
  GATE_PRIORITY_ADMISSION_RATIO,
  HEADLESS_FIRST_MIN_RATIO,
  HEALTHY_HEADROOM_RATIO,
  HEAVY_PROC_BURST_CORES,
  HELD_ALONE_REASON,
  IO_BOUND_JOB_COST,
  MIN_HEADROOM,
  NEAR_TIE_RATIO,
  SCAN_RUNNING_REASON,
  STANDARD_ADMISSION_RATIO,
  refusalWaitReason,
} from './pool-headroom-limits.mts'
import {
  SHARD_FLOOR_SKIP_MIN_HELD_SHARDS,
  shardFloorStragglerCheck,
} from './pool-headroom-straggler.mts'

export {
  CAPACITY_WAIT_REASONS,
  GATE_JOB_KINDS,
  GATE_PRIORITY_ADMISSION_RATIO,
  HEADLESS_FIRST_MIN_RATIO,
  HEADLESS_GATE_FLOOR,
  HEALTHY_HEADROOM_RATIO,
  HEAVY_PROC_BURST_CORES,
  INFLIGHT_RAMP_MS,
  INFLIGHT_RESIDUAL,
  IO_BOUND_JOB_COST,
  LAUNCH_CPU_DECAY_MS,
  MIN_HEADROOM,
  NEAR_TIE_RATIO,
  SHARD_GATE_MIN_HEADROOM,
  STANDARD_ADMISSION_RATIO,
  TRANSIENT_REFUSAL_REASONS,
  offlineEligibleNodes,
} from './pool-headroom-limits.mts'
export {
  billedProfile,
  inflightWeight,
  launchCpuWeight,
  leaseInflight,
} from './pool-headroom-cost.mts'
export { shardFloorStragglerCheck }
export { MEM_PSI_WEIGHT }
export {
  REMOTE_FAST_PSI_PROBE_FIELDS,
  REMOTE_FAST_PSI_PROBE_SH,
  parseRemotePressureFields,
} from './pool-psi-probe.mts'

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

/** Weight of the 1-minute load average (capped at nproc) as a floor under the busy-core sample. */
export const LOAD1_FLOOR_WEIGHT = 0.65

/**
 * Dual-horizon CPU load of one node: `max(busyCores, min(load1, nproc) * LOAD1_FLOOR_WEIGHT)` so a short I/O lull
 * on a loaded node cannot masquerade as free cores; whichever horizon is present stands alone, else 0.
 */
export function dualHorizonCpuLoad(node, busyCores = measuredBusyCores(node)) {
  const load1 = finite(node.load1)
  if (load1 === null || load1 < 0) return busyCores ?? 0
  const floor = (node.nproc > 0 ? Math.min(load1, node.nproc) : load1) * LOAD1_FLOOR_WEIGHT
  return busyCores === null ? load1 : Math.max(busyCores, floor)
}

/**
 * Live CPU load of one node given its live leases. A `testsOnly` machine runs nothing but the pool's own test shards, so
 * with no lease on it the 1-minute load average is only the tail of the shard that just ended: its busy-core sample
 * stands alone (0 without one). With a lease, and on every other node, `dualHorizonCpuLoad`.
 */
export function leasedCpuLoad(node, inflight, busyCores = measuredBusyCores(node)) {
  if (node.testsOnly === true && !(inflight?.jobs > 0)) return busyCores ?? 0
  return dualHorizonCpuLoad(node, busyCores)
}

/**
 * Headroom of one node after its reserve, live load (leasedCpuLoad: busy cores floored by load1),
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
  const cpuLoad = leasedCpuLoad(node, inflight, busyCores)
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

/** The free RAM share of a `computeHeadroom` row before its leases' bookings, still capped by memory pressure. */
const measuredRamRatio = h =>
  h.usableRamGb > 0
    ? Math.min(clamp01((h.freeRamGb + h.inflightRamGb) / h.usableRamGb), h.psiMemCeiling)
    : 0

/** The billed merge-gate profile: gate-demand eligibility, the shard floor pick, and the static-check reservation. */
const MERGE_GATE_PROFILE = billedProfile(JOB_PROFILES['merge-gate'], 'merge-gate')

// ---------------------------------------------------------------------------------------------
// Admission + selection
// ---------------------------------------------------------------------------------------------

/** Whether a merge gate waiting for a node could ever get this one: never a `gateDisabled` or a tests-only machine. */
const gateDrainsTo = node => node.gateDisabled !== true && node.testsOnly !== true

/**
 * The ONE gate-demand eligibility rule (pool-gate-demand): the remotes a merge gate could drain to (non-local, not
 * gateDisabled, online and admitted for the billed merge-gate profile). pool-scheduler `pickWithLeases` and the sharded gate's
 * `placeHeadlessNodes` both record demand only over this set, so offline / refused remotes never renew the pause.
 */
export function gateDemandRemotes(nodes) {
  return nodes.filter(
    n => n && !n.local && gateDrainsTo(n) && admissionRefusal(n, MERGE_GATE_PROFILE) === null,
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
 * The lowest `placementTier` first (pool-placement-tier), then fewest live gate leases (a gate's billed CPU decays after launch while its shards keep running, so a concurrent
 * sharded gate spreads onto idle siblings), then most free; ties go to the least recently placed node.
 * Returns selectNodeForProfile's place / wait shapes.
 */
export function selectShardFloorNode(
  nodes,
  inflightByNode,
  { lastPlacedAt, cleanHeldShards, fitHeldShards },
) {
  requireHeldCounts('selectShardFloorNode', { cleanHeldShards, fitHeldShards })
  const { rows, rejected, floorChecks } = floorRows(nodes, inflightByNode, {
    lastPlacedAt,
    cleanHeldShards,
  })
  const judged = rows.map(r => ({ ...r, foreign: shardForeignLoadCheck(r.node) }))
  const { rows: fit, skipped: foreignSkips } = dropForeignOverloaded(judged, fitHeldShards)
  for (const c of foreignSkips) rejected.push({ node: c.node, reason: 'foreign_load' })
  const extra = { floorChecks, foreignSkips }
  if (fit.length === 0)
    return floorWait(rejected, foreignSkips.length ? 'foreign_load' : null, extra)
  fit.sort(
    (a, b) =>
      byPlacementTier(a.node, b.node) ||
      a.gates - b.gates ||
      b.h.effectiveFreeRatio - a.h.effectiveFreeRatio ||
      a.placedAt - b.placedAt,
  )
  return floorPlace(fit[0], rejected, { ...extra, foreignLoad: fit[0].foreign })
}

/**
 * A pre-queue check's floor pick (pre-enqueue-shard-run `floorPick`): the gate pick's admission, then the node of
 * the lowest `placementTier`, then the one running the fewest checks (`checksByNode`, pool-shard-floor-foreign `countChecks`), ties to the least loaded, among those one
 * more shard keeps at or under one runnable task per core. None left: a `checks_over_capacity` wait (`overCapacity`).
 * `shardCores`: what that shard is billed. The last try of a sharded gate picks here too, billed one task
 * (remote-sharded-gate `placeCalmNode`).
 */
export function selectCheckFloorNode(
  nodes,
  inflightByNode,
  { lastPlacedAt, cleanHeldShards, checksByNode, shardCores },
) {
  requireHeldCounts('selectCheckFloorNode', { cleanHeldShards })
  if (!(shardCores > 0))
    throw new TypeError('selectCheckFloorNode: shardCores must be billed cores')
  const { rows, rejected, floorChecks } = floorRows(nodes, inflightByNode, {
    lastPlacedAt,
    cleanHeldShards,
  })
  const judged = rows.map(r => ({ ...r, check: checkFloorRow(r, checksByNode, shardCores) }))
  const { fit, over } = rankCheckFloor(judged)
  for (const c of over) rejected.push({ node: c.node, reason: CHECKS_OVER_CAPACITY_REASON })
  const extra = { floorChecks, overCapacity: over }
  if (fit.length === 0)
    return floorWait(rejected, over.length ? CHECKS_OVER_CAPACITY_REASON : null, extra)
  // The balancer weight of a floor pick leaves out load that does not yield (`shardPickCapacity`), as for a gate.
  const foreignLoad = shardForeignLoadCheck(fit[0].node)
  return floorPlace(fit[0], rejected, { ...extra, foreignLoad, check: fit[0].check })
}

/** One admitted node's whole load once work billed `shardCores` joins it (`checkFloorLoad`). */
function checkFloorRow({ node, h, inflight, launchCores }, checksByNode, shardCores) {
  const sampled = measuredBusyCores(node) !== null || finite(node.load1) !== null
  return checkFloorLoad({
    node: node.name,
    nproc: node.nproc,
    usableCores: h.usableCores,
    liveCores: sampled ? leasedCpuLoad(node, inflight) : null,
    launchCores,
    running: checksByNode.get(node.name),
    shardCores,
  })
}

/** Required held-shard counts (every caller computes them): an omitted count is a contract error, never a silent 0. */
function requireHeldCounts(who, counts) {
  for (const [k, v] of Object.entries(counts))
    if (!Number.isInteger(v) || v < 0)
      throw new TypeError(`${who}: ${k} must be a held-shard count`)
}

/** The nodes that can take one more billed merge-gate shard whatever their CPU load, with why the others cannot. */
function floorRows(nodes, inflightByNode, { lastPlacedAt, cleanHeldShards }) {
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
    const inflight = inflightByNode?.[node.name]
    if (inflight?.alone) {
      rejected.push({ node: node.name, reason: HELD_ALONE_REASON })
      continue
    }
    const h = computeHeadroom(node, inflight)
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
    const gates = Math.max(0, Number(inflight?.gates) || 0)
    const launchCores = Math.max(0, Number(inflight?.cores) || 0)
    const placedAt = Number(lastPlacedAt?.[node.name]) || 0
    rows.push({ node, h, inflight, gates, launchCores, placedAt })
  }
  return { rows, rejected, floorChecks }
}

/** A floor pick's wait: `loadReason` when load alone ruled nodes out, else the strongest refusal. */
function floorWait(rejected, loadReason, extra) {
  const reason =
    loadReason ??
    ['gates_saturated', 'insufficient_ram', 'straggler_floor'].find(why =>
      rejected.some(r => r.reason === why),
    ) ??
    'no_eligible_node'
  return { action: 'wait', reason, bestHeadroom: null, bestNode: null, rejected, ...extra }
}

function floorPlace({ node, h }, rejected, extra) {
  return {
    action: 'place',
    node: node.name,
    local: !!node.local,
    ...(node.host ? { host: node.host } : {}),
    effectiveFreeRatio: h.effectiveFreeRatio,
    headroom: h,
    rejected,
    ...extra,
  }
}

/** One node's non-yielding load verdict for one billed merge-gate shard (the floor pick's guard). */
export function shardForeignLoadCheck(node) {
  return foreignLoadCheck(node, dualHorizonCpuLoad(node), MERGE_GATE_PROFILE.cores)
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
  // The gate nodes run scans and checks side by side; only the node kept out of landings waits for a scan that asked for quiet.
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
    gateDemand: gateDrainsTo(node) ? gateDemand : null,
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
 * `minHeadroom` is the free share RAM, memory pressure, IO and CPU must keep. `cpuMargin: 'reserve'` (pool-node-select:
 * standard jobs) replaces it for CPU on a headless node: the billed cores must fit into the cores free after the reserve,
 * and into the share of them that CPU pressure leaves.
 * `lastPlacedAt` maps node name -> epoch ms of its last placement (LRP tie-break).
 * `gateDemand`: the ledger's fresh merge-gate demand. pool-admission-order `priorityHold` turns it into a
 * `gate_priority` wait for `worker`-class jobs (never `lightweight` ones) whose candidate nodes overlap the gate's
 * (`sharesGateDemandNode`); `admitByPriorityReservation` refuses gate classes per node (`gates_saturated`: hot `io` PSI, or a static check eating the merge-gate reservation).
 * Returns { action: 'place', node, ... } or { action: 'wait', reason, bestHeadroom, bestNode, rejected }. A `cpuFloor`
 * profile's wait also names the least loaded node short of CPU only (`cpuFloor`, pool-cpu-floor.mts); pool-scheduler
 * `selectNode` places the job there; so it does for one of many alike jobs (`evenly`) when the nodes with room already
 * run so many of them that such a node costs it less (`roomIsOverShared`). Every refusal above, RAM and the memory / IO
 * pressure ceilings still hold.
 */
export function selectNodeForProfile(
  nodes,
  prof,
  inflightByNode = {},
  {
    minHeadroom = MIN_HEADROOM,
    cpuMargin = 'ratio',
    lastPlacedAt = {},
    gateDemand = null,
    lightweight = false,
    evenly = false,
  } = {},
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
    if (inflight?.alone) {
      rejected.push({ node: node.name, reason: HELD_ALONE_REASON })
      return
    }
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
    const reserveOnly = cpuMargin === 'reserve' && !node.interactive
    const perCore = tasksPerCore(node)
    const fit = hv => {
      const cpuNeed = Math.min(needCores, hv.usableCores)
      const coresFit = hv.freeCores >= cpuNeed
      const cpuOk = reserveOnly
        ? hv.usableCores > 0 && hv.psiCpuCeiling * hv.usableCores >= cpuNeed
        : hv.freeCpuRatio >= minRatio
      const ramFit = remoteRamFit === true || hv.freeRamGb >= Math.min(needRamGb, hv.usableRamGb)
      // The remote worker RAM budget already judged free RAM and memory pressure against the floor.
      // A `cpuFloor` job is small: its bookings must leave it room (`ramFit`), and the share is of the RAM that is really
      // free. Taken after the bookings, which partly count memory in use twice, it left such jobs waiting beside 30 GB.
      const ramRatio =
        remoteRamFit === true ? 1 : prof.cpuFloor === true ? measuredRamRatio(hv) : hv.freeRamRatio
      const restOk = ramFit && Math.min(ramRatio, hv.ioCeiling) >= minRatio
      return {
        coresFit,
        cpuShortOnly: restOk,
        // A `cpuFloor` job never waits for CPU, so a node past one task per core is no room for it: the floor ranks it.
        eligible: coresFit && cpuOk && restOk && !(prof.cpuFloor === true && perCore > 1),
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
    const verdict = { coresFit, cpuShortOnly, eligible, cpuFloorJobs, tasksPerCore: perCore }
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
            : refusalWaitReason(rejected),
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
  const spreadOut = evenly && prof.cpuFloor === true && roomIsOverShared(rows)
  if (pool.length === 0 || spreadOut) {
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

if (import.meta.main) {
  pickLocalGate(process.argv.slice(2)).catch(err => {
    console.error(`pool-headroom: ${err.message}`)
    process.exitCode = 1
  })
}
