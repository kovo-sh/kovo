/**
 * Admission limits, billing constants and wait / refusal reasons of pool placement, split from pool-headroom.mjs, which
 * re-exports the public symbols. How they combine: pool-headroom.mjs's header.
 */
import { GATE_CORES_RESERVED_REASON } from './pool-gate-core-reserve.mts'
import { GATE_PRIORITY_REASON } from './pool-gate-demand.mts'
import { HEAVY_RAMP_MS } from './pool-heavy-procs.mjs'
import { JOB_PROFILES, NODE_GATE_RUNNING_REASON } from './pool-profiles.mjs'

export const MIN_HEADROOM = 0.15
/**
 * Admission floor for standard jobs: the free share of RAM, memory pressure and IO, and of CPU on an interactive node. On
 * a headless node the CPU margin is the node's reserve alone (pool-headroom `cpuMargin`).
 */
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
export const HEAVY_PROC_BURST_CORES = JOB_PROFILES['coding-worker']!.cores * INFLIGHT_RESIDUAL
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
export const GATE_JOB_KINDS: readonly string[] = Object.freeze([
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
/** A static check on a `gateDisabled` node where a scan asked for quiet: the check would skew the scan's timings. */
export const SCAN_RUNNING_REASON = 'scan_running'
/** A gate class skips this node for now: quarantined or drained by gate-worker-health.mts until it is healthy again. */
export const GATE_HOST_UNHEALTHY_REASON = 'gate_host_unhealthy'
/** This pick gave the node up to a waiting `critical` job (pool-scheduler-priority `yieldToCritical`). */
export const HELD_FOR_CRITICAL_REASON = 'held_for_critical'
/** A job has the node to itself (pool-scheduler pick `alone`) until its lease ends. */
export const HELD_ALONE_REASON = 'held_alone'
/**
 * Admission refusals that clear on their own (an SSH probe miss, disk freed by GC, active containers exiting):
 * the refused node may take the job on a later probe. Every other refusal (missing capability, `headless_only`)
 * is permanent for this job. A `draining` node is passing: it goes back online, or ends `terminated`, which is not.
 * The ONE classifier behind the `nodes_unavailable` wait (`refusalWaitReason`).
 */
export const TRANSIENT_REFUSAL_REASONS: readonly string[] = Object.freeze([
  'offline',
  'disk_low',
  'containers_saturated',
  'gates_saturated',
  GATE_CORES_RESERVED_REASON,
  NODE_GATE_RUNNING_REASON,
  SCAN_RUNNING_REASON,
  'not_online:draining',
  GATE_HOST_UNHEALTHY_REASON,
  HELD_FOR_CRITICAL_REASON,
  HELD_ALONE_REASON,
])
interface Refusal {
  readonly node: string
  readonly reason: string
}
/** Why a pick with no candidate left waits: `no_eligible_node` only when no refusal of `rejected` can ever pass. */
export const refusalWaitReason = (
  rejected: readonly Refusal[],
): 'nodes_unavailable' | 'no_eligible_node' =>
  rejected.some(r => TRANSIENT_REFUSAL_REASONS.includes(r.reason))
    ? 'nodes_unavailable'
    : 'no_eligible_node'
/**
 * A pick's decision with the nodes the selection never saw (`withheld`) named among its refusals. "No node can ever
 * take it" was judged without them, so it is judged again.
 */
export function withWithheldNodes(
  d: PlacementWait & { readonly action: string },
  withheld: readonly Refusal[],
): PlacementWait & { readonly action: string } {
  if (d.action === 'place' || withheld.length === 0) return d
  const rejected = [...withheld, ...(d.rejected ?? [])]
  const never = d.action === 'refuse' || d.reason === 'no_eligible_node'
  const reason = refusalWaitReason(rejected)
  return never && reason !== 'no_eligible_node'
    ? { action: 'wait', reason, bestHeadroom: null, bestNode: null, rejected }
    : { ...d, rejected }
}
/**
 * Transient capacity waits: callers wait / apply their progress floor instead of failing the job.
 * `nodes_unavailable` (no node scores, but at least one was refused only transiently) carries no `bestNode`,
 * so no progress floor or lightweight force can circumvent the refusal; callers just re-probe.
 */
/**
 * Gate-first admission pause (pool-gate-demand.mts): a fresh merge-gate demand in the lease ledger holds every
 * non-gate, non-lightweight job. Like `nodes_unavailable` it carries no `bestNode`, so nothing circumvents it.
 */
export const CAPACITY_WAIT_REASONS: readonly string[] = Object.freeze([
  'pool_saturated',
  'insufficient_cores',
  'insufficient_ram',
  'nodes_unavailable',
  'gates_saturated',
  GATE_CORES_RESERVED_REASON,
  NODE_GATE_RUNNING_REASON,
  GATE_PRIORITY_REASON,
])
/** The decision fields a refusal is judged by. */
interface PlacementWait {
  readonly action?: string
  readonly reason?: string
  readonly bestHeadroom?: number | null
  readonly bestNode?: string | null
  readonly rejected?: readonly Refusal[]
}
/**
 * The eligible nodes of a `nodes_unavailable` wait in which every one is `offline` (permanently refused nodes are not
 * eligible), else null: up-but-busy or capacity waits clear on their own (run-batch POOL_NODES_OFFLINE deadline).
 */
export function offlineEligibleNodes(decision: PlacementWait | null | undefined): string[] | null {
  if (decision?.reason !== 'nodes_unavailable') return null
  const eligible = (decision.rejected ?? []).filter(r =>
    TRANSIENT_REFUSAL_REASONS.includes(r.reason),
  )
  return eligible.length > 0 && eligible.every(r => r.reason === 'offline')
    ? eligible.map(r => r.node)
    : null
}
