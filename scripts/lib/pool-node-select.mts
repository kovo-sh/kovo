/**
 * pool-node-select: the placement decision of one job (`selectNode`) and the job-kind admission tiers, split from
 * scripts/pool-scheduler.mjs, which re-exports the public symbols. Pure over the probed state and in-flight load,
 * except the gate-host drain, which reads the gate-worker-health ledger. Placement rules: pool-scheduler.mjs's header.
 */
import { scoreGatePlacement } from './pool-coordinator-reserve.mts'
import type { PlaceScore } from './pool-coordinator-reserve.mts'
import { placeOnFloor } from './pool-cpu-floor.mts'
import { idlePreferredGateNodes, rankGateRemotes } from './pool-gate-rank.mts'
import type { GateRankRow } from './pool-gate-rank.mts'
import { BROKER_NODE_REASON, PoolConfigError, isBrokerNode } from './pool-registry.mts'
import { DEFAULT_JOB_KIND, JOB_PROFILES, partitionByNodeRole } from './pool-profiles.mjs'
import type { JobProfile } from './pool-profiles.mjs'
import {
  GATE_PRIORITY_ADMISSION_RATIO,
  HEADLESS_GATE_FLOOR,
  STANDARD_ADMISSION_RATIO,
} from './pool-headroom.mjs'
import { billedProfile, inflightWeight } from './pool-headroom.mjs'
import { drainUnhealthyGateNodes, dropUnhealthyNodes } from './gate-worker-health.mts'
import { liveGateLeases, selectWithPlacementSpread } from './pool-placement-spread.mts'
import type { Inflight, PoolNode } from './pool-placement-spread.mts'
import { partitionByCapability } from './pool-capabilities.mts'
import { placementTiers } from './pool-placement-tier.mts'
import { withCodexSoftAffinity } from './codex-headroom-spill.mts'
import { criticalPlacement, withoutGateCoreFold } from './pool-scheduler-priority.mts'

/** One probed node as placement reads it (every other probe field passes through to pool-headroom). */
export type PlacementNode = PoolNode & {
  readonly local?: boolean
  readonly host?: string
  readonly interactive?: boolean
  readonly online?: boolean
  readonly gateDisabled?: boolean
  readonly brokerNode?: boolean
  readonly placementTier?: number
  readonly spendRank?: number
  readonly codexAttested?: boolean
  readonly load1?: number
}
type NodeInflight = Inflight & {
  readonly gateCoresLeased?: number
  readonly gateCoresLaunch?: number
}
interface SelectNodeOpts {
  readonly requiredCap?: string | null
  readonly priority?: Parameters<typeof criticalPlacement>[1]
  readonly gateDemand?: unknown
  readonly minHeadroom?: number
  readonly profile?: JobProfile
  readonly lastPlacedAt?: Readonly<Record<string, number>>
  readonly lightweight?: boolean
  /** This one job takes the `cpuFloor` rule its kind does not have (run-batch: a session resumed on its pinned node). */
  readonly cpuFloor?: boolean
  /** One of many alike (a stated cost, pool-job-cost): the node with the fewest live `cpuFloor` leases takes it. */
  readonly evenly?: boolean
}
type DecisionHeadroom = { readonly freeCores: number; readonly effectiveFreeRatio: number }
type PlacementDecision = {
  readonly action: 'place' | 'wait'
  readonly node?: string
  readonly local?: boolean
  readonly host?: string
  readonly reason?: string
  readonly effectiveFreeRatio?: number
  readonly headroom?: DecisionHeadroom
  readonly bestHeadroom?: number | null
  readonly bestNode?: string | null
  readonly rejected?: readonly unknown[]
  readonly scores?: readonly PlaceScore[]
  readonly gateRank?: readonly GateRankRow[]
  readonly cpuFloor?: { readonly node: string; readonly headroom: DecisionHeadroom }
}
const isNodeList = (v: unknown): v is readonly PlacementNode[] => Array.isArray(v)

export function resolveProfile(jobKind: string | JobProfile): JobProfile {
  if (jobKind && typeof jobKind === 'object') return jobKind
  const p = JOB_PROFILES[jobKind]
  if (!p)
    throw new PoolConfigError(
      `unknown job kind "${jobKind}" (known: ${Object.keys(JOB_PROFILES).join(', ')})`,
    )
  return billedProfile(p, jobKind) // SCHEDULER-TURBO cost model (I/O-bound Claude billing, headless gate floor)
}

export const GATE_PRIORITY_JOB_KINDS = Object.freeze([
  'merge-gate',
  'worker-gate',
  'preflight-review',
])

const isGatePriorityKind = (jobKind: unknown) =>
  (GATE_PRIORITY_JOB_KINDS as readonly unknown[]).includes(jobKind)

/** The admission floor of one job kind (a resolved profile object has no kind: standard tier). */
export function admissionFloor(jobKind: string | JobProfile): number {
  return isGatePriorityKind(jobKind) ? GATE_PRIORITY_ADMISSION_RATIO : STANDARD_ADMISSION_RATIO
}

/**
 * What a job's CPU must leave free on a headless node (pool-headroom `cpuMargin`). Standard worker jobs, critical ones
 * too: the node's own reserve, so a critical job never waits where a normal one enters. Merge gates, static checks,
 * merge-train checks and callers with their own `minHeadroom`: the free share of their floor.
 */
function cpuMarginOf(jobKind: string, profile: JobProfile, ownFloor: boolean): 'reserve' | 'ratio' {
  const worker = (profile.workloadClass ?? 'worker') === 'worker'
  const standard = worker && !isGatePriorityKind(jobKind) && !ownFloor
  return standard ? 'reserve' : 'ratio'
}

/** Node-role split (pool-profiles `partitionByNodeRole`) of `nodes` for a `jobKind` job of resolved `profile`. */
function partitionByJobRole<N extends PlacementNode>(
  nodes: readonly N[],
  jobKind: unknown,
  profile: JobProfile,
  inflightByNode: Readonly<Record<string, NodeInflight>>,
) {
  const workloadClass = profile.workloadClass ?? 'worker'
  return partitionByNodeRole(nodes, { jobKind, workloadClass }, inflightByNode)
}

/**
 * Merge gates see only gate-eligible hosts (gate-worker-health `drainUnhealthyGateNodes`), static checks every healthy host
 * (`dropUnhealthyNodes`: a `gateDisabled` node too), workers all.
 */
export function gateHostNodes<N extends PlacementNode>(
  nodes: readonly N[],
  profile: JobProfile,
  env: NodeJS.ProcessEnv,
): readonly N[] {
  const workloadClass = profile.workloadClass ?? 'worker'
  switch (workloadClass) {
    case 'worker':
      return nodes
    case 'static-check':
      return dropUnhealthyNodes(nodes, { env })
    case 'merge-gate':
      return drainUnhealthyGateNodes(nodes, { env })
    default: {
      const never: never = workloadClass
      throw new TypeError(`unknown workload class ${JSON.stringify(never)}`)
    }
  }
}

/**
 * The nodes whose role admits `jobKind` (GATE-NODE a) under the live leases `inflightByNode` (pool-headroom
 * `leaseInflight`; `{}`: the nodes that could ever take it), minus quarantined / drained hosts for a gate class. Every
 * placement path that skips `selectNode` (the pre-enqueue shard floor pick, pool-headroom `selectShardFloorNode`)
 * filters its candidates through this first.
 */
export function roleAdmittedNodes<N extends PlacementNode>(
  nodes: readonly N[],
  jobKind: string,
  inflightByNode: Readonly<Record<string, NodeInflight>>,
): readonly N[] {
  const profile = resolveProfile(jobKind)
  const { admitted } = partitionByJobRole(nodes, jobKind, profile, inflightByNode)
  return gateHostNodes(admitted, profile, process.env)
}

/**
 * Pick the node for one job (pool-headroom selectNodeForProfile + pool-placement-spread rank-only spread).
 * `poolState` is probePool()'s
 * result (or its `nodes` array); `inflightByNode` maps node name -> { cores, ramGb, jobs } already scheduled there
 * (pool-headroom leaseInflight). `lastPlacedAt` maps node name -> epoch ms of its last placement.
 * `opts.minHeadroom` defaults to the job's admission tier (`admissionFloor`); an explicit value overrides it, for CPU
 * too, where a standard job otherwise only leaves the node's reserve free (`cpuMarginOf`).
 * `opts.profile` replaces the kind's cost profile (pool-daemon per-request cores/ramGb) while `jobKind` stays the
 * string that drives the gate-priority tier, coordinator reserve and benchmark aversion. `opts.gateDemand` (the
 * ledger's fresh gate demand) holds `worker`-class jobs unless `opts.lightweight` and reserves merge-gate capacity
 * ahead of static checks (pool-admission-order, applied per node inside pool-headroom `selectNodeForProfile`).
 * `opts.priority` (fleet lane, default `normal`): a `critical` coding-worker / pre-enqueue-check / worker-gate pick
 * takes the P0 preemption path (lib/pool-scheduler-priority.mts `criticalPlacement`).
 * Machine order (pool-placement-tier): the first tier with a node that has real room for the job now decides alone, by the
 * rules above. When no tier has, the whole capable set decides, a floor place or the wait / refusal reason included.
 * A `cpuFloor` kind (`merge-train-check`) whose whole capable set lacks only CPU headroom is placed on the least loaded
 * such node, reason `floor` (lib/pool-cpu-floor.mts), instead of waiting; `opts.cpuFloor` gives one job the same rule.
 * `opts.evenly`: the machine order still comes first; inside it the job goes to the fitting node with the fewest live
 * `cpuFloor` leases, with no node-role preference, as a floor place already does.
 */
export function selectNode(
  poolState:
    | readonly PlacementNode[]
    | { readonly nodes?: readonly PlacementNode[] }
    | null
    | undefined,
  jobKind: string = DEFAULT_JOB_KIND,
  inflightByNode: Record<string, NodeInflight> = {},
  opts: SelectNodeOpts = {},
) {
  const { requiredCap, priority = 'normal', gateDemand = null, cpuFloor, ...p0Rest } = opts
  // P0 preemption (lib/pool-scheduler-priority.mts): live gate cores fold as plain load, gate tier floor.
  const p0 = criticalPlacement(jobKind, priority)
  const {
    minHeadroom: floor = admissionFloor(jobKind),
    profile: kindProfile = resolveProfile(jobKind),
    ...rest
  } = p0Rest
  const baseProfile = cpuFloor ? { ...kindProfile, cpuFloor: true } : kindProfile
  const minHeadroom = p0 ? Math.min(floor, GATE_PRIORITY_ADMISSION_RATIO) : floor
  const profile = p0 ? { ...baseProfile, yieldsGateNodes: false } : baseProfile
  if (p0) inflightByNode = withoutGateCoreFold(inflightByNode)
  // Broker nodes never take a dispatched job; non-`online` lifecycle states are refused per node by pool-headroom
  // `admissionRefusal` (`not_online:<state>`; in-flight jobs finish undisturbed).
  const all: readonly PlacementNode[] = isNodeList(poolState) ? poolState : (poolState?.nodes ?? [])
  const placeable = all.filter(n => !isBrokerNode(n))
  const parked = all.filter(isBrokerNode).map(n => ({ node: n.name, reason: BROKER_NODE_REASON }))
  const { capable: capableAny, rejected: incapable } = partitionByCapability(placeable, requiredCap)
  // Node roles (pool-profiles NODE_ROLES, GATE-NODE a): what a merge_checks_first node admits, holds or refuses.
  const roles = partitionByJobRole(capableAny, jobKind, profile, inflightByNode)
  // Codex soft affinity (lib/codex-headroom-spill.mts): for a non-Codex job the codex-reserved nodes rank as if they
  // carried CODEX_SOFT_AFFINITY_LEASES more leases, so free non-attested nodes win and a loaded one spills (rank only).
  const capable = withCodexSoftAffinity(roles.admitted, { jobKind, requiredCap })
  const rejected = [...parked, ...incapable, ...roles.refused, ...roles.waiting]
  // A node that takes the job once its gate ends is worth a re-poll: never a refusal, never `no_eligible_node`.
  const [held] = roles.waiting
  if (capable.length === 0 && held)
    return { action: 'wait', reason: held.reason, bestHeadroom: null, bestNode: null, rejected }
  // Every capable node refused by role is permanent (no re-probe heals it): refuse so pollers stop instead of waiting.
  if (capable.length === 0 && roles.refused.length > 0)
    return { action: 'refuse', reason: roles.refused[0].reason, rejected }
  const cpuMargin = cpuMarginOf(jobKind, profile, opts.minHeadroom !== undefined)
  const tiered = { ...rest, minHeadroom, cpuMargin, gateDemand }
  // rank-only spread
  const pickAs = (prof: JobProfile) => (ns: readonly PlacementNode[]) =>
    selectWithPlacementSpread([...ns], prof, jobKind, inflightByNode, tiered) as PlacementDecision
  const decide = (cands: readonly PlacementNode[], prof: JobProfile = profile) => {
    const pick = pickAs(prof)
    const base = pick(cands)
    // Gate kinds score `local` minus its coordinator reserve (non-pool cores) against every admitted remote.
    const scored = isGatePriorityKind(jobKind)
      ? scoreGatePlacement(cands, base, inflightByNode, pick)
      : base
    // Merge gates rank remotes by live headroom less container occupancy, spread first (lib/pool-gate-rank.mts).
    const rankOpts = { floorRatio: HEADLESS_GATE_FLOOR.ratio, lastPlacedAt: rest.lastPlacedAt }
    return jobKind === 'merge-gate'
      ? rankGateRemotes(cands, scored, inflightByNode, pick, rankOpts)
      : scored
  }
  const place = (cands: readonly PlacementNode[]) => {
    // Merge checks try the idle (no live merge-gate lease) merge_checks_first nodes first; the full candidate set decides
    // when none admits (spill) or each already runs a gate (a concurrent sharded gate spreads, lib/pool-gate-rank.mts).
    const preferred = (rest.evenly ? [] : roles.preferred).filter(n =>
      cands.some(c => c.name === n.name),
    )
    const first = idlePreferredGateNodes(preferred, inflightByNode)
    const roleFirst = first.length > 0 && first.length < cands.length ? decide(first) : null
    // A pre-queue check running on such a node yields its CPU to the merge check (advisory lane), so its load never sends
    // the merge check elsewhere: short of CPU only, the node still takes it (reason `floor`).
    const shared = first.filter(n => liveGateLeases(inflightByNode[n.name]) > 0)
    const besideCheck =
      roleFirst?.action !== 'place' && shared.length > 0
        ? placeOnFloor(decide(shared, { ...profile, cpuFloor: true }), shared)
        : null
    const placedFirst = [roleFirst, besideCheck].find(p => p?.action === 'place')
    return placedFirst ?? placeOnFloor(decide(cands), cands)
  }
  // Machine order: a tier whose nodes are all refused, full or held for a waiting gate is passed over at once.
  const tiers = placementTiers(capable)
  const passed: unknown[] = []
  const open =
    tiers.length > 1
      ? tiers.find(tier => {
          const d = decide(tier)
          if (d.action !== 'place') passed.push(...(d.rejected ?? []))
          return d.action === 'place'
        })
      : undefined
  const chosen = place(open ?? capable)
  if (open) rejected.push(...(passed as typeof rejected))
  // No other node is a candidate now: the wait is named after the held one, which takes the job once its gate ends.
  const noOther = chosen.reason === 'no_eligible_node' || chosen.reason === 'nodes_unavailable'
  const d = held && noOther ? { ...chosen, reason: held.reason } : chosen
  return rejected.length ? { ...d, rejected: [...rejected, ...(d.rejected ?? [])] } : d
}

/** Sum predicted in-flight cost per node from [{ node, kind, startedAt }]. */
export function inflightLoad(
  entries: readonly ({ node?: string; kind?: string; startedAt?: number } | null | undefined)[],
  { now = Date.now(), rampMs, residual }: { now?: number; rampMs?: number; residual?: number } = {},
) {
  const out: Record<string, { cores: number; ramGb: number; jobs: number }> = {}
  for (const e of entries) {
    if (!e?.node) continue
    const p = resolveProfile(e.kind ?? DEFAULT_JOB_KIND)
    const w = e.startedAt ? inflightWeight(now - e.startedAt, { rampMs, residual }) : 1
    const acc = (out[e.node] ??= { cores: 0, ramGb: 0, jobs: 0 })
    acc.cores += p.cores * w
    acc.ramGb += p.ramGb * w
    acc.jobs++
  }
  return out
}
