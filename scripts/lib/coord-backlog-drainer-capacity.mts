/**
 * Live pool admission for the coord-backlog drainer: the drainer never counts slots. It probes the fleet with
 * pool-scheduler `probePool` (load / nproc / MemAvailable / PSI / heavy processes) and places each candidate job in
 * rank order through pool-scheduler `selectNode`, folding every accepted job into `inflightByNode` with pool-headroom
 * `leaseInflight` (the same turbo cost model the dispatcher's own placement lease records). A pool stops admitting the
 * moment `selectNode` answers `wait`; the other pool keeps admitting on its own headroom.
 */
import type { LedgerLease, LeaseSnapshot } from './pool-leases.mjs'
import { isBrokerNode, loadPoolConfig, nodeLifecycle } from './pool-registry.mts'
import type { NodeLifecycle } from './pool-registry.mts'
import { partitionByCapability } from './pool-capabilities.mts'

export type PoolTarget = 'local' | 'remote'
/** One probed node (pool-scheduler `probePool` row); only the fields the drainer reads are typed. */
export interface ProbedNode {
  readonly name: string
  readonly local?: boolean
  readonly online: boolean
  readonly [field: string]: unknown
}
/** A job the drainer wants placed: which pool, which pool-scheduler job kind, and an optional capability. */
export interface CapacityDemand {
  readonly pool: PoolTarget
  readonly jobKind: string
  readonly requiredCap: string | null
}
/** pool-scheduler job kinds of the two dispatch backends (kovo-dispatch `JOB_KIND` / Codex `codex-worker`). */
export const REMOTE_DEMAND: CapacityDemand = {
  pool: 'remote',
  jobKind: 'coding-worker',
  requiredCap: null,
}
export const LOCAL_DEMAND: CapacityDemand = {
  pool: 'local',
  jobKind: 'codex-worker',
  requiredCap: 'codex',
}
type Inflight = Record<
  string,
  { cores: number; ramGb: number; jobs: number; gates: number; leasedCores: number }
>
type Decision =
  | { action: 'place'; node: string }
  | { action: 'wait'; reason: string; bestNode: string | null }

const scheduler = (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as {
  probePool(opts: {
    nodes: readonly object[]
    sshTimeoutMs?: number
    env: Record<string, string | undefined>
    deps: { reap: { claim(nodes: readonly object[]): Set<string> } }
  }): Promise<{ nodes: ProbedNode[] }>
  resolveProfile(jobKind: string): { cores: number; ramGb: number; containers?: number }
  selectNode(
    nodes: readonly ProbedNode[],
    jobKind: string,
    inflightByNode: Inflight,
    opts: {
      requiredCap?: string
      lastPlacedAt: Record<string, number>
      gateDemand: LeaseSnapshot['gateDemand']
    },
  ): Decision
}
const { leaseInflight } = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  leaseInflight(leases: readonly object[], now: number): Inflight
}
const { withContainerReservations } = (await import(
  new URL('./pool-leases.mjs', import.meta.url).href
)) as {
  withContainerReservations(
    nodes: readonly ProbedNode[],
    leases: readonly LedgerLease[],
    now: number,
  ): ProbedNode[]
}

/**
 * Probe every configured node. The drainer is an observer: it never runs the scheduler's orphan reaper (that
 * belongs to placing callers), so its probe is telemetry only.
 */
export async function probeFleetNodes(
  env: Record<string, string | undefined>,
  {
    nodes: listed = loadPoolConfig({ env }),
    sshTimeoutMs,
  }: { nodes?: readonly object[]; sshTimeoutMs?: number } = {},
) {
  const { nodes } = await scheduler.probePool({
    nodes: listed,
    ...(sshTimeoutMs === undefined ? {} : { sshTimeoutMs }),
    env,
    deps: { reap: { claim: () => new Set() } },
  })
  return nodes
}

/**
 * Whether `node` is a live candidate for `demand` under the permanent per-node refusals `selectNode` applies before
 * any headroom check: a broker node, a non-`online` registry lifecycle (`not_online:<state>`), a failed probe
 * (`offline`), and a missing required capability (`requires_<cap>`). Routing reads this so it never sends a job to a
 * pool whose every node `selectNode` would refuse; transient headroom waits still route to the pool and wait there.
 */
export function canHost(node: ProbedNode, demand: CapacityDemand): boolean {
  if ((demand.pool === 'local') !== (node.local === true)) return false
  const registry = node as ProbedNode & {
    readonly state?: NodeLifecycle
    readonly brokerNode?: boolean
  }
  if (isBrokerNode(registry) || nodeLifecycle(registry) !== 'online' || !node.online) return false
  return partitionByCapability([node], demand.requiredCap).capable.length === 1
}

/** The live pool state admission folds placements into: lease inflight, container reservations, spread stamps. */
interface LivePool {
  readonly nodes: readonly ProbedNode[]
  readonly snapshot: LeaseSnapshot
  /** Starting jobs (dispatched by this drainer, not yet leased): placed first so they hold their headroom. */
  readonly reserved: readonly CapacityDemand[]
  readonly now: number
}

/** Place `live.reserved` through `selectNode`, folding each placed job into the returned inflight map. */
function foldReserved(live: LivePool) {
  const { snapshot, now } = live
  const nodes = withContainerReservations(live.nodes, snapshot.leases, now)
  const inflight = leaseInflight(snapshot.leases, now)
  const lastPlacedAt = { ...snapshot.lastPlacedAt }
  const place = (demand: CapacityDemand): Decision => {
    const pool = nodes.filter(node => (demand.pool === 'local') === (node.local === true))
    const decision = scheduler.selectNode(pool, demand.jobKind, inflight, {
      ...(demand.requiredCap === null ? {} : { requiredCap: demand.requiredCap }),
      lastPlacedAt,
      gateDemand: snapshot.gateDemand,
    })
    if (decision.action !== 'place') return decision
    const { cores, ramGb } = scheduler.resolveProfile(demand.jobKind)
    const lease = { node: decision.node, jobKind: demand.jobKind, cores, ramGb, startedAt: now }
    const add = leaseInflight([lease], now)[decision.node]
    const acc = (inflight[decision.node] ??= {
      cores: 0,
      ramGb: 0,
      jobs: 0,
      gates: 0,
      leasedCores: 0,
    })
    const keys = ['cores', 'ramGb', 'jobs', 'gates', 'leasedCores'] as const
    if (add) for (const key of keys) acc[key] += add[key]
    lastPlacedAt[decision.node] = now
    return decision
  }
  for (const demand of live.reserved) place(demand)
  return { inflight, place }
}

/**
 * Per-node inflight load of every live lease plus every starting (unleased) job, placed exactly as `admitByHeadroom`
 * places them: the drainer's cluster-headroom view of the fleet after the waves it already dispatched this tick.
 */
export function liveInflight(live: LivePool): Inflight {
  return foldReserved(live).inflight
}

/**
 * Place `demands` in order against the probed nodes plus live leases. `reserved` (dispatched by this drainer, not yet
 * leased) is placed first so a starting wave holds its headroom. `room` is the operator's optional `--max-wip`
 * remainder (Infinity when unset). Returns the placed node per admitted demand index and each pool's wait reason.
 */
export function admitByHeadroom(
  demands: readonly CapacityDemand[],
  live: LivePool & { readonly room: number },
): { placed: Map<number, string>; waits: Partial<Record<PoolTarget, string>> } {
  const { place } = foldReserved(live)
  const placed = new Map<number, string>()
  const waits: Partial<Record<PoolTarget, string>> = {}
  demands.forEach((demand, index) => {
    if (placed.size >= live.room || waits[demand.pool] !== undefined) return
    const decision = place(demand)
    if (decision.action === 'place') placed.set(index, decision.node)
    else waits[demand.pool] = decision.reason
  })
  return { placed, waits }
}

/**
 * Fleet auto-saturator operator inputs (C89 M1, `C89-RADICAL-FLEET-CPU-SIGNOFF: h2`). There is no default WIP
 * ceiling: live pool headroom (`admitByHeadroom`) is the only admission bound unless the operator sets one.
 * - `maxWip` (`KOVO_DRAINER_MAX_WIP`, unset = Infinity): the operator's coding-WIP ceiling (`--max-wip` wins).
 * - `kernelStreams` (`KOVO_DRAINER_KERNEL_CONCURRENCY`, default 6): concurrent disjoint R3-05 kernel streams.
 */
export interface SaturatorTargets {
  readonly maxWip: number
  readonly kernelStreams: number
}
const SATURATOR_ENV = {
  maxWip: { name: 'KOVO_DRAINER_MAX_WIP', fallback: Infinity, least: 1 },
  kernelStreams: { name: 'KOVO_DRAINER_KERNEL_CONCURRENCY', fallback: 6, least: 0 },
} as const satisfies Record<keyof SaturatorTargets, object>
/** Retired static count cages: a stale operator override fails loudly instead of being silently ignored. */
const RETIRED_ENV = [
  'KOVO_DRAINER_TARGET_ACTIVE_FLOOR',
  'KOVO_DRAINER_TARGET_ACTIVE_CEILING',
  'KOVO_DRAINER_TRAIN_DEPTH',
] as const

/** Read the targets; a malformed or retired override fails the tick loudly (never a silent default). */
export function saturatorTargets(env: Record<string, string | undefined>): SaturatorTargets {
  const retired = RETIRED_ENV.filter(name => env[name] !== undefined && env[name] !== '')
  if (retired.length)
    throw new Error(
      `${retired.join(', ')} retired (C89 h2: physical headroom admits); use ${SATURATOR_ENV.maxWip.name} for a ceiling`,
    )
  const read = (key: keyof SaturatorTargets): number => {
    const { name, fallback, least } = SATURATOR_ENV[key]
    const raw = env[name]
    if (raw === undefined || raw === '') return fallback
    const value = Number(raw)
    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < least)
      throw new Error(`${name} must be an integer >= ${least} (got ${JSON.stringify(raw)})`)
    return value
  }
  return { maxWip: read('maxWip'), kernelStreams: read('kernelStreams') }
}

/**
 * Recall-first SLO (`SYSTEMATIC-RECALL-10X-OPS: b`). A Priority-0 recall row is a `track: recall` coord-backlog row at
 * `p0`: the recall-cliff detector, kovo.matrix, M1–M5, c90 discovery and Gate-2 CLOSE blockers all file there.
 */
export const isPriorityZeroRecall = (item: { readonly track: string; readonly priority: string }) =>
  item.track === 'recall' && item.priority === 'p0'

/** `main` first-parent merge subject of a dispatched stream (`Merge agents/<id> …`); group 1 is the stream id. */
export const MERGE_SUBJECT = /^Merge (?:branch ')?agents\/([A-Za-z0-9_-]+)(?:['\s]|$)/

/**
 * Placement order reserving >= 50% of every pool's admitted coding slots for P0 recall: per pool, recall and other
 * candidates alternate starting with recall, so any admitted prefix of a pool (its headroom ends it) holds at least
 * half recall while recall remains; once one side runs out the other fills the rest (work-conserving). Pools merge
 * so the global prefix (the operator `--max-wip` room) also holds at least half recall while recall remains.
 * With no recall candidate (or only recall) the order is the identity. Returns candidate indexes in placement order.
 */
export function recallReserveOrder(
  candidates: readonly { readonly pool: PoolTarget; readonly recall: boolean }[],
): number[] {
  const sides = new Map<PoolTarget, { recall: number[]; other: number[] }>()
  candidates.forEach(({ pool, recall }, index) => {
    const side = sides.get(pool) ?? { recall: [], other: [] }
    sides.set(pool, side)
    ;(recall ? side.recall : side.other).push(index)
  })
  const queues = [...sides.values()].map(({ recall, other }) =>
    Array.from({ length: Math.max(recall.length, other.length) }, (_, n) => [
      recall[n],
      other[n],
    ]).flatMap(pair => pair.filter(index => index !== undefined)),
  )
  const order: number[] = []
  let recalled = 0
  const isRecall = (index: number | undefined) => index !== undefined && candidates[index]!.recall
  while (order.length < candidates.length) {
    const heads = queues.filter(queue => queue.length > 0).sort((a, b) => a[0]! - b[0]!)
    const wantRecall = recalled * 2 < order.length + 1
    const wanted = heads.filter(queue => isRecall(queue[0]) === wantRecall)
    // An `other` pick prefers the pool whose next candidate is recall, so the global prefix regains its share.
    const queue =
      (wantRecall ? wanted[0] : (wanted.find(q => isRecall(q[1])) ?? wanted[0])) ?? heads[0]!
    const index = queue.shift()!
    if (isRecall(index)) recalled++
    order.push(index)
  }
  return order
}

/** Recall-first SLO alarm thresholds (operator decision `SYSTEMATIC-RECALL-10X-OPS: b`). */
const RECALL_MERGE_STALL_MS = 6 * 3_600_000
const CANARY_STALE_MS = 12 * 3_600_000
const hoursSince = (now: number, at: number) => Math.round(((now - at) / 3_600_000) * 10) / 10

export type RecallAlarm =
  /** P0 recall rows are outstanding and none has merged to `main` for more than 6h. */
  | { kind: 'RECALL_MERGE_STALL'; outstanding: number; stalledSince: string; hours: number }
  /** `main` moved past the last Canary-10 score (or none exists) and that score is more than 12h old. */
  | { kind: 'CANARY_STALE'; scoredAt: string | null; mainHeadAt: string; hours: number | null }

/** Epoch-ms facts the recall-first SLO is judged on. */
export interface RecallSloFacts {
  readonly now: number
  /** `createdAt` of every P0 recall row not yet `done` (open or claimed). */
  readonly outstandingSince: readonly number[]
  /** Newest `main` first-parent merge of a P0 recall stream at or after the oldest outstanding row (null: none). */
  readonly lastRecallMergeAt: number | null
  /** `generatedAt` of the last Canary-10 recall-funnel score (null: never scored). */
  readonly canaryScoredAt: number | null
  /** Committer time of the `main` head. */
  readonly mainHeadAt: number
}

/**
 * The stall window opens at the later of the oldest outstanding P0 recall row and the last recall merge, so a freshly
 * filed row never alarms and a merge resets the clock. The canary is stale only when `main` carries a commit newer
 * than the score (an unscored SHA) and the score is more than 12h old; no score at all fails closed (stale).
 */
export function recallSloAlarms(facts: RecallSloFacts): RecallAlarm[] {
  const { now, outstandingSince, lastRecallMergeAt, canaryScoredAt, mainHeadAt } = facts
  const alarms: RecallAlarm[] = []
  if (outstandingSince.length > 0) {
    const since = Math.max(Math.min(...outstandingSince), lastRecallMergeAt ?? -Infinity)
    if (now - since > RECALL_MERGE_STALL_MS)
      alarms.push({
        kind: 'RECALL_MERGE_STALL',
        outstanding: outstandingSince.length,
        stalledSince: new Date(since).toISOString(),
        hours: hoursSince(now, since),
      })
  }
  const mainHead = new Date(mainHeadAt).toISOString()
  if (canaryScoredAt === null)
    alarms.push({ kind: 'CANARY_STALE', scoredAt: null, mainHeadAt: mainHead, hours: null })
  else if (mainHeadAt > canaryScoredAt && now - canaryScoredAt > CANARY_STALE_MS)
    alarms.push({
      kind: 'CANARY_STALE',
      scoredAt: new Date(canaryScoredAt).toISOString(),
      mainHeadAt: mainHead,
      hours: hoursSince(now, canaryScoredAt),
    })
  return alarms
}
