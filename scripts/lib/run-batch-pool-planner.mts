/**
 * run-batch-pool-planner: which pool nodes each run-batch job may use, plus a TTL-cached probe of their union.
 *
 * `local` is offered only when the registry in effect lists it. A registry that parks `local` (`disabled: true`;
 * post-job-remote-offload `isLocalNodeDisabled`, the one owner of that answer) is never second-guessed: no implicit
 * `local` node is synthesized, `--pool auto` jobs see only remotes, a local-only job is refused as LOCAL_DISABLED,
 * and REMOTE_FALLBACK_LOCAL is refused (run-batch). `--pool local` is the explicit operator override: it always
 * offers `local`. An injected registry (kovo-dispatch's restricted retry steps) that omits `local` consults the
 * registry in effect through `isLocalNodeDisabled`.
 *
 * Probes go through a `PoolProbeCache` (shared-pool-probe.mts; `deps.poolProbeCache`, default one per planner). A
 * caller running several batches at once (kovo-dispatch --dag) passes ONE cache, so all their waiting jobs share one
 * look at each node; per-batch planning (mode, eligibility, cooled nodes) stays per planner.
 *
 * A batch whose nodes carry a `spendRank` holds one new Gemini session (agy-session-start): its job waits for all of
 * them, and `take` ties it to the one it got. The rank goes onto the job's view, never into the shared probes.
 *
 * post-job-remote-offload dynamically imports run-batch.mjs with a top-level await, so a static import edge from
 * run-batch's graph would deadlock module evaluation: the answer is loaded lazily on the first `state()` call.
 */

import { excludeBrokerNodes, loadPoolConfig } from './pool-registry.mts'
import { LOCAL_DISABLED, LOCAL_NODE_NAME } from './pool-lease-rehome.mts'
import { createPoolProbeCache } from './shared-pool-probe.mts'
import type {
  PlanNode,
  PoolProbeCache,
  PoolState,
  Probe,
  ProbedNode,
  SharedPoolState,
} from './shared-pool-probe.mts'

type Env = Record<string, string | undefined>
type Job = object

export type PoolPlannerDeps = {
  readonly poolNodes?: readonly PlanNode[]
  readonly probePool?: Probe
  readonly sshTimeoutMs?: number
  readonly env?: Env
  /** Whether the registry parks `local` (default: post-job-remote-offload `isLocalNodeDisabled`). */
  readonly localDisabled?: (env: Env) => Promise<boolean>
  /** Probe cache shared across concurrent batches (default: a private one per planner). */
  readonly poolProbeCache?: PoolProbeCache
  /** Told the node a job got, before its worker starts (agy session pin); a throw ends the job unstarted. */
  readonly onNodeTaken?: ((node: string) => void) | null
}
export type PoolPlan = {
  readonly remoteEligible: (job: Job) => boolean
  readonly pollMs: number
  readonly probeTtlMs: number
}

async function registryLocalDisabled(env: Env): Promise<boolean> {
  const { isLocalNodeDisabled } = await import('./post-job-remote-offload.mts')
  return isLocalNodeDisabled(undefined, env)
}

async function schedulerProbe(
  nodes: readonly PlanNode[],
  onNode: (state: ProbedNode) => void,
  sshTimeoutMs?: number,
): Promise<PoolState> {
  const scheduler = (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as {
    probePool(o: {
      nodes: readonly PlanNode[]
      onNode: (state: ProbedNode) => void
      sshTimeoutMs?: number
    }): Promise<PoolState>
  }
  return scheduler.probePool({ nodes, onNode, sshTimeoutMs })
}

/** A job's node scope (`nodes`; while probing, plus its pending spill's nodes: codex-headroom-spill), else null. */
function nodeScope(job: Job, probing: boolean): ReadonlySet<string> | null {
  const { nodes, spill } = job as {
    nodes?: readonly string[]
    spill?: { nodes: readonly string[] }
  }
  if (!nodes) return null
  return new Set([...nodes, ...(probing && spill ? spill.nodes : [])])
}

/** Jobs that are not `plan.remoteEligible` only ever see `local`; a job's `nodes` scope narrows its view. */
export function createPoolPlanner(mode: string, deps: PoolPlannerDeps, plan: PoolPlan) {
  const env = deps.env ?? process.env
  const registry: PlanNode[] = excludeBrokerNodes<PlanNode>(
    deps.poolNodes ?? loadPoolConfig({ env }),
  ) // never a brokerNode
  const spendRanks = new Map(
    registry.flatMap(n => (n.spendRank === undefined ? [] : [[n.name, n.spendRank] as const])),
  )
  const remotes = registry.filter(n => !n.local).map(({ spendRank: _batchOnly, ...n }) => n)
  const listed = registry.find(n => n.local)
  const implicit: PlanNode = { name: LOCAL_NODE_NAME, local: true, interactive: true }
  /** undefined until resolved; then the offered local node or null (parked by the registry). */
  let local: PlanNode | null | undefined =
    listed ?? (mode === 'local' ? implicit : mode === 'remote' ? null : undefined)
  const resolveLocal = async (): Promise<void> => {
    if (local !== undefined) return
    const disabled = await (deps.localDisabled ?? registryLocalDisabled)(env)
    local ??= disabled ? null : implicit
  }
  const localNode = (): PlanNode | null => {
    if (local === undefined)
      throw new Error('run-batch pool planner: local gate read before state() resolved it')
    return local
  }
  const probe: Probe =
    deps.probePool ?? ((nodes, onNode) => schedulerProbe(nodes, onNode, deps.sshTimeoutMs))
  const cooled = new Set<string>() // remote nodes lost mid-batch (infra exit) or passed over by `take`: out for this batch
  const nodesFor = (job: Job, { probing = false } = {}): PlanNode[] => {
    const here = mode === 'remote' ? null : localNode()
    const scope = nodeScope(job, probing)
    const inScope = (ns: PlanNode[]): PlanNode[] => (scope ? ns.filter(n => scope.has(n.name)) : ns)
    if (mode === 'local' || !plan.remoteEligible(job)) return inScope(here ? [here] : [])
    return inScope((here ? [here, ...remotes] : remotes).filter(n => !cooled.has(n.name)))
  }
  const probes = (deps.poolProbeCache ?? createPoolProbeCache()).reader(env)
  return {
    /** The offered `local` node, or null when the registry parks it (only after `state()`). */
    localNode,
    /** True when `local` is parked: no fallback, floor, or local-only placement may land on it. */
    localDisabled: (): boolean => localNode() === null,
    /** LOCAL_DISABLED when the job may only run on a parked `local`, else null. */
    refusal: (job: Job): typeof LOCAL_DISABLED | null =>
      mode !== 'remote' && !plan.remoteEligible(job) && localNode() === null
        ? LOCAL_DISABLED
        : null,
    pollMs: plan.pollMs,
    invalidate(): void {
      probes.invalidate()
    },
    async state(pendingJobs: readonly Job[]): Promise<SharedPoolState> {
      await resolveLocal()
      const needed = pendingJobs.flatMap(j => nodesFor(j, { probing: true }))
      return probes.read(
        [...new Map(needed.map(n => [n.name, n])).values()],
        probe,
        plan.probeTtlMs,
      )
    },
    view<N extends ProbedNode>(state: { readonly nodes: readonly N[] }, job: Job): N[] {
      const allowed = new Set(nodesFor(job).map(n => n.name))
      return state.nodes
        .filter(n => allowed.has(n.name))
        .map(n => (spendRanks.has(n.name) ? { ...n, spendRank: spendRanks.get(n.name) } : n))
    },
    /** A job got node `name`: a ranked batch's session now lives there, so its other nodes are out for good. */
    take(name: string): void {
      deps.onNodeTaken?.(name)
      for (const other of spendRanks.keys()) if (other !== name) cooled.add(other)
    },
    coolDown(name: string): void {
      cooled.add(name)
    },
  }
}
