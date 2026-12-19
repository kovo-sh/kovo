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
 * Probes go through a `PoolProbeCache` (`deps.poolProbeCache`, default one per planner). A caller launching several
 * batches at once (kovo-dispatch --dag) passes ONE shared cache so simultaneous batches reuse a fresh or in-flight
 * probe instead of each opening its own SSH probe storm; per-batch planning (mode, eligibility, cooled nodes) stays
 * per planner.
 *
 * post-job-remote-offload dynamically imports run-batch.mjs with a top-level await, so a static import edge from
 * run-batch's graph would deadlock module evaluation: the answer is loaded lazily on the first `state()` call.
 */

import { excludeBrokerNodes, loadPoolConfig } from './pool-registry.mts'
import type { PoolNodeConfig } from './pool-registry.mts'
import { LOCAL_DISABLED, LOCAL_NODE_NAME } from './pool-lease-rehome.mts'

type Env = Record<string, string | undefined>
type PlanNode = Pick<PoolNodeConfig, 'name'> & {
  readonly local?: boolean
  readonly interactive?: boolean
  readonly brokerNode?: boolean
}
type ProbedNode = { readonly name: string }
type PoolState = { readonly nodes: readonly ProbedNode[] }
type Probe = (nodes: readonly PlanNode[]) => Promise<PoolState>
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
}
export type PoolProbeCache = {
  /** A TTL-fresh or in-flight probe covering `needed`, else a new `probe(needed)` (cached on success). */
  read(needed: readonly PlanNode[], probe: Probe, ttlMs: number): Promise<PoolState>
  /** Drop the cached and in-flight probe (a placement or lost node changed the pool). */
  invalidate(): void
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
  sshTimeoutMs?: number,
): Promise<PoolState> {
  const scheduler = (await import(new URL('../pool-scheduler.mjs', import.meta.url).href)) as {
    probePool(o: { nodes: readonly PlanNode[]; sshTimeoutMs?: number }): Promise<PoolState>
  }
  return scheduler.probePool({ nodes, sshTimeoutMs })
}

const covers = (names: ReadonlySet<string>, needed: readonly PlanNode[]): boolean =>
  needed.every(n => names.has(n.name))

/** Probe cache: concurrent readers share one fresh (< ttlMs) or in-flight probe when it covers their nodes. */
export function createPoolProbeCache(now: () => number = Date.now): PoolProbeCache {
  let cache: { at: number; names: ReadonlySet<string>; state: PoolState } | undefined
  let pending: { names: ReadonlySet<string>; promise: Promise<PoolState> } | undefined
  return {
    async read(needed, probe, ttlMs) {
      const hit = cache
      if (hit !== undefined && now() - hit.at < ttlMs && covers(hit.names, needed)) return hit.state
      const inflight = pending
      if (inflight !== undefined && covers(inflight.names, needed)) return inflight.promise
      const entry = { names: new Set(needed.map(n => n.name)), promise: probe(needed) }
      pending = entry
      try {
        const state = await entry.promise
        if (pending === entry) {
          cache = { at: now(), names: new Set(state.nodes.map(n => n.name)), state }
        }
        return state
      } finally {
        if (pending === entry) pending = undefined
      }
    },
    invalidate(): void {
      cache = undefined
      pending = undefined
    },
  }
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
  const registry: PlanNode[] = excludeBrokerNodes(deps.poolNodes ?? loadPoolConfig({ env })) // never a brokerNode
  const remotes = registry.filter(n => !n.local)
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
  const probe: Probe = deps.probePool ?? (nodes => schedulerProbe(nodes, deps.sshTimeoutMs))
  const cooled = new Set<string>() // remote nodes lost mid-batch (infra exit): never placed on again this batch
  const nodesFor = (job: Job, { probing = false } = {}): PlanNode[] => {
    const here = mode === 'remote' ? null : localNode()
    const scope = nodeScope(job, probing)
    const inScope = (ns: PlanNode[]): PlanNode[] => (scope ? ns.filter(n => scope.has(n.name)) : ns)
    if (mode === 'local' || !plan.remoteEligible(job)) return inScope(here ? [here] : [])
    return inScope((here ? [here, ...remotes] : remotes).filter(n => !cooled.has(n.name)))
  }
  const probes = deps.poolProbeCache ?? createPoolProbeCache()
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
    async state(pendingJobs: readonly Job[]): Promise<PoolState> {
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
      return state.nodes.filter(n => allowed.has(n.name))
    },
    coolDown(name: string): void {
      cooled.add(name)
    },
  }
}
