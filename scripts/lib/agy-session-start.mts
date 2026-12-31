/**
 * agy-session-start: the job-start half of agy placement (agy-node-registry plans at dispatch time, this runs at job
 * start). The plan reads agy-nodes.json, a cache up to KOVO_AGY_REGISTRY_STALE_MS old, so it can name a node that has
 * since gone down (power-cut G3). Before a session pin is written, every remote candidate is LIVE-probed (pool-scheduler
 * probePool + computeHeadroom):
 *
 *  - Any candidate offline -> AGY_NODE_OFFLINE, plus an immediate registry refresh (agy-node-registry-auto-refresh
 *    `refreshOfflineAgyNodes`: no staleness wait, no cooldown), so the next placement plans from the live pool.
 *  - Unpinned: the pin goes to the first node in machine order (pool-placement-tier) with room for a job (the scheduler's
 *    standard admission floor), then to the best live-headroom node, among the LIVE spend-tied candidates (rankAgyNodesBySpend
 *    order is never widened past its leaders). None live -> `nodes-offline` (kovo-dispatch: infra exit 75, which
 *    agy-node-lost-retry re-places once against the refreshed registry).
 *  - Pinned to an offline node: fails at once with AGY_PINNED_NODE_UNAVAILABLE (never moved silently, never a wait).
 *  - Local placements need no probe.
 */
import {
  AGY_MOVE_SESSION_FLAG,
  AGY_PINNED_NODE_UNAVAILABLE,
  LOCAL_NODE,
  agyPlacementOf,
  defaultAgyAccount,
  openAgyNodeStore,
} from './agy-node-registry.mts'
import type { AgyCandidate, AgyNodeStore } from './agy-node-registry.mts'
import { refreshOfflineAgyNodes } from './agy-node-registry-auto-refresh.mts'
import { STANDARD_ADMISSION_RATIO } from './pool-headroom-limits.mts'
import { byPlacementTier } from './pool-placement-tier.mts'
import type { TieredNode } from './pool-placement-tier.mts'

type Env = Record<string, string | undefined>

/** Error code: every live-probed remote candidate of an unpinned agy job is offline. */
export const AGY_NODES_OFFLINE = 'AGY_NODES_OFFLINE'
/** Log event: a live probe at job start found placed agy nodes offline. */
export const AGY_NODE_OFFLINE = 'AGY_NODE_OFFLINE'

/** Live headroom per node name (higher = more free); offline / unprobed nodes read -1. */
export type HeadroomProbe = (nodes: readonly string[]) => Promise<ReadonlyMap<string, number>>

/** HeadroomProbe over pool-scheduler's probePool + computeHeadroom (injected: this module stays typed). */
export function poolHeadroomProbe<N extends { name: string }>(o: {
  poolNodes: () => readonly N[]
  probePool: (nodes: N[]) => Promise<{ nodes: Array<Record<string, unknown> & { name: string }> }>
  computeHeadroom: (node: Record<string, unknown>) => { freeCpuRatio: number; freeRamRatio: number }
}): HeadroomProbe {
  return async names => {
    const state = await o.probePool(o.poolNodes().filter(n => names.includes(n.name)))
    const ratio = (n: Record<string, unknown>) => {
      const h = o.computeHeadroom(n)
      return Math.min(h.freeCpuRatio, h.freeRamRatio)
    }
    return new Map(state.nodes.map(n => [n.name, n.online === false ? -1 : ratio(n)]))
  }
}

/** Every live-probed candidate of an unpinned agy job is offline: an infra failure (startAgyBatch `nodes-offline`). */
export class AgyNodesOfflineError extends Error {}

type PoolEntry = TieredNode & { readonly name: string }
type StartOpts = {
  store: AgyNodeStore
  headroom: HeadroomProbe
  /** Immediate agy registry refresh once a live probe finds placed nodes offline (never throws). */
  refreshOffline: (nodes: readonly string[]) => Promise<unknown>
  say: (line: string) => void
  /** The pool registry: its machine order ranks a new session's candidates. */
  registry: () => readonly PoolEntry[]
  now?: () => Date
}

/** Job start: live-probe the candidates, pick the node (pin, else machine order, then best live headroom) and record the pin. */
export async function startAgySession(
  job: { stream: string; placement?: unknown },
  o: StartOpts,
): Promise<string> {
  const p = agyPlacementOf(job)
  if (!p) throw new Error(`agy-node-registry: ${job.stream} has no agy placement`)
  const pinnedAt = (o.now?.() ?? new Date()).toISOString()
  if (p.kind === 'local') {
    if (!p.pinned) {
      const account =
        o.store.nodes().find(n => n.node === LOCAL_NODE)?.account ?? defaultAgyAccount(LOCAL_NODE)
      o.store.writePin(
        { key: p.key, node: LOCAL_NODE, account, pinnedAt },
        { replace: Boolean(p.movedFrom) },
      )
    }
    return LOCAL_NODE
  }
  const room = await o.headroom(p.candidates.map(c => c.node)) // live probe: never pin from the cached registry
  const score = (c: AgyCandidate) => room.get(c.node) ?? -1
  const offline = p.candidates.filter(c => score(c) < 0).map(c => c.node)
  if (offline.length > 0) {
    o.say(
      `[kovo-dispatch] ${AGY_NODE_OFFLINE} job=${job.stream} nodes=${offline.join(',')} pinned=${p.pinned} refresh=immediate`,
    )
    await o.refreshOffline(offline)
  }
  const live = p.candidates.filter(c => score(c) >= 0)
  if (p.pinned && live.length === 0) {
    const pin = p.candidates[0]
    throw new Error(
      `${AGY_PINNED_NODE_UNAVAILABLE}: ${p.key}: agy session pinned to node=${pin.node} is offline (live probe); ` +
        `bring ${pin.node} back, or pass ${AGY_MOVE_SESSION_FLAG} to re-place it`,
    )
  }
  if (live.length === 0)
    throw new AgyNodesOfflineError(
      `${AGY_NODES_OFFLINE}: ${p.key}: every placed agy node is offline (${offline.join(',')}); registry refreshed`,
    )
  if (p.candidates.length > 1 && !p.pinned) {
    o.say(
      `[kovo-dispatch] AGY_HEADROOM_TIEBREAK job=${job.stream} ${p.candidates.map(c => `${c.node}=${score(c)}`).join(' ')}`,
    )
  }
  if (p.pinned) return live[0].node
  const entries = new Map(o.registry().map(n => [n.name, n]))
  // A node without room for a job has no place in the machine order: it ranks after the others, by headroom alone.
  const order = (c: AgyCandidate): TieredNode =>
    score(c) >= STANDARD_ADMISSION_RATIO ? (entries.get(c.node) ?? {}) : {}
  const pick = [...live].sort(
    (a, b) =>
      byPlacementTier(order(a), order(b)) ||
      score(b) - score(a) ||
      a.node.localeCompare(b.node),
  )[0]
  const want = { key: p.key, node: pick.node, account: pick.account, pinnedAt }
  const got = o.store.writePin(want, { replace: Boolean(p.movedFrom) })
  if (got.node !== want.node) {
    throw new Error(
      `${AGY_PINNED_NODE_UNAVAILABLE}: ${p.key}: pinned concurrently to node=${got.node}, not ${want.node}`,
    )
  }
  o.say(`[kovo-dispatch] AGY_SESSION_PIN job=${job.stream} node=${got.node} account=${got.account}`)
  return got.node
}

/**
 * executePlan hook: start every agy job's session (pins), and for a remote agy job (always its own batch, see
 * dispatch-agy splitLocalCliPlan) restrict run-batch to exactly its node. Returns the batch's poolNodes.
 */
export async function prepareAgyBatch<N extends PoolEntry>(
  jobs: readonly { stream: string; placement?: unknown }[],
  o: Omit<StartOpts, 'registry'> & { poolNodes: N[] | undefined; registry: () => N[] },
): Promise<N[] | undefined> {
  let remote: string | null = null
  for (const j of jobs.filter(j => agyPlacementOf(j))) {
    const node = await startAgySession(j, o)
    if (agyPlacementOf(j)?.kind === 'remote') remote = node
  }
  if (remote === null) return o.poolNodes
  if (jobs.length !== 1)
    throw new Error('agy-node-registry: a remote agy job must run as its own batch')
  return (o.poolNodes ?? o.registry()).filter(n => n.name === remote) // [] -> run-batch POOL_UNAVAILABLE (fail closed)
}

/** startAgyBatch outcome: `nodes-offline` is an infra failure (kovo-dispatch exit 75, re-placed once). */
export type AgyBatchStart<N> =
  | Readonly<{ ok: true; poolNodes: N[] | undefined }>
  | Readonly<{ ok: false; kind: 'nodes-offline' | 'failed'; error: string }>

/**
 * kovo-dispatch executePlan job start: prepareAgyBatch over the file store with a pool-scheduler headroom probe and
 * the offline-triggered registry refresh. A pin conflict / unreadable store / offline placement is reported
 * (AGY_SESSION_START_FAILED) and returned, never thrown into the batch.
 */
export async function startAgyBatch<N extends PoolEntry>(
  jobs: readonly { stream: string; placement?: unknown }[],
  o: {
    env: Env
    say: (line: string) => void
    poolNodes: N[] | undefined
    registry: () => N[]
    probePool: Parameters<typeof poolHeadroomProbe<N>>[0]['probePool']
    computeHeadroom: Parameters<typeof poolHeadroomProbe<N>>[0]['computeHeadroom']
  },
): Promise<AgyBatchStart<N>> {
  try {
    const headroom = poolHeadroomProbe({
      poolNodes: o.registry,
      probePool: o.probePool,
      computeHeadroom: o.computeHeadroom,
    })
    const store = openAgyNodeStore({ env: o.env })
    const refreshOffline = (nodes: readonly string[]) =>
      refreshOfflineAgyNodes({ env: o.env, nodes, say: o.say })
    const poolNodes = await prepareAgyBatch(jobs, { ...o, store, headroom, refreshOffline })
    return { ok: true, poolNodes }
  } catch (err) {
    const error = (err as Error)?.message ?? String(err)
    o.say(`[kovo-dispatch] AGY_SESSION_START_FAILED ${error}`)
    return {
      ok: false,
      kind: err instanceof AgyNodesOfflineError ? 'nodes-offline' : 'failed',
      error,
    }
  }
}
