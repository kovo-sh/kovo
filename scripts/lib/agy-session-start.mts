/**
 * agy-session-start: the job-start half of agy placement (agy-node-registry plans at dispatch time, this runs at job
 * start). The plan reads agy-nodes.json, a cache up to KOVO_AGY_REGISTRY_STALE_MS old, so it can name a node that has
 * since gone down (power-cut G3). Before the job waits for a node, every remote candidate is LIVE-probed (pool-scheduler
 * probePool + computeHeadroom):
 *
 *  - Any candidate offline -> AGY_NODE_OFFLINE, plus an immediate registry refresh (agy-node-registry-auto-refresh
 *    `refreshOfflineAgyNodes`: no staleness wait, no cooldown), so the next placement plans from the live pool.
 *  - Unpinned: no node is chosen here. The job's batch gets every candidate with its spend rank, and run-batch waits
 *    for all of them: the first with room takes the job, in machine order, then spend order (pool-placement-tier). Only
 *    then, before the worker starts, `take` writes the pin; a job that gives up while it waits leaves none. All offline
 *    at job start -> `nodes-offline` (kovo-dispatch: infra exit 75, which agy-node-lost-retry re-places once against the
 *    refreshed registry).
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
import { byPlacementOrder } from './pool-placement-tier.mts'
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

type PoolEntry = TieredNode & { readonly name: string; readonly interactive?: boolean }
type StartOpts<N extends PoolEntry> = {
  store: AgyNodeStore
  headroom: HeadroomProbe
  /** Immediate agy registry refresh once a live probe finds placed nodes offline (never throws). */
  refreshOffline: (nodes: readonly string[]) => Promise<unknown>
  say: (line: string) => void
  /** The pool registry: the candidates' entries and their machine order. */
  registry: () => readonly N[]
  now?: () => Date
}

/** A started agy session. Remote: the nodes its batch may use, and `take`, called with the one that got the job. */
export type AgySession<N> =
  | Readonly<{ kind: 'local' }>
  | Readonly<{ kind: 'remote'; nodes: N[]; take: (node: string) => void }>

/** The candidates' pool entries with their spend rank; a desktop ranks after the headless nodes, as for any job. */
function candidateEntries<N extends PoolEntry>(
  registry: readonly N[],
  candidates: readonly AgyCandidate[],
): N[] {
  return registry.flatMap(n => {
    const c = candidates.find(x => x.node === n.name)
    return c ? [{ ...n, spendRank: c.spendRank + (n.interactive ? candidates.length : 0) }] : []
  })
}

/** Job start: pin a local session; live-probe a remote one's candidates and hand them over (the pin waits for `take`). */
export async function startAgySession<N extends PoolEntry>(
  job: { stream: string; placement?: unknown },
  o: StartOpts<N>,
): Promise<AgySession<N>> {
  const p = agyPlacementOf(job)
  if (!p) throw new Error(`agy-node-registry: ${job.stream} has no agy placement`)
  const pinnedAt = () => (o.now?.() ?? new Date()).toISOString()
  const replace = Boolean(p.movedFrom)
  if (p.kind === 'local') {
    if (!p.pinned) {
      const account =
        o.store.nodes().find(n => n.node === LOCAL_NODE)?.account ?? defaultAgyAccount(LOCAL_NODE)
      o.store.writePin({ key: p.key, node: LOCAL_NODE, account, pinnedAt: pinnedAt() }, { replace })
    }
    return { kind: 'local' }
  }
  const room = await o.headroom(p.candidates.map(c => c.node)) // live probe: never trust the cached registry
  const score = (c: AgyCandidate) => room.get(c.node) ?? -1
  const offline = p.candidates.filter(c => score(c) < 0).map(c => c.node)
  if (offline.length > 0) {
    o.say(
      `[kovo-dispatch] ${AGY_NODE_OFFLINE} job=${job.stream} nodes=${offline.join(',')} pinned=${p.pinned} refresh=immediate`,
    )
    await o.refreshOffline(offline)
  }
  const allOffline = offline.length === p.candidates.length
  if (p.pinned && allOffline) {
    const pin = p.candidates[0]
    throw new Error(
      `${AGY_PINNED_NODE_UNAVAILABLE}: ${p.key}: agy session pinned to node=${pin.node} is offline (live probe); ` +
        `bring ${pin.node} back, or pass ${AGY_MOVE_SESSION_FLAG} to re-place it`,
    )
  }
  if (allOffline)
    throw new AgyNodesOfflineError(
      `${AGY_NODES_OFFLINE}: ${p.key}: every placed agy node is offline (${offline.join(',')}); registry refreshed`,
    )
  const nodes = candidateEntries(o.registry(), p.candidates)
  if (p.pinned) return { kind: 'remote', nodes, take: () => {} } // its pin is on disk
  const free = p.candidates.map(c => `${c.node}=${score(c) < 0 ? 'offline' : score(c)}`).join(' ')
  o.say(`[kovo-dispatch] AGY_SESSION_CANDIDATES job=${job.stream} ${free}`)
  const take = (node: string) => {
    const pick = p.candidates.find(c => c.node === node)
    const entry = nodes.find(n => n.name === node)
    if (!pick || !entry)
      throw new Error(`agy-node-registry: ${p.key}: node=${node} is no candidate of this session`)
    const want = { key: p.key, node, account: pick.account, pinnedAt: pinnedAt() }
    const got = o.store.writePin(want, { replace })
    if (got.node !== node)
      throw new Error(
        `${AGY_PINNED_NODE_UNAVAILABLE}: ${p.key}: pinned concurrently to node=${got.node}, not ${node}`,
      )
    const before = nodes.filter(n => byPlacementOrder(n, entry) < 0).map(n => n.name)
    const why = before.length
      ? `no room on ${before.join(',')}`
      : 'first in machine and spend order'
    o.say(
      `[kovo-dispatch] AGY_SESSION_PIN job=${job.stream} node=${node} account=${got.account} reason=${JSON.stringify(why)}`,
    )
  }
  return { kind: 'remote', nodes, take }
}

type AgyBatchNodes<N> = Readonly<{
  poolNodes: N[] | undefined
  /** run-batch `onNodeTaken`: pins a remote session to the node that got it (null: no remote agy job). */
  onNodeTaken: ((node: string) => void) | null
}>

/**
 * executePlan hook: start every agy job's session. A remote agy job (always its own batch, see dispatch-agy
 * splitLocalCliPlan) restricts run-batch to its candidates.
 */
export async function prepareAgyBatch<N extends PoolEntry>(
  jobs: readonly { stream: string; placement?: unknown }[],
  o: StartOpts<N> & { poolNodes: N[] | undefined },
): Promise<AgyBatchNodes<N>> {
  let batch: AgyBatchNodes<N> = { poolNodes: o.poolNodes, onNodeTaken: null }
  for (const j of jobs.filter(j => agyPlacementOf(j))) {
    const s = await startAgySession(j, o)
    if (s.kind === 'local') continue
    if (jobs.length !== 1)
      throw new Error('agy-node-registry: a remote agy job must run as its own batch')
    batch = { poolNodes: s.nodes, onNodeTaken: s.take } // no nodes -> run-batch POOL_UNAVAILABLE (fail closed)
  }
  return batch
}

/** startAgyBatch outcome: `nodes-offline` is an infra failure (kovo-dispatch exit 75, re-placed once). */
export type AgyBatchStart<N> =
  | (Readonly<{ ok: true }> & AgyBatchNodes<N>)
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
    const batch = await prepareAgyBatch(jobs, { ...o, store, headroom, refreshOffline })
    return { ok: true, ...batch }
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
