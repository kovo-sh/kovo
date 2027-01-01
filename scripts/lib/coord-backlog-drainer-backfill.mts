/**
 * Spare-capacity backfill gate of the coord-backlog drainer (MAXIMIZE-FLEET-SATURATION a, part 2). In the
 * proof-gt war room the drum lanes (drum-track rows, recall lane 0, p0 rows and approved waves) always plan first;
 * the war room's other p1 rows (`warRoomAdmission(...).backfill`) then plan in one last, lower-priority pass only while
 * live cluster headroom is above 40%: the mean pool-headroom `effectiveFreeRatio` of the online non-interactive nodes
 * from the tick's single pool-scheduler probe, with every live lease and every starting (unleased) wave folded in.
 *
 * planWave keeps its own guarantees for the pass: lease-disjoint files, live per-node admission, red main / stalled
 * train blocks. The drainer dispatches direct-to-main slices only (never `--target-branch`), so a backfill row never
 * opens a cutover (the coordinator's Cutover WIP <= 2 is untouched).
 */
import type { ProbedNode } from './coord-backlog-drainer-capacity.mts'

const headroom = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  computeHeadroom(node: ProbedNode, inflight?: object): { effectiveFreeRatio: number }
}

/** MAXIMIZE-FLEET-SATURATION a: backfill only while more than this share of the cluster is free. */
export const BACKFILL_HEADROOM_RATIO = 0.4

/**
 * Mean live `effectiveFreeRatio` over online non-interactive nodes; null when no such node answered the probe.
 * `inflight` is `liveInflight` (capacity module): live leases plus the starting waves this drainer already dispatched,
 * so a wave a higher lane started earlier in the same tick (not leased yet) counts against the backfill headroom.
 */
export function clusterHeadroomRatio(
  nodes: readonly ProbedNode[],
  inflight: Readonly<Record<string, object>>,
): number | null {
  const ratios = nodes
    .filter(node => node.online && node.interactive !== true)
    .map(node => headroom.computeHeadroom(node, inflight[node.name]).effectiveFreeRatio)
  return ratios.length ? ratios.reduce((a, b) => a + b, 0) / ratios.length : null
}

export type BackfillGate =
  | { readonly kind: 'admit'; readonly clusterHeadroom: number }
  | {
      readonly kind: 'yield'
      readonly reason: 'low-headroom'
      readonly clusterHeadroom: number | null
    }

export function spareCapacityGate(clusterHeadroom: number | null): BackfillGate {
  if (clusterHeadroom === null || clusterHeadroom <= BACKFILL_HEADROOM_RATIO)
    return { kind: 'yield', reason: 'low-headroom', clusterHeadroom }
  return { kind: 'admit', clusterHeadroom }
}
