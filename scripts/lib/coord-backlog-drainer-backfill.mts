/**
 * Spare-capacity backfill gate of the coord-backlog drainer (MAXIMIZE-FLEET-SATURATION a, part 2). In the
 * proof-gt war room the drum lanes (drum-track rows, recall lane 0, p0 rows and approved waves) always plan first;
 * the war room's c60 / qa / infra backfill rows (`warRoomAdmission(...).backfill`) then plan in one last, lower-priority
 * pass only while the fleet has spare capacity:
 *
 *   - the merge train holds <= `maxMergeQueueDepth` tickets ahead of main (it yields the moment the train is deeper);
 *   - live cluster headroom, the mean pool-headroom `effectiveFreeRatio` of the online non-interactive nodes from the
 *     tick's single pool-scheduler probe with every live lease folded in, is above 40%.
 *
 * planWave keeps its own guarantees for the pass: lease-disjoint files, live per-node admission, red main / stalled
 * train blocks. The drainer dispatches direct-to-main slices only (never `--target-branch`), so a backfill row never
 * opens a cutover (the coordinator's Cutover WIP <= 2 is untouched).
 */
import type { ProbedNode } from './coord-backlog-drainer-capacity.mts'
import type { LedgerLease } from './pool-leases.mjs'

const headroom = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  computeHeadroom(node: ProbedNode, inflight?: object): { effectiveFreeRatio: number }
  leaseInflight(leases: readonly LedgerLease[], now: number): Record<string, object>
}

/** MAXIMIZE-FLEET-SATURATION a: backfill only while more than this share of the cluster is free. */
export const BACKFILL_HEADROOM_RATIO = 0.4

/** Mean live `effectiveFreeRatio` over online non-interactive nodes; null when no such node answered the probe. */
export function clusterHeadroomRatio(
  nodes: readonly ProbedNode[],
  leases: readonly LedgerLease[],
  now: number,
): number | null {
  const inflight = headroom.leaseInflight(leases, now)
  const ratios = nodes
    .filter(node => node.online && node.interactive !== true)
    .map(node => headroom.computeHeadroom(node, inflight[node.name]).effectiveFreeRatio)
  return ratios.length ? ratios.reduce((a, b) => a + b, 0) / ratios.length : null
}

export type BackfillGate =
  | { readonly kind: 'admit'; readonly clusterHeadroom: number }
  | {
      readonly kind: 'yield'
      readonly reason: 'merge-queue-depth'
      readonly mergeQueueDepth: number
      readonly maxMergeQueueDepth: number
    }
  | {
      readonly kind: 'yield'
      readonly reason: 'low-headroom'
      readonly clusterHeadroom: number | null
    }

/** Pure gate over one tick's facts: a deeper merge train yields first, then cluster headroom decides. */
export function spareCapacityGate(facts: {
  readonly mergeQueueDepth: number
  readonly maxMergeQueueDepth: number
  readonly clusterHeadroom: number | null
}): BackfillGate {
  const { mergeQueueDepth, maxMergeQueueDepth, clusterHeadroom } = facts
  if (mergeQueueDepth > maxMergeQueueDepth)
    return { kind: 'yield', reason: 'merge-queue-depth', mergeQueueDepth, maxMergeQueueDepth }
  if (clusterHeadroom === null || clusterHeadroom <= BACKFILL_HEADROOM_RATIO)
    return { kind: 'yield', reason: 'low-headroom', clusterHeadroom }
  return { kind: 'admit', clusterHeadroom }
}
