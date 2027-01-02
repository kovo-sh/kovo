/**
 * The top primitive-obsession clusters of one checkout outside its kernel files (check-adt-primitive-debt.mts scan). Run
 * through pool-op.mts by scripts/bug-hunt-gate.mjs.
 */
import { type PrimitiveDebtCluster, rankClusters, scanRepo } from '../check-adt-primitive-debt.mts'
import { kernelMembership } from '../kernel-manifest-membership.ts'
import { poolOpMain } from './pool-op-main.mts'

export function adtDebtHotspots(root: string, limit: number): PrimitiveDebtCluster[] {
  const isKernel = kernelMembership(root)
  return rankClusters(scanRepo(root).hits.filter(h => !isKernel(h.file))).slice(0, limit)
}

poolOpMain(import.meta.url, adtDebtHotspots)
