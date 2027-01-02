/** The bug-hunt gate's request for its debt hotspots (adt-debt-op.mts), on a pool node when this host has no packages. */
import { createRequire } from 'node:module'
import type { PrimitiveDebtCluster } from '../check-adt-primitive-debt.mts'
import { type PoolOpAnswer, type PoolOpPorts, runPoolOp } from './pool-op.mts'

const require = createRequire(import.meta.url)

const isCluster = (v: unknown): v is PrimitiveDebtCluster => {
  const c = (v ?? {}) as Partial<Record<keyof PrimitiveDebtCluster, unknown>>
  return (
    typeof c.cluster === 'string' && typeof c.count === 'number' && typeof c.byKind === 'object'
  )
}

export const askAdtDebtHotspots = (
  repo: string,
  limit: number,
  ports?: PoolOpPorts,
): PoolOpAnswer<PrimitiveDebtCluster[]> =>
  runPoolOp(
    {
      label: 'adt-debt',
      script: 'scripts/lib/adt-debt-op.mts',
      input: limit,
      repo,
      tree: 'worktree',
      refs: [],
      waitForCapacity: false,
      here: () =>
        (require('./adt-debt-op.mts') as typeof import('./adt-debt-op.mts')).adtDebtHotspots(
          repo,
          limit,
        ),
      decode: v => (Array.isArray(v) && v.every(isCluster) ? v : null),
    },
    ports,
  )
