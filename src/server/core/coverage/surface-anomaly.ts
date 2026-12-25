/**
 * Where a run's recorded surface disagrees with itself. Diagnostics over raw facts, in recorded order: never a verdict,
 * a rank or a gate. Differences between answers of one operation belong to the route ledger's status splits, not here.
 */
import type { CanonicalOrigin } from '../ports/floor-and-load.ts'
import type { ScopedOperationKey } from './operation-identity.ts'
import type {
  ObservedMountFact,
  RunSurfaceSnapshot,
  SurfaceAnswer,
  SurfaceDiscoverySource,
  SurfaceOperationRecord,
} from './surface-ledger-types.ts'

export type SurfaceAnomaly =
  /** Something named the operation and no recorded request reached it. */
  | {
      readonly kind: 'discovered_unsent'
      readonly key: ScopedOperationKey
      readonly sources: readonly SurfaceDiscoverySource[]
    }
  /** The wire answered an operation nothing named under this key (a literal may still fall under a `:id` route). */
  | {
      readonly kind: 'sent_undiscovered'
      readonly key: ScopedOperationKey
      readonly answers: readonly SurfaceAnswer[]
    }
  /** A named operation only ever answered `404`: a wrong mount, a missing object or a hidden denial. */
  | {
      readonly kind: 'discovered_only_404'
      readonly key: ScopedOperationKey
      readonly sources: readonly SurfaceDiscoverySource[]
      readonly answers: readonly SurfaceAnswer[]
      /** Every mount fact of the operation's origin, for the reader to compare. */
      readonly mounts: readonly ObservedMountFact[]
    }
  /** Specs served by one origin declare different base paths. */
  | {
      readonly kind: 'served_mount_conflict'
      readonly origin: CanonicalOrigin
      readonly paths: readonly string[]
    }

function operationAnomalyOf(
  { identity: { key, origin }, sources, answers }: SurfaceOperationRecord,
  mounts: readonly ObservedMountFact[],
): SurfaceAnomaly | null {
  if (answers.length === 0) return { kind: 'discovered_unsent', key, sources }
  if (sources.length === 0) return { kind: 'sent_undiscovered', key, answers }
  if (answers.some(a => a.status !== 404)) return null
  return {
    kind: 'discovered_only_404',
    key,
    sources,
    answers,
    mounts: mounts.filter(m => m.origin === origin),
  }
}

const withoutTrailingSlash = (path: string): string =>
  path.length > 1 && path.endsWith('/') ? path.slice(0, -1) : path

export function surfaceAnomaliesOf(snapshot: RunSurfaceSnapshot): SurfaceAnomaly[] {
  const { operations, mounts } = snapshot
  const served = new Map<CanonicalOrigin, Set<string>>()
  for (const { kind, origin, path } of mounts) {
    if (kind !== 'served_spec') continue
    const paths = served.get(origin) ?? new Set()
    served.set(origin, paths.add(withoutTrailingSlash(path)))
  }
  return [
    ...operations.flatMap(o => operationAnomalyOf(o, mounts) ?? []),
    ...[...served].flatMap(([origin, paths]): SurfaceAnomaly[] =>
      paths.size > 1 ? [{ kind: 'served_mount_conflict', origin, paths: [...paths] }] : [],
    ),
  ]
}
