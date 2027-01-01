/** The capsule a case file is built from, with the suspected grants other attempts of its lead recorded beside it. */
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'

/** `snapshot` holding each of `grants`: one another attempt recorded rides as a run-wide exchange. */
export function besideGrants(
  snapshot: KernelInputSnapshotV1,
  grants: readonly KisFact[],
): KernelInputSnapshotV1 {
  const held = new Set(snapshot.facts.map(f => f.exchangeId))
  const added = grants.filter(f => !held.has(f.exchangeId))
  if (added.length === 0) return snapshot
  const { claims, facts } = snapshot
  const priorRunGrants = [...(claims.priorRunGrants ?? []), ...added.map(f => f.exchangeId)]
  return { ...snapshot, facts: [...facts, ...added], claims: { ...claims, priorRunGrants } }
}
