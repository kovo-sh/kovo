/** The one size gate of persona session custody: a snapshot is admitted whole or refused whole. */
import { PERSONA_SESSION_SNAPSHOT_BUDGET } from '../../run-safety-budgets.ts'

export type SessionSnapshotPlane = 'persona_bundle' | 'browser_storage' | 'extra_headers'

/**
 * Return `snapshot` unchanged, or throw when its JSON is over `PERSONA_SESSION_SNAPSHOT_BUDGET.maxSerializedBytes`.
 * Callers pass the normalized form: normalizing is idempotent, so a snapshot admitted on write is admitted on read.
 */
export function admitSessionSnapshot<T extends object>(
  plane: SessionSnapshotPlane,
  snapshot: T,
): T {
  const { maxSerializedBytes } = PERSONA_SESSION_SNAPSHOT_BUDGET
  const bytes = Buffer.byteLength(JSON.stringify(snapshot), 'utf8')
  if (bytes <= maxSerializedBytes) return snapshot
  console.warn(
    JSON.stringify({ type: 'custody.snapshot.budget_exceeded', plane, bytes, maxSerializedBytes }),
  )
  throw new Error(
    `Persona session snapshot (${plane}) is ${bytes} bytes; the limit is ${maxSerializedBytes}.`,
  )
}
