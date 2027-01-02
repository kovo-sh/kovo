/**
 * What of a frozen sibling's state no fork starts with (`layer: runtime`), read from its mounts and its rootfs alone: a
 * tmpfs is never copied, and a sibling with nothing on its disk holds all of its state in memory. A session store of
 * either kind has no sessions in a fork, so the attestation of the target names it (`core/ports/target-forkability.ts`).
 */
import type { VolatileSibling } from '../../core/ports/target-forkability.ts'
import type { VolumeContents } from './lab-fork-opaque-volumes.ts'

export type SiblingVolatility =
  | { readonly kind: 'on_disk' }
  | ({ readonly kind: 'volatile' } & Omit<VolatileSibling, 'name'>)

export function volatilityOf(sibling: {
  /** Where its tmpfs mounts are. */
  readonly tmpfs: readonly string[]
  readonly rootfsChanged: boolean
  /** What each mount it may write held at the freeze. */
  readonly writable: readonly VolumeContents[]
}): SiblingVolatility {
  const { tmpfs, rootfsChanged, writable } = sibling
  const disk = rootfsChanged || writable.includes('holds_entries') ? 'holds_state' : 'empty'
  return tmpfs.length === 0 && disk === 'holds_state'
    ? { kind: 'on_disk' }
    : { kind: 'volatile', tmpfs, disk }
}

export const volatileSiblingsOf = (
  siblings: readonly {
    readonly live: { readonly name: string }
    readonly volatility: SiblingVolatility
  }[],
): readonly VolatileSibling[] =>
  siblings.flatMap(({ live: { name }, volatility }) =>
    volatility.kind === 'volatile'
      ? [{ name, tmpfs: volatility.tmpfs, disk: volatility.disk }]
      : [],
  )
