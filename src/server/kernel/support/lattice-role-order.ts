/**
 * Gen10-W2 (R3-05): behavioral role order of one principal against the holders of another role, read ONLY off the
 * observed capability lattice (`capability-lattice.ts`: served-vs-denied cells over ONF-identical operations inside one
 * tenant). No role label is ever read here, so a role order is never invented from a name.
 *
 *   - `refuted`: positive wire evidence the actor is NOT below the role: some holder sits below the actor
 *     (`reverse_dominance`), or the actor was served an operation some holder was denied (`counter_cell`; with a
 *     dominance edge elsewhere this is the incomparable / symmetric case). Refutation always wins over dominance.
 *   - `dominated`: the actor is strictly dominated by >= 1 holder and nothing refutes it.
 *   - `silent`: no holder, or no dominance cell either way: the lattice cannot order the pair.
 *   - `unobserved`: the tenant lattice overflowed a physical ceiling (its empty edge set would silence the veto).
 *
 * Callers fail closed on `refuted` and `unobserved`; only `dominated` is a behavioral `below` witness.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import {
  assessCapabilityCounter,
  assessCapabilityDominance,
  unobservedCapabilityLattice,
  type CapabilityLattice,
  type CapabilityLatticeOverflow,
} from './capability-lattice.ts'

export type LatticeRoleOrder =
  | { readonly kind: 'dominated'; readonly superior: string }
  | {
      readonly kind: 'refuted'
      readonly reason: 'reverse_dominance' | 'counter_cell'
      readonly holder: string
    }
  | { readonly kind: 'silent' }
  | { readonly kind: 'unobserved'; readonly reason: CapabilityLatticeOverflow }

const SILENT: LatticeRoleOrder = Object.freeze({ kind: 'silent' })

/** The behavioral order of principal `actor` against the role whose principals are `holders` inside `tenant`. */
export function latticeRoleOrder(
  lattice: CapabilityLattice,
  tenant: string,
  actor: string,
  holders: readonly string[],
): LatticeRoleOrder {
  const others = [...new Set(holders)].filter(h => h !== actor)
  if (!actor || others.length === 0) return SILENT
  const gap = unobservedCapabilityLattice(lattice, tenant)
  if (gap !== null) return Object.freeze({ kind: 'unobserved', reason: gap })
  for (const holder of others) {
    if (assessCapabilityDominance(lattice, tenant, holder, actor))
      return Object.freeze({ kind: 'refuted', reason: 'reverse_dominance', holder })
    if (assessCapabilityCounter(lattice, tenant, actor, holder))
      return Object.freeze({ kind: 'refuted', reason: 'counter_cell', holder })
  }
  const superior = others.find(h => assessCapabilityDominance(lattice, tenant, actor, h))
  return superior === undefined ? SILENT : Object.freeze({ kind: 'dominated', superior })
}
