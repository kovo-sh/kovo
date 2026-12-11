/**
 * Role-premise id-shape primitive (layer `verify`): the kernel's lattice-subject id shape, shared by live dynamic
 * role-premise derivation. Purely structural: no vocabulary, no caps of its own.
 */

/** Concrete id-shaped value: digit-bearing, not a `v1` / `v2.1` version tag (the kernel's lattice-subject shape, no vocabulary). */
export function isConcreteIdValue(v: string): boolean {
  return /\d/.test(v) && !/^v\d+(?:\.\d+)*$/i.test(v)
}
