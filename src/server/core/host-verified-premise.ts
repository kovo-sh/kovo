import type { HostVerifiedPremise } from '../../shared/brands.ts'

/**
 * C111 W2-Brands: the single writer of a premise's `hostVerified: true` flag. Every host path that settles a role /
 * tenancy / authority / quiescence premise on its own evidence writes the flag through here, so the value-less
 * `HostVerifiedPremise<K>` token (invariant in `K`) has exactly one minter (`HOST_VERIFIED_PREMISE_MINTERS`). The
 * token is the literal `true` at runtime, so every kernel `hostVerified === true` check, receipt digest and serialized
 * snapshot is unchanged; a counterfactual replay (`kernel.replayCounterfactualPremise`) never calls it. A blank kind
 * fails closed. Lives in `core` so every server layer (boundary, discovery, verify) may import it by value.
 */
export function attestHostVerifiedPremise<const K extends string>(
  kind: K,
): true & HostVerifiedPremise<K> {
  if (kind.length === 0) throw new TypeError('host-verified premise kind is blank')
  return true as true & HostVerifiedPremise<K>
}
