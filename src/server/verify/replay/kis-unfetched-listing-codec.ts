/**
 * KIS codec of the one refuter the host left unsent by its own choice (`layer: verify/replay`, pure): the prober's read of
 * the probe's parent collection, skipped because that path names the owner's scope. The policy review is told, so that it
 * never takes the missing listing for one that showed nothing. Decoding is fail closed: another reason, an unknown member
 * or an exchange other than the capsule's probe refuses the whole capsule. An absent plane stays absent.
 */
import { isRec } from './kis-capsule-arms.ts'

/** The parent-collection read of `probe` the host did not send, and why. */
export interface UnfetchedListing {
  readonly probe: string
  readonly reason: 'owner_scoped_path'
}

/** The plane as a capsule or a capture's metadata holds it. */
export interface KisUnfetchedListingPlane {
  readonly unfetchedListing?: UnfetchedListing
}

interface ListingHolder {
  readonly claims: { readonly probe: string }
}

export type KisUnfetchedListingRead =
  | { readonly kind: 'absent' | 'malformed' }
  | { readonly kind: 'recorded'; readonly listing: UnfetchedListing }

/** The plane of a capsule whose claims already passed their own gate. */
export function decodeKisUnfetchedListing(
  capsule: ListingHolder & { readonly unfetchedListing?: unknown },
): KisUnfetchedListingRead {
  const raw = capsule.unfetchedListing
  if (raw === undefined) return { kind: 'absent' }
  const { probe } = capsule.claims
  const isExact =
    isRec(raw) &&
    Object.keys(raw).length === 2 &&
    raw.probe === probe &&
    raw.reason === 'owner_scoped_path'
  return isExact
    ? { kind: 'recorded', listing: { probe, reason: 'owner_scoped_path' } }
    : { kind: 'malformed' }
}

/** A captured capsule with the skipped listing of its probe; none leaves the capsule's exact bytes. */
export function withUnfetchedListing<S extends ListingHolder & KisUnfetchedListingPlane>(
  capsule: S,
  { unfetchedListing }: KisUnfetchedListingPlane,
): S {
  if (unfetchedListing === undefined) return capsule
  const read = decodeKisUnfetchedListing({ ...capsule, unfetchedListing })
  if (read.kind !== 'recorded') throw new TypeError('KIS capture: unfetched_listing_not_of_probe')
  return { ...capsule, unfetchedListing: read.listing }
}
