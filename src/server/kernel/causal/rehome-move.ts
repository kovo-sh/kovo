/**
 * Canary-less custody W1c: the `rehome` small-domain target's move ADT and its arm helpers (`layer: kernel` k2; pure,
 * zero-import but for a type, zero-regex, zero-wordlist). `./rehome-collection-value.ts` judges each move on its sealed
 * arms; this leaf lets `./delta-witness.ts`, `./evaluator-helpers.ts` and the sealer name the move without a file cycle.
 */
import type { CodecPath } from './entity-binding.ts'

/** How the entity's custody moves (`A`: a cited id, or a sealed arm). */
export type RehomeMove<A> =
  | {
      readonly kind: 'rehome_attach'
      /** The prober's own served create of the container the entity is attached to. */
      readonly proberContainer: A
      /** Codec path of the container handle in `proberContainer`'s response. */
      readonly containerHandlePath: CodecPath
      /** Codec path of the entity's container handle in the owner's reads of the entity. */
      readonly containerPath: CodecPath
    }
  | {
      readonly kind: 'rehome_seizure'
      /** The prober's read of the entity before the probe (wire-denied) and after it (served). */
      readonly proberBefore: A
      readonly proberAfter: A
      /** `ownerCredentialHonoured`: the owner's older twin entity and its read after the owner's denial. */
      readonly ownerTwinCreate: A
      readonly ownerTwinAfter: A
    }
  | {
      readonly kind: 'collection_removal'
      /** The owner's reads of the collection listing around the probe (one request line). */
      readonly listingBefore: A
      readonly listingAfter: A
      /** 2T-1: the prober's read of the same listing before the probe (wire-denied). */
      readonly proberListing: A
      /** Codec path of the listing's member array, and of each member's handle inside a member. */
      readonly membersPath: CodecPath
      readonly memberHandlePath: CodecPath
    }

export type RehomeMoveKind = RehomeMove<never>['kind']

function assertNeverMove(m: never): never {
  throw new TypeError(`unknown rehome move ${JSON.stringify(m)}`)
}

/** The move with every arm mapped by `f` (the sealer resolves cited ids to sealed arms). */
export function mapRehomeArms<A, B>(m: RehomeMove<A>, f: (arm: A) => B): RehomeMove<B> {
  switch (m.kind) {
    case 'rehome_attach':
      return { ...m, proberContainer: f(m.proberContainer) }
    case 'rehome_seizure':
      return {
        ...m,
        proberBefore: f(m.proberBefore),
        proberAfter: f(m.proberAfter),
        ownerTwinCreate: f(m.ownerTwinCreate),
        ownerTwinAfter: f(m.ownerTwinAfter),
      }
    case 'collection_removal':
      return {
        ...m,
        listingBefore: f(m.listingBefore),
        listingAfter: f(m.listingAfter),
        proberListing: f(m.proberListing),
      }
    default:
      return assertNeverMove(m)
  }
}

/** Every arm a move cites. */
export function rehomeArms<A>(m: RehomeMove<A>): readonly A[] {
  switch (m.kind) {
    case 'rehome_attach':
      return [m.proberContainer]
    case 'rehome_seizure':
      return [m.proberBefore, m.proberAfter, m.ownerTwinCreate, m.ownerTwinAfter]
    case 'collection_removal':
      return [m.listingBefore, m.listingAfter, m.proberListing]
    default:
      return assertNeverMove(m)
  }
}
