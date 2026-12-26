/**
 * The multi-arm targets of a persisted small-domain transition: a dependent-child link and the `rehome` moves
 * (`RehomeMove<string>`, `kernel/causal/rehome-move.ts`). The structural gate of `kis-causal-capsule.ts`, every arm a cited id. The birth window's origin quiescence is gated on its
 * shape alone, so a capsule the kernel rejected for an intruded or unquiesced window still replays as that reject.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isCodecPath } from './kis-causal-capsule-upcast.ts'
import { isRec, isStr } from './kis-capsule-arms.ts'
import { closedTagOf, ORIGIN_QUIESCENCES, REHOME_MOVES } from './kis-closed-tags.ts'

/** Track 3: a dependent-child link, every arm a cited id (`DependentChildLink<string>`). */
export const isChildLink = (l: Record<string, unknown>): boolean =>
  isStr(l.childCreate) &&
  isCodecPath(l.childPath) &&
  isCodecPath(l.linkPath) &&
  isRec(l.twin) &&
  [l.twin.parentCreate, l.twin.childCreate, l.twin.childAfter].every(isStr)

function isQuiesceProof(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(ORIGIN_QUIESCENCES, v.kind)
  switch (tag) {
    case 'broker_origin_quiesced':
      return (
        [v.epochStart, v.epochEnd, v.ownMutatingExchanges, v.foreignMutationsInWindow].every(
          Number.isFinite,
        ) && typeof v.uncertainEpoch === 'boolean'
      )
    case 'unquiesced':
      return isStr(v.reason)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'OriginQuiesceProof')
  }
}

/** A `rehome` move of cited ids. */
export function isRehomeMove(m: unknown): boolean {
  if (!isRec(m)) return false
  const tag = closedTagOf(REHOME_MOVES, m.kind)
  switch (tag) {
    case 'rehome_attach':
      return (
        isStr(m.proberContainer) &&
        isCodecPath(m.containerHandlePath) &&
        isCodecPath(m.containerPath)
      )
    case 'rehome_seizure':
      return [m.proberBefore, m.proberAfter, m.ownerTwinCreate, m.ownerTwinAfter].every(isStr)
    case 'collection_removal':
      return (
        [m.listingBefore, m.listingAfter, m.proberListing].every(isStr) &&
        [m.membersPath, m.memberHandlePath].every(isCodecPath)
      )
    case 'collection_birth':
      return (
        [
          m.listingBefore,
          m.listingReRead,
          m.listingAfter,
          m.proberListing,
          m.unissuedFkControl,
        ].every(isStr) &&
        [m.probeFkPath, m.createdHandlePath, m.membersPath, m.memberHandlePath].every(
          isCodecPath,
        ) &&
        isQuiesceProof(m.originQuiesce)
      )
    case 'unrecognized':
      return false
    default:
      return assertNever(tag, 'RehomeMove')
  }
}
