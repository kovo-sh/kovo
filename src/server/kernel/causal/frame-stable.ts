/**
 * P2-2A3 (`P0-01`, `P0-02`): `FrameStable(F(o))`, the ONE judge that a DB bracket's host reads saw one unmoved
 * ownership frame around the judged object `o` (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero table / column
 * vocabulary). `F(o)` is the live owner / membership plane the host resolved custody against (`ownershipDigest`) plus
 * the row's grant frontier (`capture.links`: inbound FK rows, the ancestor chain, the parties' identity rows). Every
 * read must name it, and it must not move across the bracket; each guard fails closed:
 *  - every read carries a live 256-bit lowercase-hex `ownershipDigest` (an absent, empty or malformed digest is no pin:
 *    a bracket of digest-less reads once passed as "one identical digest"), identical on every read;
 *  - every read walked the grant frontier (`links` present, empty allowed): a frontier-less read sees no revoked
 *    membership and no re-parented ancestor;
 *  - every read holds the same frontier row keys, each row stable in presence, owner custody and EVERY cell's exact
 *    spelling, `temporal` cells included: a grant's revocation or expiry stamp set, cleared or moved mid-bracket is a
 *    frontier move, never clock noise.
 */
import {
  isSha256Hex,
  type DbCellObservation,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import type { FrameVerdict } from './db-row-diff-types.ts'

/** One read row indexed by column (`db-row-ownership.ts` `IndexedRow`). */
export interface FrameRow {
  readonly row: DbRowObservation
  readonly cells: ReadonlyMap<string, DbCellObservation>
}

/** One verified read as `FrameStable` judges it: the signed fact and its indexed grant frontier. */
export interface FrameRead {
  readonly fact: HostDbRowSnapshotFact
  readonly links: ReadonlyMap<string, FrameRow>
}

/** A live ownership-plane pin: a string of exactly 64 lowercase hex digits (SHA-256; replayed JSON may hold anything). */
const isOwnershipDigest = (d: unknown): d is string => typeof d === 'string' && isSha256Hex(d)

/** Two reads of one frontier row agree on presence, owner custody and every cell's class and exact spelling. */
export function frontierRowStable(a: FrameRow, b: FrameRow): boolean {
  if (a.row.presence !== b.row.presence || a.cells.size !== b.cells.size) return false
  if (JSON.stringify(a.row.owner) !== JSON.stringify(b.row.owner)) return false
  return [...a.cells].every(([column, c]) => {
    const o = b.cells.get(column)
    return (
      o !== undefined &&
      o.valueClass === c.valueClass &&
      JSON.stringify(o.value) === JSON.stringify(c.value)
    )
  })
}

/** The `detail` of a `moved` frame whose reads name no one live ownership digest. */
export const OWNERSHIP_DIGEST_MOVED = 'ownership_digest'

const MOVED: FrameVerdict = Object.freeze({ kind: 'moved' })

/**
 * `FrameStable(F(o))` over any slice of a bracket's reads (module doc). A read that never walked the frontier is
 * `unread`, never `moved`: it says nothing about the app's state, so no reader may take it for a grant that moved.
 */
export function frameStable(reads: readonly FrameRead[]): FrameVerdict {
  const [first, ...rest] = reads
  if (first === undefined) return { kind: 'unread' }
  const digest = first.fact.ownershipDigest
  if (
    !reads.every(
      r => isOwnershipDigest(r.fact.ownershipDigest) && r.fact.ownershipDigest === digest,
    )
  )
    return { kind: 'moved', detail: OWNERSHIP_DIGEST_MOVED }
  if (!reads.every(r => r.fact.capture.kind === 'complete' && r.fact.capture.links !== undefined))
    return { kind: 'unread' }
  for (const s of rest) {
    if (s.links.size !== first.links.size) return MOVED
    for (const [key, r] of first.links) {
      const o = s.links.get(key)
      if (o === undefined || !frontierRowStable(r, o)) return MOVED
    }
  }
  return { kind: 'stable' }
}
