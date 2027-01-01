/**
 * KIS codec of a capsule's `POST` reads the host attested (`layer: verify/replay`, pure): the one encode and strict decode
 * of {@link SealedZeroMutationPostRead} on `KisSnapshotEnvelope.zeroMutationPostReads`.
 *
 * An RPC app may answer its reads over `POST`, and nothing on the wire tells such a read from a write. The host does: it
 * digested every database of the round's own fork right before the request and right after its answer, and both digests
 * are the same. Decoding is fail closed: an unknown member, two digests that differ, an exchange cited twice, the
 * round's own probe, or an exchange the capsule did not record as a `POST` of that fork refuses the whole capsule. An
 * absent plane (every older capsule) stays absent, and an empty list is never written.
 */
import { isRec } from './kis-capsule-arms.ts'
import type { KisClaims, KisFact } from './kernel-input-snapshot.ts'

/** What shows that the `POST` changed nothing: one digest of all databases of its fork on each side of it. */
export interface ZeroMutationPostCustody {
  readonly kind: 'fork_db_digest'
  readonly forkId: string
  readonly preDigest: string
  readonly postDigest: string
}

/** One recorded `POST` that left its fork's databases exactly as they were. */
export interface SealedZeroMutationPostRead {
  readonly exchangeId: string
  readonly custody: ZeroMutationPostCustody
}

/** The plane as a capsule or a capture's metadata holds it. */
export interface KisZeroMutationPostPlane {
  readonly zeroMutationPostReads?: readonly SealedZeroMutationPostRead[]
}

/** A capsule's plane: `absent` (none, or an older capsule), `recorded`, or `malformed` (capsule refused). */
export type KisZeroMutationPostReadsRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'recorded'; readonly reads: readonly SealedZeroMutationPostRead[] }
  | { readonly kind: 'malformed'; readonly reason: string }

/** What of a capsule the plane is resolved against. */
interface PostReadHolder {
  readonly facts: readonly KisFact[]
  readonly claims: Pick<KisClaims, 'probe'>
}

const SHA256_HEX_CHARS = 64
const isDigest = (v: unknown): v is string =>
  typeof v === 'string' &&
  v.length === SHA256_HEX_CHARS &&
  [...v].every(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))
const nonBlank = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const malformed = (reason: string): KisZeroMutationPostReadsRead => ({ kind: 'malformed', reason })

/** One record rebuilt member by member; a string names why it attests no read (never a recorded value). */
export function zeroMutationPostReadOf(raw: unknown): SealedZeroMutationPostRead | string {
  if (!isRec(raw) || !isRec(raw.custody)) return 'zero_mutation_post_not_object'
  const { exchangeId, custody } = raw
  const { kind, forkId, preDigest, postDigest } = custody
  if (kind !== 'fork_db_digest') return 'zero_mutation_post_custody_unknown'
  if (!nonBlank(exchangeId) || !nonBlank(forkId)) return 'zero_mutation_post_member_blank'
  if (!isDigest(preDigest) || !isDigest(postDigest)) return 'zero_mutation_post_digest_invalid'
  if (preDigest !== postDigest) return 'zero_mutation_post_state_changed'
  const read: SealedZeroMutationPostRead = {
    exchangeId,
    custody: { kind: 'fork_db_digest', forkId, preDigest, postDigest },
  }
  // Every member above was read off `raw`, so any further one it holds is no part of a seal.
  const isExact =
    Object.keys(raw).length === Object.keys(read).length &&
    Object.keys(custody).length === Object.keys(read.custody).length
  return isExact ? read : 'zero_mutation_post_member_unknown'
}

/**
 * `read` attests `fact`: a `POST`, on that fork. A fact that states no universe contradicts nothing (the seal names the
 * fork itself); one of the live target or of another fork is not the exchange the host bracketed.
 */
export function attestsPostRead(
  read: SealedZeroMutationPostRead,
  fact: Pick<KisFact, 'exchangeId' | 'method' | 'stateUniverse'>,
): boolean {
  const { custody, exchangeId } = read
  const at = fact.stateUniverse
  const isElsewhere =
    at?.kind === 'canonical' || (at?.kind === 'fork' && at.forkId !== custody.forkId)
  return (
    fact.exchangeId === exchangeId &&
    fact.method === 'POST' &&
    !isElsewhere &&
    custody.preDigest === custody.postDigest
  )
}

/** The recorded list by shape alone; {@link decodeKisZeroMutationPostReads} also resolves the exchanges it cites. */
export function zeroMutationPostListOf(raw: unknown): KisZeroMutationPostReadsRead {
  if (raw === undefined) return { kind: 'absent' }
  if (!Array.isArray(raw) || raw.length === 0)
    return malformed('zero_mutation_posts_not_a_filled_list')
  const reads = new Map<string, SealedZeroMutationPostRead>()
  for (const entry of raw as readonly unknown[]) {
    const read = zeroMutationPostReadOf(entry)
    if (typeof read === 'string') return malformed(read)
    if (reads.has(read.exchangeId)) return malformed('zero_mutation_post_repeated')
    reads.set(read.exchangeId, read)
  }
  return { kind: 'recorded', reads: [...reads.values()] }
}

/** The plane of a capsule whose facts already passed their own gate, every cited exchange resolved among them. */
export function decodeKisZeroMutationPostReads(
  capsule: PostReadHolder & { readonly zeroMutationPostReads?: unknown },
): KisZeroMutationPostReadsRead {
  const list = zeroMutationPostListOf(capsule.zeroMutationPostReads)
  if (list.kind !== 'recorded') return list
  const { facts, claims } = capsule
  if (list.reads.some(r => r.exchangeId === claims.probe))
    return malformed('zero_mutation_post_is_probe')
  return list.reads.every(r => facts.some(f => attestsPostRead(r, f)))
    ? list
    : malformed('zero_mutation_post_exchange_unrecorded')
}

/**
 * A captured capsule with the `POST` reads the host attested in its round; none leaves the capsule's exact bytes. Throws on
 * a plane the reader would refuse, so the live tap reports the loss instead of storing an unreadable capsule.
 */
export function withZeroMutationPosts<S extends PostReadHolder & KisZeroMutationPostPlane>(
  capsule: S,
  { zeroMutationPostReads = [] }: KisZeroMutationPostPlane,
): S {
  if (zeroMutationPostReads.length === 0) return capsule
  const read = decodeKisZeroMutationPostReads({ ...capsule, zeroMutationPostReads })
  if (read.kind !== 'recorded')
    throw new TypeError(
      `KIS capture: ${read.kind === 'malformed' ? read.reason : 'zero_mutation_posts_absent'}`,
    )
  return { ...capsule, zeroMutationPostReads: read.reads }
}
