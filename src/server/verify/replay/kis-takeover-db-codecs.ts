/**
 * KIS codec of a capsule's host-attested account takeovers (`layer: verify/replay`, pure): the one encode, strict decode
 * and secret-free projection of {@link SealedJarTakeoverFact} on `KisSnapshotEnvelope.jarTakeovers`.
 *
 * A fact holds exchange ids, one persona handle and closed tags, never a credential: the logins, cookies and bearers
 * it speaks of stay in the cited exchanges, which the capsule sanitizer seals. Decoding is fail closed: an unknown member
 * (where a raw token could ride along), a missing one, a tag outside its union, one exchange cited for two arms, or an
 * exchange the capsule never recorded refuses the whole capsule. An absent plane (every older capsule) stays absent, and
 * an empty list is never written.
 */
import { type KisArmHolder, isRec, kisArmIdOf, kisArmsOf } from './kis-capsule-arms.ts'
import { type ClosedTags, closedTagOf } from './kis-closed-tags.ts'
import { fingerprintOf } from './kis-fingerprint.ts'

/**
 * One account takeover the host attested: `probeExchangeId` overwrote the target's password, and a fresh jar then signed
 * in with it and read the target's own account. Every other id is a control of that claim.
 */
interface TakeoverArms {
  readonly probeExchangeId: string
  readonly targetPersona: string
  readonly ownerMeExchangeId: string
  readonly actorMeExchangeId: string
  readonly preLoginDeniedExchangeId: string
  readonly postLoginExchangeId: string
  readonly enrolledMeExchangeId: string
  readonly unauthWriteDeniedExchangeId: string
  readonly authMechanism: 'cookie' | 'bearer'
  /** What shows the target held the account before; never `none` on a cross-tenant lead. No kernel may confirm a `none`. */
  readonly incumbencyKind: 'incumbent_revoked' | 'victim_canary_readback' | 'none'
}

/**
 * Who sent the write. A signed-in sender is told by the absence of both members, as in every older capsule. An
 * unauthenticated one presented a token: `unauthWriteDeniedExchangeId` is then the same write without the token, and
 * `actorMeExchangeId` the target's account read refused to that token before the write.
 */
export type TakeoverSender =
  | { readonly boundary?: never; readonly wrongTokenDeniedExchangeId?: never }
  | { readonly boundary: 'unauthenticated'; readonly wrongTokenDeniedExchangeId: string }

/**
 * Who chose the new password. Without the member the probe wrote it. A `server_issued` one first appeared in the probe's
 * own answer, so `preLoginDeniedExchangeId` is the same sign-in with another password, refused before the probe.
 */
export type TakeoverSecret =
  | { readonly secretOrigin?: never }
  | { readonly secretOrigin: 'server_issued' }

export type SealedJarTakeoverFact = TakeoverArms & TakeoverSender & TakeoverSecret

const AUTH_MECHANISMS: ClosedTags<SealedJarTakeoverFact['authMechanism']> = {
  cookie: true,
  bearer: true,
}
const INCUMBENCIES: ClosedTags<SealedJarTakeoverFact['incumbencyKind']> = {
  incumbent_revoked: true,
  victim_canary_readback: true,
  none: true,
}

/** A capsule's takeover plane: `absent` (none, or an older capsule), `recorded`, or `malformed` (capsule refused). */
export type KisJarTakeoversRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'recorded'; readonly facts: readonly SealedJarTakeoverFact[] }
  | { readonly kind: 'malformed'; readonly reason: string }

/** The plane as a capsule or a capture's metadata holds it. */
export interface KisJarTakeoverPlane {
  readonly jarTakeovers?: readonly SealedJarTakeoverFact[]
}

const malformed = (reason: string): KisJarTakeoversRead => ({ kind: 'malformed', reason })
const nonBlank = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
type Raw = Readonly<Record<string, unknown>>

/** Every member but the handle and the tags is an exchange id: one added to the fact is cited without a list to extend. */
const citedIdsOf = (f: SealedJarTakeoverFact): readonly string[] => {
  const { targetPersona: _handle, authMechanism: _how, incumbencyKind: _held, ...tagged } = f
  const { boundary: _who, secretOrigin: _whose, ...ids } = tagged
  return Object.values(ids)
}

/** The sender members of a record; a string names what is wrong with them. */
function senderOf({ boundary, wrongTokenDeniedExchangeId }: Raw): TakeoverSender | string {
  if (boundary === undefined && wrongTokenDeniedExchangeId === undefined) return {}
  if (boundary !== 'unauthenticated') return 'jar_takeover_boundary_unknown'
  return nonBlank(wrongTokenDeniedExchangeId)
    ? { boundary, wrongTokenDeniedExchangeId }
    : 'jar_takeover_member_blank'
}

function secretOf({ secretOrigin }: Raw): TakeoverSecret | string {
  if (secretOrigin === undefined) return {}
  return secretOrigin === 'server_issued' ? { secretOrigin } : 'jar_takeover_secret_unknown'
}

/** One record rebuilt member by member; a string names why it is no takeover fact (never a recorded value). */
function decodeFact(raw: unknown): SealedJarTakeoverFact | string {
  if (!isRec(raw)) return 'jar_takeover_not_object'
  const { probeExchangeId, targetPersona, ownerMeExchangeId, actorMeExchangeId } = raw
  const { preLoginDeniedExchangeId, postLoginExchangeId, enrolledMeExchangeId } = raw
  const { unauthWriteDeniedExchangeId } = raw
  if (
    !nonBlank(probeExchangeId) ||
    !nonBlank(targetPersona) ||
    !nonBlank(ownerMeExchangeId) ||
    !nonBlank(actorMeExchangeId) ||
    !nonBlank(preLoginDeniedExchangeId) ||
    !nonBlank(postLoginExchangeId) ||
    !nonBlank(enrolledMeExchangeId) ||
    !nonBlank(unauthWriteDeniedExchangeId)
  )
    return 'jar_takeover_member_blank'
  const authMechanism = closedTagOf(AUTH_MECHANISMS, raw.authMechanism)
  const incumbencyKind = closedTagOf(INCUMBENCIES, raw.incumbencyKind)
  if (authMechanism === 'unrecognized') return 'jar_takeover_mechanism_unknown'
  if (incumbencyKind === 'unrecognized') return 'jar_takeover_incumbency_unknown'
  const sender = senderOf(raw)
  if (typeof sender === 'string') return sender
  const secret = secretOf(raw)
  if (typeof secret === 'string') return secret
  const fact: SealedJarTakeoverFact = {
    probeExchangeId,
    targetPersona,
    ownerMeExchangeId,
    actorMeExchangeId,
    preLoginDeniedExchangeId,
    postLoginExchangeId,
    enrolledMeExchangeId,
    unauthWriteDeniedExchangeId,
    authMechanism,
    incumbencyKind,
    ...sender,
    ...secret,
  }
  // Every member above was read off `raw`, so any further one it holds is no part of a fact.
  if (Object.keys(raw).length !== Object.keys(fact).length) return 'jar_takeover_member_unknown'
  // Each id is a different hop of the ceremony: one exchange never stands as its own control.
  const ids = citedIdsOf(fact)
  return new Set(ids).size === ids.length ? fact : 'jar_takeover_arm_repeated'
}

/** The recorded list by shape alone; {@link decodeKisJarTakeovers} also resolves the exchanges it cites. */
export function jarTakeoverListOf(raw: unknown): KisJarTakeoversRead {
  if (raw === undefined) return { kind: 'absent' }
  if (!Array.isArray(raw) || raw.length === 0) return malformed('jar_takeovers_not_a_filled_list')
  const facts: SealedJarTakeoverFact[] = []
  const signedIn = new Set<string>()
  for (const entry of raw as readonly unknown[]) {
    const fact = decodeFact(entry)
    if (typeof fact === 'string') return malformed(fact)
    if (signedIn.has(fact.postLoginExchangeId)) return malformed('jar_takeover_login_repeated')
    signedIn.add(fact.postLoginExchangeId)
    facts.push(fact)
  }
  return { kind: 'recorded', facts }
}

/**
 * The takeover plane of a capsule whose arms already passed their own gate. A fact citing an exchange that is no recorded
 * arm is refused: a reader could not tell the missing control from one that never ran.
 */
export function decodeKisJarTakeovers(
  capsule: KisArmHolder & { readonly jarTakeovers?: unknown },
): KisJarTakeoversRead {
  const read = jarTakeoverListOf(capsule.jarTakeovers)
  if (read.kind !== 'recorded') return read
  const recorded = new Set(kisArmsOf(capsule).map(kisArmIdOf))
  return read.facts.every(f => citedIdsOf(f).every(id => recorded.has(id)))
    ? read
    : malformed('jar_takeover_exchange_unrecorded')
}

/**
 * A captured capsule with the takeovers the host attested in its round; none leaves the capsule's exact bytes. Throws on
 * facts the reader would refuse, so the live tap reports the loss instead of storing an unreadable capsule.
 */
export function withJarTakeovers<S extends KisArmHolder & KisJarTakeoverPlane>(
  capsule: S,
  { jarTakeovers = [] }: KisJarTakeoverPlane,
): S {
  if (jarTakeovers.length === 0) return capsule
  const read = decodeKisJarTakeovers({ ...capsule, jarTakeovers })
  if (read.kind !== 'recorded')
    throw new TypeError(
      `KIS capture: ${read.kind === 'malformed' ? read.reason : 'jar_takeovers_absent'}`,
    )
  return { ...capsule, jarTakeovers: read.facts }
}

/**
 * Secret-free plane. Exchange ids and tags are verbatim, like every id of a capsule; a handle the capsule sanitizer `str`
 * would rewrite becomes its fingerprint, so it names no recorded persona rather than spelling a secret. Idempotent.
 */
export const sanitizeJarTakeovers = (
  { jarTakeovers }: KisJarTakeoverPlane,
  str: (v: string) => string,
): KisJarTakeoverPlane =>
  jarTakeovers === undefined
    ? {}
    : {
        jarTakeovers: jarTakeovers.map(f => ({
          ...f,
          targetPersona:
            str(f.targetPersona) === f.targetPersona
              ? f.targetPersona
              : fingerprintOf(f.targetPersona),
        })),
      }
