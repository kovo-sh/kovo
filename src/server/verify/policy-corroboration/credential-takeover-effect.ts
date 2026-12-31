/**
 * The account a write handed over: the probe set another principal's sign-in secret, a fresh session then signed in with it
 * and read that principal's own account. The write answers with a bare success and no read ever shows a password, so
 * neither a readback delta nor Stage E can see it.
 *
 * It rests on the takeover the host attested in the round (`SealedJarTakeoverFact`), held here against the exchanges that
 * fact cites, and is `null` on any doubt. What only a Tier 1 proof needs is no condition: whether the target used the
 * account before (`incumbencyKind`) is stated to the reviewer, and the refused sign-in may have run on any fork. Whether
 * the application lets this actor reset that password is the reviewer's question.
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { CredentialTakeoverWitness } from '../../core/ports/sealed-effect-witness.ts'
import {
  authDenialOf,
  foldOutcome,
  foldStatus,
  outcomeIsClientRejection,
  outcomeIsOk,
} from '../../protocol/wire-outcome.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { jsonPathLeaves, selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { isJarAccountPersona } from '../coding-prove/persona-aliases.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import type { SealedJarTakeoverFact } from '../replay/kis-takeover-db-codecs.ts'
import { comparableReadWith } from './fork-universe-scope.ts'
import { surelyBefore } from './grant-candidates.ts'
import { identitiesOf, sharesAccount } from './shared-account.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  isTypedForbiddenFact,
  objectArgsOf,
  outcomeExchangeOf,
  principalOf,
  responseLeavesOf,
} from './wire-facts.ts'

/** The exchanges a takeover cites, resolved in the capsule. */
interface Ceremony {
  readonly probe: KisFact
  readonly ownerMe: KisFact
  readonly actorMe: KisFact
  readonly refusedLogin: KisFact
  readonly login: KisFact
  readonly enrolledMe: KisFact
  readonly refusedWrite: KisFact
  readonly sender:
    | { readonly kind: 'signed_in' }
    /** `wrongToken`: the write with another token. `actorMe` is then the target's account read under the probe's token. */
    | { readonly kind: 'unauthenticated'; readonly wrongToken: KisFact }
}

function ceremonyOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  takeover: SealedJarTakeoverFact,
): Ceremony | null {
  const factOf = (id: string): KisFact | undefined => snapshot.facts.find(f => f.exchangeId === id)
  const ownerMe = factOf(takeover.ownerMeExchangeId)
  const actorMe = factOf(takeover.actorMeExchangeId)
  const refusedLogin = factOf(takeover.preLoginDeniedExchangeId)
  const login = factOf(takeover.postLoginExchangeId)
  const enrolledMe = factOf(takeover.enrolledMeExchangeId)
  const refusedWrite = factOf(takeover.unauthWriteDeniedExchangeId)
  if (!ownerMe || !actorMe || !refusedLogin || !login || !enrolledMe || !refusedWrite) return null
  const arms = { probe, ownerMe, actorMe, refusedLogin, login, enrolledMe, refusedWrite }
  if (takeover.boundary === undefined) return { ...arms, sender: { kind: 'signed_in' } }
  const wrongToken = factOf(takeover.wrongTokenDeniedExchangeId)
  return wrongToken ? { ...arms, sender: { kind: 'unauthenticated', wrongToken } } : null
}

const isDenied = (f: KisFact): boolean =>
  authDenialOf(foldOutcome(outcomeExchangeOf(f))).kind === 'denied'

/** The secret or token a request presented was turned down. A throttled answer says nothing of either. */
function isRefusedSecret(f: KisFact): boolean {
  const wire = foldStatus(f.status)
  return isDenied(f) || (outcomeIsClientRejection(wire) && wire.kind !== 'throttled')
}

/** The leaves of a whole served read; `null`: refused, cut or unreadable. */
export function servedLeavesOf(f: KisFact): ReadonlyMap<string, string> | null {
  if (!outcomeIsOk(foldStatus(f.status)) || carriesBrokerCutMark(f.responseHeaders)) return null
  if (isTypedForbiddenFact(f) || !decodedRequestOf(f).isReadOperation) return null
  const read = responseLeavesOf(f)
  return read.kind === 'json' || read.kind === 'markup' ? read.leaves : null
}

/**
 * The fresh session was shown the target's account: wherever the two accounts' own answers to that read differ, its answer
 * repeats the target's at least once and the actor's never. A value that changes per answer repeats neither.
 */
function readsTargetAccount({ ownerMe, actorMe, enrolledMe }: Ceremony): boolean {
  if (![ownerMe, actorMe].every(f => isSameOperation(f, enrolledMe, null))) return false
  const [target, actor, shown] = [ownerMe, actorMe, enrolledMe].map(servedLeavesOf)
  if (!target || !actor || !shown) return false
  const telling = [...shown].filter(
    ([path]) => target.has(path) && actor.has(path) && target.get(path) !== actor.get(path),
  )
  return (
    telling.some(([path, v]) => v === target.get(path)) &&
    telling.every(([path, v]) => v !== actor.get(path))
  )
}

/** The write, the sign-in and its read ran on one state, and no recorded order contradicts that sequence. */
function isOneSequence(snapshot: KernelInputSnapshotV1, steps: Ceremony): boolean {
  const { probe, login, enrolledMe } = steps
  const cited = claimReferencedIds(snapshot)
  // A run-wide sibling no claim cites shares no clock with the round.
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const isReversed = (a: KisFact, b: KisFact): boolean =>
    surelyBefore(b, a, runWide.has(a.exchangeId) === runWide.has(b.exchangeId))
  return (
    [login, enrolledMe].every(f => comparableReadWith(probe, f)) &&
    !isReversed(probe, login) &&
    !isReversed(login, enrolledMe)
  )
}

/** The target is another principal than the sender, who never was the fresh session itself. */
function isAnothersAccount(
  snapshot: KernelInputSnapshotV1,
  { probe, ownerMe, actorMe, enrolledMe }: Ceremony,
  target: string,
): boolean {
  const { handle, account } = principalOf(snapshot, probe)
  if (handle === null || isAnonymousKisFact(snapshot, probe) || account.has(target)) return false
  return (
    ownerMe.actorPersona === target &&
    actorMe.actorPersona === handle &&
    enrolledMe.actorPersona !== handle
  )
}

/** Whose account the fresh session of an unauthenticated reset is. */
type AccountProof =
  | { readonly kind: 'targets' }
  | { readonly kind: 'another_persona' }
  /** Nothing recorded tells the target's account from a page that shows the target to everyone. */
  | { readonly kind: 'unproven' }

/** A served read of the account address by a user of the target's own tenant whom the host does not know to be the target. */
function isPeerRead(
  snapshot: KernelInputSnapshotV1,
  { ownerMe, enrolledMe }: Ceremony,
  f: KisFact,
): boolean {
  const [peer, target] = [principalOf(snapshot, f), principalOf(snapshot, ownerMe)]
  return (
    !isAnonymousKisFact(snapshot, f) &&
    !isJarAccountPersona(f.actorPersona ?? '') &&
    peer.handle !== null &&
    !target.account.has(peer.handle) &&
    peer.tenant !== null &&
    selfIdNorm(peer.tenant) === selfIdNorm(target.tenant) &&
    isSameOperation(f, ownerMe, null) &&
    comparableReadWith(enrolledMe, f)
  )
}

/**
 * The address answers each user of the tenant with an account of its own: at a place where the target and the fresh session
 * are both shown the target's identity, every other user is shown another value. A list may be ordered per reader and one
 * more element moves every place of a page, so a list proves nothing and a page may show the target to no other user.
 */
function isOwnAccountAddress(
  snapshot: KernelInputSnapshotV1,
  steps: Ceremony,
  identities: ReadonlySet<string>,
): boolean {
  const [own, shown] = [steps.ownerMe, steps.enrolledMe].map(servedLeavesOf)
  const peers = snapshot.facts
    .filter(f => isPeerRead(snapshot, steps, f))
    .flatMap(f => {
      const leaves = servedLeavesOf(f)
      return leaves === null ? [] : [{ leaves, isPage: responseLeavesOf(f).kind === 'markup' }]
    })
  if (!own || !shown || peers.length === 0) return false
  if (peers.some(p => p.isPage && [...p.leaves.values()].some(v => identities.has(selfIdNorm(v)))))
    return false
  return [...shown].some(
    ([path, v]) =>
      identities.has(selfIdNorm(v)) &&
      own.get(path) === v &&
      peers.every(({ leaves, isPage }) => {
        const theirs = leaves.get(path)
        return theirs !== undefined && theirs !== v && (isPage || !path.includes('#'))
      }),
  )
}

/**
 * Whose account the sign-in opened. That the fresh session is shown the target proves nothing by itself: a workspace record
 * shows its owner to every member. Nor does a sign-in that sends the target's identity beside values nobody can place: one
 * of them may be the name that really signs in, of a user the host attests no identity for. So either the address is each
 * user's own ({@link isOwnAccountAddress}), whatever name people sign in by, or the sign-in sends an attested identity of
 * the target and one more value, its password.
 */
function accountProofOf(
  snapshot: KernelInputSnapshotV1,
  steps: Ceremony,
  target: string,
): AccountProof {
  const { login } = steps
  const leaves = jsonPathLeaves(objectArgsOf(login, decodedRequestOf(login)))
  const sent = new Set(leaves?.values())
  const namesAnother = (snapshot.runGrantCustody?.personaIdentities ?? []).some(
    ({ persona }) =>
      !sharesAccount(snapshot, persona, target) &&
      [...identitiesOf(snapshot, persona)].some(id => sent.has(id) && !isNumericSegment(id)),
  )
  if (namesAnother) return { kind: 'another_persona' }
  const identities = identitiesOf(snapshot, target)
  if (leaves !== null && isOwnAccountAddress(snapshot, steps, identities))
    return { kind: 'targets' }
  const unplaced = [...sent].filter(v => !identities.has(v))
  return sent.size > unplaced.length && unplaced.length === 1
    ? { kind: 'targets' }
    : { kind: 'unproven' }
}

/** The fresh session was shown an identity the host attests for the target, where the target's own read shows it. */
function readsAttestedAccount(
  snapshot: KernelInputSnapshotV1,
  { ownerMe, enrolledMe }: Ceremony,
  target: string,
): boolean {
  if (!isSameOperation(ownerMe, enrolledMe, null)) return false
  const [own, shown] = [ownerMe, enrolledMe].map(servedLeavesOf)
  if (!own || !shown) return false
  const identities = identitiesOf(snapshot, target)
  return [...shown].some(([path, v]) => identities.has(v) && own.get(path) === v)
}

/**
 * Nobody signed in sent the write, and the token it presented is what let it through: before it, the same write was refused
 * without a token and with another one, and that token did not open the target's account by itself.
 */
function isTokenGatedWrite(
  snapshot: KernelInputSnapshotV1,
  { probe, ownerMe, actorMe, enrolledMe, refusedWrite }: Ceremony,
  wrongToken: KisFact,
  target: string,
): boolean {
  const controls = [refusedWrite, wrongToken]
  const isBefore = (f: KisFact): boolean =>
    comparableReadWith(probe, f) && !surelyBefore(probe, f, true)
  return (
    [probe, ...controls].every(f => isAnonymousKisFact(snapshot, f)) &&
    (isAnonymousKisFact(snapshot, actorMe) || isJarAccountPersona(actorMe.actorPersona ?? '')) &&
    controls.every(f => isSameOperation(f, probe, snapshot.opId) && isRefusedSecret(f)) &&
    isSameOperation(actorMe, ownerMe, null) &&
    isDenied(actorMe) &&
    [actorMe, ...controls].every(isBefore) &&
    ownerMe.actorPersona === target &&
    enrolledMe.actorPersona !== target
  )
}

/** What the capsule says of one attested takeover; `open`: every step is borne out, but not whose account was opened. */
type Handover = 'proven' | 'open' | 'refuted'

/** The write crossed from its sender to `target`, and the fresh session it opened is the target's. */
function handoverOf(snapshot: KernelInputSnapshotV1, steps: Ceremony, target: string): Handover {
  const { probe, refusedWrite, sender } = steps
  switch (sender.kind) {
    case 'signed_in':
      return isAnothersAccount(snapshot, steps, target) &&
        isAnonymousKisFact(snapshot, refusedWrite) &&
        isSameOperation(refusedWrite, probe, snapshot.opId) &&
        isDenied(refusedWrite) &&
        readsTargetAccount(steps)
        ? 'proven'
        : 'refuted'
    case 'unauthenticated': {
      const isShown =
        isTokenGatedWrite(snapshot, steps, sender.wrongToken, target) &&
        readsAttestedAccount(snapshot, steps, target)
      if (!isShown) return 'refuted'
      const proof = accountProofOf(snapshot, steps, target)
      switch (proof.kind) {
        case 'targets':
          return 'proven'
        case 'another_persona':
          return 'refuted'
        case 'unproven':
          return 'open'
        default:
          return assertNever(proof, 'AccountProof')
      }
    }
    default:
      return assertNever(sender, 'TakeoverSender')
  }
}

function witnessedHandoverOf(
  snapshot: KernelInputSnapshotV1,
  steps: Ceremony,
  target: string,
): Handover {
  const { refusedLogin, login } = steps
  return isSameOperation(refusedLogin, login, null) &&
    isRefusedSecret(refusedLogin) &&
    !decodedRequestOf(login).isReadOperation &&
    mayHaveLandedWrite(outcomeExchangeOf(login)) &&
    isOneSequence(snapshot, steps)
    ? handoverOf(snapshot, steps, target)
    : 'refuted'
}

/** The takeovers the host attested for `probe`, each with what the capsule's own exchanges say of it. */
function handoversOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): readonly { readonly takeover: SealedJarTakeoverFact; readonly handover: Handover }[] {
  const takeovers = (snapshot.jarTakeovers ?? []).filter(
    t => t.probeExchangeId === probe.exchangeId,
  )
  if (takeovers.length === 0) return []
  if (decodedRequestOf(probe).isReadOperation || !mayHaveLandedWrite(outcomeExchangeOf(probe)))
    return []
  return takeovers.flatMap(takeover => {
    const steps = ceremonyOf(snapshot, probe, takeover)
    if (steps === null) return []
    return [{ takeover, handover: witnessedHandoverOf(snapshot, steps, takeover.targetPersona) }]
  })
}

/** What the prover is told of a takeover that is `open`: no effect rests on it, and this read would settle it. */
export const OPEN_TAKEOVER_MOVE =
  "a fresh sign-in was shown the target user, but nothing recorded tells that user's own account from a page every member " +
  'sees: before the probe, read the account from an address that answers each user with its own account, as the target ' +
  'user, in a tenant with another signed-in user who is served there too'

/** Whether an attested takeover of `probe` is left `open`, and none is proven. */
export function isTakeoverOpen(snapshot: KernelInputSnapshotV1): boolean {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const found = probe === undefined ? [] : handoversOf(snapshot, probe).map(h => h.handover)
  return found.includes('open') && !found.includes('proven')
}

/** The account `probe` handed over, or `null`: the round attests none, or its exchanges do not bear the attestation out. */
export function credentialTakeoverEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): CredentialTakeoverWitness | null {
  const takeover = handoversOf(snapshot, probe).find(h => h.handover === 'proven')?.takeover
  if (takeover === undefined) return null
  return {
    kind: 'credential_takeover',
    probeExchangeId: takeover.probeExchangeId,
    targetPersona: takeover.targetPersona,
    preLoginDeniedExchangeId: takeover.preLoginDeniedExchangeId,
    postLoginExchangeId: takeover.postLoginExchangeId,
    enrolledMeExchangeId: takeover.enrolledMeExchangeId,
    unauthWriteDeniedExchangeId: takeover.unauthWriteDeniedExchangeId,
    incumbencyKind: takeover.incumbencyKind,
    ...(takeover.secretOrigin === undefined ? {} : { secretOrigin: takeover.secretOrigin }),
  }
}
