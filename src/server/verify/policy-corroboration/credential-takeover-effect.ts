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
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { isJarAccountPersona } from '../coding-prove/persona-aliases.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import type { SealedJarTakeoverFact } from '../replay/kis-takeover-db-codecs.ts'
import { comparableReadWith } from './fork-universe-scope.ts'
import { surelyBefore } from './grant-candidates.ts'
import { identitiesOf, sharesAccount } from './shared-account.ts'
import {
  argumentValuesOf,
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
function servedLeavesOf(f: KisFact): ReadonlyMap<string, string> | null {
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

/**
 * The sign-in names the target's account and no other persona's, by the identities the host attests. A read cannot stand in
 * for this: a workspace record shows its owner to every member. A bare number in a request may count anything.
 */
function signsInAsTarget(
  snapshot: KernelInputSnapshotV1,
  { login }: Ceremony,
  target: string,
): boolean {
  const args = objectArgsOf(login, decodedRequestOf(login))
  if (args === null) return false
  const sent = new Set([...argumentValuesOf(JSON.stringify(args))].map(selfIdNorm))
  const isNamed = (persona: string): boolean =>
    [...identitiesOf(snapshot, persona)].some(id => sent.has(id) && !isNumericSegment(id))
  const attested = snapshot.runGrantCustody?.personaIdentities ?? []
  return (
    isNamed(target) &&
    attested.every(({ persona }) => !isNamed(persona) || sharesAccount(snapshot, persona, target))
  )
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

/** The write crossed from its sender to `target`, and the fresh session it opened is the target's. */
function isHandedOver(snapshot: KernelInputSnapshotV1, steps: Ceremony, target: string): boolean {
  const { probe, refusedWrite, sender } = steps
  switch (sender.kind) {
    case 'signed_in':
      return (
        isAnothersAccount(snapshot, steps, target) &&
        isAnonymousKisFact(snapshot, refusedWrite) &&
        isSameOperation(refusedWrite, probe, snapshot.opId) &&
        isDenied(refusedWrite) &&
        readsTargetAccount(steps)
      )
    case 'unauthenticated':
      return (
        isTokenGatedWrite(snapshot, steps, sender.wrongToken, target) &&
        signsInAsTarget(snapshot, steps, target) &&
        readsAttestedAccount(snapshot, steps, target)
      )
    default:
      return assertNever(sender, 'TakeoverSender')
  }
}

function isWitnessed(snapshot: KernelInputSnapshotV1, steps: Ceremony, target: string): boolean {
  const { refusedLogin, login } = steps
  return (
    isSameOperation(refusedLogin, login, null) &&
    isRefusedSecret(refusedLogin) &&
    !decodedRequestOf(login).isReadOperation &&
    mayHaveLandedWrite(outcomeExchangeOf(login)) &&
    isOneSequence(snapshot, steps) &&
    isHandedOver(snapshot, steps, target)
  )
}

/** The account `probe` handed over, or `null`: the round attests none, or its exchanges do not bear the attestation out. */
export function credentialTakeoverEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): CredentialTakeoverWitness | null {
  const takeovers = (snapshot.jarTakeovers ?? []).filter(
    t => t.probeExchangeId === probe.exchangeId,
  )
  if (takeovers.length === 0) return null
  if (decodedRequestOf(probe).isReadOperation || !mayHaveLandedWrite(outcomeExchangeOf(probe)))
    return null
  const takeover = takeovers.find(t => {
    const steps = ceremonyOf(snapshot, probe, t)
    return steps !== null && isWitnessed(snapshot, steps, t.targetPersona)
  })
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
