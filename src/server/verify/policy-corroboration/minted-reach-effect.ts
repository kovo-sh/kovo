/**
 * What a token exchange opened: the probe's answer issued a bearer token or a session cookie, and a later request that rode
 * it reached another persona, where the sender of the probe is refused that request without it. A read was served a value the
 * host planted as that persona, or that persona's own account (`attested-account-opened.ts`); a write changed or deleted a
 * record of that persona's (`minted-write-reach.ts`).
 * The exchange itself answers with a token alone, so its own body shows nobody's data.
 *
 * Pure over the sealed facts; any doubt is `null`. It proves no policy: whether the application means to hand this sender
 * such a token, and whether every account may read that data, are the reviewer's questions. It holds only when:
 *   - the sender held nothing of the other persona's. It was anonymous and sent neither a credential nor a vault secret; or
 *     its signed-out jar held only cookies the target had handed it, was refused that read under them, and sent no vault
 *     secret on any hop (an ordinary sign-in does); or it was a signed-in persona on its own vault credentials that the
 *     wire does not rank above the data's owner;
 *   - the credential is the probe's own (nothing recorded carried it before the answer), and the read presents no other one
 *     that its refused twin did not present as well;
 *   - no credential-free caller was served that request;
 *   - all three ran on one attested state, and no other write that may have landed lies between them.
 */
import { assertNever } from '../../run-status.ts'
import type { HostWireAuthCustody } from '../../core/ports/kernel-host-ports.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import type {
  MintedCredentialReachWitness,
  MintedReachCarrier,
  MintedReachControl,
  MintedReachCounterparty,
} from '../../core/ports/sealed-effect-witness.ts'
import { reachedPersonaOf } from '../../core/ports/sealed-effect-witness.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { isJarAccountPersona } from '../coding-prove/persona-aliases.ts'
import {
  jarValuesOf,
  preProbeJarStandingOf,
  type JarHopCustody,
  type PreProbeJarStanding,
} from '../coding-prove/prove-pre-probe-jar-standing.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { attestedAccountOpenedBy } from './attested-account-opened.ts'
import { servedLeavesOf } from './credential-takeover-effect.ts'
import { changedRecordOf, isSameWrite } from './minted-write-reach.ts'
import { comparableReadWith, ranOnForeignFork, stateUniverseOf } from './fork-universe-scope.ts'
import { surelyBefore } from './grant-candidates.ts'
import { counterpartyMintsOf } from './readback-delta.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  dominatesOnWire,
  isAnonymousKisFact,
  isSameOperation,
  namesProbedObject,
  outcomeExchangeOf,
  principalOf,
  servesProbeAnonymously,
  statusMayHaveLanded,
} from './wire-facts.ts'

const custodyOf = ({ wireAuthCustody: wire }: KisFact): HostWireAuthCustody | null =>
  wire?.kind === 'projected' ? wire.custody : null

/** The credentials `f` sent; `null`: not recorded. */
function sentCredentialsOf(f: KisFact): ReadonlySet<string> | null {
  const custody = custodyOf(f)
  return custody === null ? null : new Set(custody.wireCredentialAtoms.map(a => a.valueHmac))
}

/** Sent under no account and with no credential but the cookies any visitor is handed. */
function isCredentialFree(snapshot: KernelInputSnapshotV1, f: KisFact): boolean {
  const custody = custodyOf(f)
  if (custody === null || !isAnonymousKisFact(snapshot, f)) return false
  const guest = new Set<string>(custody.guestAtomHmacs ?? [])
  return custody.wireCredentialAtoms.every(a => guest.has(a.valueHmac))
}

const jarHopOf = (f: KisFact): JarHopCustody => ({
  exchangeId: f.exchangeId,
  custody: custodyOf(f),
})

/** The cookie values the answer of `f` set. */
const setCookiesOf = (f: KisFact): readonly string[] =>
  (custodyOf(f)?.setCookieTransitions ?? []).flatMap(t =>
    t.kind === 'minted' ? [t.valueHmac] : [],
  )

const isSignedOutOrJar = ({ actorPersona: who }: KisFact): boolean =>
  isUnauthenticatedPersonaId(who) || isJarAccountPersona(who ?? '')

const wasRefused = (f: KisFact): boolean =>
  authDenialOf(foldOutcome(outcomeExchangeOf(f))).kind === 'denied'

/**
 * Every exchange that shares a cookie with `probe`, directly or through one another: the capsule names no jar, so what one
 * answer set and another request sent ties them. A persona's own requests never ride such a jar. A cookie value two jars
 * share joins both, which only asks more hops to be free of vault secrets.
 */
function cookieJarOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly KisFact[] {
  const jar = new Set<KisFact>()
  const values = new Set<string>()
  const join = (f: KisFact): void => {
    jar.add(f)
    for (const v of [...(sentCredentialsOf(f) ?? []), ...setCookiesOf(f)]) values.add(v)
  }
  join(probe)
  const others = snapshot.facts.filter(isSignedOutOrJar)
  const isTied = (f: KisFact): boolean =>
    !jar.has(f) && [...(sentCredentialsOf(f) ?? []), ...setCookiesOf(f)].some(v => values.has(v))
  for (let next = others.find(isTied); next !== undefined; next = others.find(isTied)) join(next)
  return [...jar]
}

/** What the signed-out jar of `probe` held before it (`null`: a cookie nothing recorded set, or no standing). */
function preAuthJarOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  precedes: RoundWindow['precedes'],
): PreProbeJarStanding | null {
  const jar = cookieJarOf(snapshot, probe)
  const earlier = jar.filter(f => precedes(f, probe))
  const handed = new Set(earlier.flatMap(setCookiesOf))
  const held = custodyOf(probe)?.wireCredentialAtoms ?? []
  if (!held.every(a => handed.has(a.valueHmac))) return null
  const denied = earlier.filter(f => wasRefused(f) && decodedRequestOf(f).isReadOperation)
  return preProbeJarStandingOf(held, jar.map(jarHopOf), denied.map(jarHopOf))
}

/** Who asked for the credential: nobody signed in, or a persona on its own vault credentials. */
type MintSender =
  | { readonly kind: 'anonymous'; readonly standing: PreProbeJarStanding }
  | { readonly kind: 'persona' }

/** `null`: a request that may have presented another account's credential or secret, as an ordinary sign-in does. */
function senderOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { precedes }: RoundWindow,
): MintSender | null {
  const custody = custodyOf(probe)
  if (custody === null) return null
  if (isCredentialFree(snapshot, probe))
    return custody.vaultSecretAbsent === true
      ? { kind: 'anonymous', standing: { kind: 'credential_free' } }
      : null
  if (isAnonymousKisFact(snapshot, probe)) {
    const standing = preAuthJarOf(snapshot, probe, precedes)
    return standing === null ? null : { kind: 'anonymous', standing }
  }
  const { hostPersonaBinding: binding } = custody
  if (binding.kind !== 'persona' || binding.personaHandle !== probe.actorPersona) return null
  const own = new Set<string>(binding.atomHmacs)
  return custody.wireCredentialAtoms.every(a => own.has(a.valueHmac)) ? { kind: 'persona' } : null
}

interface IssuedCredential {
  readonly carrier: MintedReachCarrier
  readonly hmacs: ReadonlySet<string>
}

/**
 * What the probe's answer issued: the token the host attests a served write minted, and each session cookie an answer set
 * that nothing sent before it. A sign-in may set its cookie on a redirect, or answer a `GET` (an SSO callback).
 */
function issuedCredentialsOf(
  { runGrantCustody, facts }: KernelInputSnapshotV1,
  probe: KisFact,
  { precedes }: RoundWindow,
): readonly IssuedCredential[] {
  if (!statusMayHaveLanded(probe.status)) return []
  const isServedWrite =
    !decodedRequestOf(probe).isReadOperation && outcomeIsOk(foldStatus(probe.status))
  const tokens = (runGrantCustody?.mintedBearers ?? []).flatMap(({ provenance: p }) =>
    isServedWrite && p.mintExchangeId === probe.exchangeId ? [p.tokenHmac] : [],
  )
  // A value something sent before the answer (a published key, a session kept alive) was not minted by it.
  const sentBefore = new Set(
    facts.flatMap(f => (precedes(probe, f) ? [] : [...(sentCredentialsOf(f) ?? [])])),
  )
  const fresh = (values: readonly string[]) => new Set(values.filter(v => !sentBefore.has(v)))
  return [
    { carrier: 'bearer_token' as const, hmacs: fresh(tokens) },
    { carrier: 'session_cookie' as const, hmacs: fresh(setCookiesOf(probe)) },
  ].filter(({ hmacs }) => hmacs.size > 0)
}

/** The recorded order of the capsule, and whether another write may have run between two of its exchanges. */
function windowOf(snapshot: KernelInputSnapshotV1, probe: KisFact) {
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const precedes = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  const writes = snapshot.facts.filter(
    f =>
      f !== probe &&
      !decodedRequestOf(f).isReadOperation &&
      statusMayHaveLanded(f.status) &&
      !ranOnForeignFork(f, [probe]),
  )
  const isQuiet = (first: KisFact, last: KisFact): boolean =>
    writes.every(w => w === first || w === last || precedes(w, first) || precedes(last, w))
  return { precedes, isQuiet }
}
type RoundWindow = ReturnType<typeof windowOf>

/** Whether a persona is neither the probe's sender nor an account a jar opened. */
function isAnotherThan(snapshot: KernelInputSnapshotV1, probe: KisFact): (who: string) => boolean {
  const { account } = principalOf(snapshot, probe)
  return who => !account.has(who) && !isUnauthenticatedPersonaId(who) && !isJarAccountPersona(who)
}

/** The persona whose planted value the read shows, when every holder of that value is another one (`isAnotherThan`). */
function plantedOwnerOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  read: KisFact,
): string | null {
  const shown = servedLeavesOf(read)
  if (shown === null) return null
  const isAnother = isAnotherThan(snapshot, probe)
  // A value the sender holds too, or marked as its own effect, is counted as its own by either reading.
  const ofProbe = new Set(counterpartyMintsOf(snapshot, probe, shown))
  for (const mint of counterpartyMintsOf(snapshot, read, shown)) {
    const owners = snapshot.canaries.filter(c => c.value === mint).map(c => c.ownerPersona)
    const [owner] = owners
    if (owner !== undefined && ofProbe.has(mint) && owners.every(isAnother)) return owner
  }
  return null
}

/** The cookies and tokens `f` sent are exactly the ones `probe` did. */
function sentSameCredentials(f: KisFact, probe: KisFact): boolean {
  const [mine, theirs] = [sentCredentialsOf(f), sentCredentialsOf(probe)]
  return (
    mine !== null &&
    theirs !== null &&
    mine.size === theirs.size &&
    [...mine].every(v => theirs.has(v))
  )
}

/**
 * The probe's own request, refused to a signed-out caller while nothing else was written. It carried the very cookies the
 * probe did, a visitor's included: a cookie an access code earned earlier may be what let the probe in.
 */
const refusalsOfProbe = (
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { precedes, isQuiet }: RoundWindow,
): readonly KisFact[] =>
  snapshot.facts.filter(
    f =>
      f !== probe &&
      f.path === probe.path &&
      isSameOperation(f, probe, snapshot.opId) &&
      wasRefused(f) &&
      isSignedOutOrJar(f) &&
      sentSameCredentials(f, probe) &&
      comparableReadWith(probe, f) &&
      ((precedes(f, probe) && isQuiet(f, probe)) || (precedes(probe, f) && isQuiet(probe, f))),
  )

/** The wire ranks the probe's sender above `owner`: a rank that may be meant to open that persona's data. */
function outranksOwner(snapshot: KernelInputSnapshotV1, probe: KisFact, owner: string): boolean {
  const theirs = snapshot.facts.find(f => f.actorPersona === owner && f.origin === probe.origin)
  return theirs !== undefined && dominatesOnWire(snapshot, probe.actorPersona, theirs)
}

/**
 * The same request as `read` (the read or write that rode the credential), by the probe's own sender without the
 * credential, refused while nothing else was written.
 */
function refusedTwinOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  sender: MintSender,
  read: KisFact,
  issued: ReadonlySet<string>,
  { precedes, isQuiet }: RoundWindow,
): MintedReachControl | null {
  const presented = sentCredentialsOf(read)
  if (presented === null) return null
  /** Whether `f`, sent before the answer, is the probe's sender as it stood then. */
  const isSender = (f: KisFact): boolean => {
    if (sender.kind === 'persona') return f.actorPersona === probe.actorPersona
    const { standing } = sender
    switch (standing.kind) {
      case 'credential_free':
        return isCredentialFree(snapshot, f)
      case 'unprivileged_pre_auth_jar':
        return standing.preProbeDeniedReadIds.has(f.exchangeId)
      default:
        return assertNever(standing, 'PreProbeJarStanding')
    }
  }
  const isPreAuthJar =
    sender.kind === 'anonymous' && sender.standing.kind === 'unprivileged_pre_auth_jar'
  const isCredentialFreeSender =
    sender.kind === 'anonymous' && sender.standing.kind === 'credential_free'
  for (const f of snapshot.facts) {
    const sent = sentCredentialsOf(f)
    if (sent === null || [...sent].some(v => issued.has(v))) continue
    const stoodFor = isPreAuthJar ? jarValuesOf(jarHopOf(f)) : sent
    if (![...presented].every(v => issued.has(v) || stoodFor.has(v))) continue
    if (!isSameOperation(f, read, null) || !namesProbedObject(snapshot, f, read)) continue
    if (!decodedRequestOf(read).isReadOperation && !isSameWrite(f, read)) continue
    if (!wasRefused(f)) continue
    if (!comparableReadWith(probe, f)) continue
    if (precedes(f, probe)) {
      if (isSender(f) && isQuiet(f, read))
        return { kind: 'refused_before_issuance', exchangeId: f.exchangeId }
      continue
    }
    // After the answer, only a caller without credentials shows the route stayed closed to a sender that held none.
    if (!isCredentialFreeSender || !precedes(probe, f) || !isCredentialFree(snapshot, f)) continue
    if (precedes(f, read) || (precedes(read, f) && isQuiet(read, f)))
      return { kind: 'refused_without_credential', exchangeId: f.exchangeId }
  }
  return null
}

/** What the credential `probe` was issued opened of another persona's, or `null` (module doc). */
export function mintedReachEffectOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): MintedCredentialReachWitness | null {
  if (stateUniverseOf(probe).kind === 'unattested') return null
  const window = windowOf(snapshot, probe)
  const issued = issuedCredentialsOf(snapshot, probe, window)
  const sender = issued.length === 0 ? null : senderOf(snapshot, probe, window)
  if (sender === null) return null
  const { isQuiet } = window
  const plantedIn = (read: KisFact): MintedReachCounterparty | null => {
    const ownerPersona = plantedOwnerOf(snapshot, probe, read)
    return ownerPersona === null ? null : { kind: 'planted_value_served', ownerPersona }
  }
  // Only a sender with no account and no vault secret (`senderOf`) can have signed in by a name alone.
  const refusals = sender.kind === 'anonymous' ? refusalsOfProbe(snapshot, probe, window) : []
  const accountIn = (read: KisFact): MintedReachCounterparty | null =>
    attestedAccountOpenedBy(snapshot, probe, read, refusals)
  const changedBy = (write: KisFact): MintedReachCounterparty | null =>
    changedRecordOf(snapshot, write, isAnotherThan(snapshot, probe))
  const reachBy = (
    { carrier, hmacs }: IssuedCredential,
    counterpartyIn: (read: KisFact) => MintedReachCounterparty | null,
  ): MintedCredentialReachWitness | null => {
    const rides = (f: KisFact): boolean => [...hmacs].some(v => sentCredentialsOf(f)?.has(v))
    for (const read of snapshot.facts) {
      if (!rides(read) || !isSignedOutOrJar(read)) continue
      if (!comparableReadWith(probe, read) || !isQuiet(probe, read)) continue
      const counterparty = counterpartyIn(read)
      if (counterparty === null) continue
      if (outranksOwner(snapshot, probe, reachedPersonaOf(counterparty))) continue
      const isPublic = snapshot.facts.some(
        f =>
          f.path === read.path &&
          isSameOperation(f, read, null) &&
          servesProbeAnonymously(snapshot, f, read),
      )
      if (isPublic) continue
      const control = refusedTwinOf(snapshot, probe, sender, read, hmacs, window)
      if (control === null) continue
      return {
        kind: 'minted_credential_reach',
        probeExchangeId: probe.exchangeId,
        carrier,
        readExchangeId: read.exchangeId,
        control,
        counterparty,
      }
    }
    return null
  }
  // A planted value says more than a name, so it is looked for in every read first. Neither reads the answer of a write.
  for (const counterpartyIn of [plantedIn, accountIn, changedBy])
    for (const credential of issued) {
      const reach = reachBy(credential, counterpartyIn)
      if (reach !== null) return reach
    }
  return null
}
