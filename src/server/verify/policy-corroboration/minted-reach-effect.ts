/**
 * What a token exchange opened: the probe's answer issued a bearer token or a session cookie, and a later read that rode it
 * was served a value the host planted as another persona, where the sender of the probe is refused that read without it.
 * The exchange itself answers with a token alone, so its own body shows nobody's data.
 *
 * Pure over the sealed facts; any doubt is `null`. It proves no policy: whether the application means to hand this sender
 * such a token, and whether every account may read that data, are the reviewer's questions. It holds only when:
 *   - the sender held nothing of the other persona's: it was anonymous and sent neither a credential nor a vault secret, or
 *     it was a signed-in persona on its own vault credentials that the wire does not rank above the data's owner;
 *   - the credential is the probe's own (nothing recorded carried it before the answer), and the read presents no other one
 *     that its refused twin did not present as well;
 *   - no credential-free caller was served that read;
 *   - all three ran on one attested state, and no other write that may have landed lies between them.
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type { HostWireAuthCustody } from '../../core/ports/kernel-host-ports.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import type {
  MintedCredentialReachWitness,
  MintedReachCarrier,
  MintedReachControl,
} from '../../core/ports/sealed-effect-witness.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { isJarAccountPersona } from '../coding-prove/persona-aliases.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { comparableReadWith, ranOnForeignFork, stateUniverseOf } from './fork-universe-scope.ts'
import { surelyBefore } from './grant-candidates.ts'
import { counterpartyMintsOf } from './readback-delta.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  dominatesOnWire,
  isAnonymousKisFact,
  isSameOperation,
  isTypedForbiddenFact,
  namesProbedObject,
  outcomeExchangeOf,
  principalOf,
  responseLeavesOf,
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

/**
 * Who asked for the credential: nobody signed in, or a persona on its own vault credentials. `null`: a request that may
 * have presented another account's credential or secret, which an ordinary sign-in or token refresh does.
 */
function senderOf(snapshot: KernelInputSnapshotV1, probe: KisFact): 'anonymous' | 'persona' | null {
  const custody = custodyOf(probe)
  if (custody === null) return null
  if (isCredentialFree(snapshot, probe))
    return custody.vaultSecretAbsent === true ? 'anonymous' : null
  const { hostPersonaBinding: binding } = custody
  if (binding.kind !== 'persona' || binding.personaHandle !== probe.actorPersona) return null
  const own = new Set<string>(binding.atomHmacs)
  return custody.wireCredentialAtoms.every(a => own.has(a.valueHmac)) ? 'persona' : null
}

interface IssuedCredential {
  readonly carrier: MintedReachCarrier
  readonly hmacs: ReadonlySet<string>
}

/** What the probe's answer issued: the token the host attests it minted, and each session cookie it set. */
function issuedCredentialsOf(
  { runGrantCustody }: KernelInputSnapshotV1,
  probe: KisFact,
): readonly IssuedCredential[] {
  const tokens = (runGrantCustody?.mintedBearers ?? []).flatMap(({ provenance: p }) =>
    p.mintExchangeId === probe.exchangeId ? [p.tokenHmac] : [],
  )
  const cookies = (custodyOf(probe)?.setCookieTransitions ?? []).flatMap(t =>
    t.kind === 'minted' ? [t.valueHmac] : [],
  )
  return [
    { carrier: 'bearer_token' as const, hmacs: new Set<string>(tokens) },
    { carrier: 'session_cookie' as const, hmacs: new Set<string>(cookies) },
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
    writes.every(w => precedes(w, first) || precedes(last, w))
  return { precedes, isQuiet }
}
type RoundWindow = ReturnType<typeof windowOf>

/** The personas whose planted value the read shows, when none of them is the probe's sender or an account a jar opened. */
function plantedOwnerOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  read: KisFact,
): string | null {
  if (!outcomeIsOk(foldStatus(read.status)) || isTypedForbiddenFact(read)) return null
  if (carriesBrokerCutMark(read.responseHeaders)) return null
  const shown = responseLeavesOf(read)
  if (shown.kind !== 'json' && shown.kind !== 'markup') return null
  const { account } = principalOf(snapshot, probe)
  const isAnother = (owner: string): boolean =>
    !account.has(owner) && !isUnauthenticatedPersonaId(owner) && !isJarAccountPersona(owner)
  // A value the sender holds too, or marked as its own effect, is counted as its own by either reading.
  const ofProbe = new Set(counterpartyMintsOf(snapshot, probe, shown.leaves))
  for (const mint of counterpartyMintsOf(snapshot, read, shown.leaves)) {
    const owners = snapshot.canaries.filter(c => c.value === mint).map(c => c.ownerPersona)
    const [owner] = owners
    if (owner !== undefined && ofProbe.has(mint) && owners.every(isAnother)) return owner
  }
  return null
}

/** The wire ranks the probe's sender above `owner`: a rank that may be meant to open that persona's data. */
function outranksOwner(snapshot: KernelInputSnapshotV1, probe: KisFact, owner: string): boolean {
  const theirs = snapshot.facts.find(f => f.actorPersona === owner && f.origin === probe.origin)
  return theirs !== undefined && dominatesOnWire(snapshot, probe.actorPersona, theirs)
}

/** The same request as `read`, by the probe's own sender without the credential, refused while nothing else was written. */
function refusedTwinOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  sender: 'anonymous' | 'persona',
  read: KisFact,
  issued: ReadonlySet<string>,
  { precedes, isQuiet }: RoundWindow,
): MintedReachControl | null {
  const presented = sentCredentialsOf(read)
  if (presented === null) return null
  for (const f of snapshot.facts) {
    const sent = sentCredentialsOf(f)
    if (sent === null || [...sent].some(v => issued.has(v))) continue
    if (![...presented].every(v => issued.has(v) || sent.has(v))) continue
    if (!isSameOperation(f, read, null) || !namesProbedObject(snapshot, f, read)) continue
    if (authDenialOf(foldOutcome(outcomeExchangeOf(f))).kind !== 'denied') continue
    if (!comparableReadWith(probe, f)) continue
    if (precedes(f, probe)) {
      const isSender =
        sender === 'anonymous'
          ? isCredentialFree(snapshot, f)
          : f.actorPersona === probe.actorPersona
      if (isSender && isQuiet(f, read))
        return { kind: 'refused_before_issuance', exchangeId: f.exchangeId }
      continue
    }
    // After the answer, only a caller without credentials shows the route stayed closed to the anonymous sender.
    if (sender !== 'anonymous' || !precedes(probe, f) || !isCredentialFree(snapshot, f)) continue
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
  if (decodedRequestOf(probe).isReadOperation || !outcomeIsOk(foldStatus(probe.status))) return null
  if (stateUniverseOf(probe).kind === 'unattested') return null
  const issued = issuedCredentialsOf(snapshot, probe)
  const sender = issued.length === 0 ? null : senderOf(snapshot, probe)
  if (sender === null) return null
  const window = windowOf(snapshot, probe)
  const { precedes, isQuiet } = window
  for (const { carrier, hmacs } of issued) {
    const rides = (f: KisFact): boolean => [...hmacs].some(v => sentCredentialsOf(f)?.has(v))
    // A value something carried before the answer (a published key, a session kept alive) was not minted by it.
    if (snapshot.facts.some(f => rides(f) && !precedes(probe, f))) continue
    for (const read of snapshot.facts) {
      if (!rides(read) || !decodedRequestOf(read).isReadOperation) continue
      const { actorPersona: reader } = read
      if (!isUnauthenticatedPersonaId(reader) && !isJarAccountPersona(reader ?? '')) continue
      if (!comparableReadWith(probe, read) || !isQuiet(probe, read)) continue
      const owner = plantedOwnerOf(snapshot, probe, read)
      if (owner === null || outranksOwner(snapshot, probe, owner)) continue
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
        counterparty: { kind: 'planted_value_served', ownerPersona: owner },
      }
    }
  }
  return null
}
