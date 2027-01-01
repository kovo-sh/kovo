/**
 * COUNCIL-ARM-IDENTITY W1-EGRESS (Seam Edge E1): the broker mints ONE `HostArmIdentity` per exchange at egress, from
 * the same pre-redaction wire-auth projection (`projectWireAuthCustody`) and under the same run-scoped HMAC key, so
 * the kernel relates two arms over sealed host custody instead of re-deriving identity from header strings.
 *
 * Every credential atom on the wire carries its host custody source (never a cookie / header name rule):
 * - `persona_vault`: the exact value the hop's persona vault put on that carrier (the atom's `pre_run_vault` stamp),
 *   or the jar's server rotation of that vault cookie which superseded it on the merge (`jarCookieSupersedesVault`);
 * - `jar_entry`: a cookie whose exact value the hop's session jar supplied on the final cookie merge (`guest`: the
 *   DJ-7 S2 `ephemeral_guest` provenance stamp); a host cookie slot swap's stand-in is never jar custody;
 * - `caller_supplied`: every other header / cookie value (`observedInRun`: the exact value already rode or was minted
 *   on this run's wire before this exchange).
 *
 * A persona companion header the broker itself injected beside the vault credential (`companionHeaders`, riding with
 * exactly the injected value) is custody-injected but never principal-bearing (systemic-419433a6de): two personas
 * sharing one static app key are still two principals. It is no caller credential, and it enters neither the arm's
 * atoms nor its principal's `vaultAtomHmacs`, so it never collapses two disjoint persona vaults into one. A caller's
 * own value under that name stays a `caller_supplied` atom (fail closed), and a companion alone never names a persona.
 *
 * The principal is `persona` when vault atoms ride with no caller credential beside them, `caller_principal` when a
 * caller credential carries the request without vault custody (a caller-supplied credential header or cookie, a host
 * cookie slot swap's stand-in, or a broker `authMutation`), and `anonymous` otherwise. Anything the host cannot
 * attribute fails closed to `unattested`: a persona hop with no vault atom or with a caller credential beside its vault
 * atoms, one that sent a cookie that may be a visitor's in a vault cookie's place (`sendsUnprovenCookie`), or a query atom (query custody is selected by value only).
 *
 * The arm's negotiation plane (`Accept`, `Accept-Language`) is read from the hop's final wire headers: the outbound
 * plane after the transport's header-profile gap fill (`fillHeaderProfileGaps`), so a profile-filled `Accept` is
 * minted exactly as it rode. Per wire hop: every followed redirect hop mints its own identity from the bytes that hop
 * sent (`mintRedirectHopArmIdentity`, before the broker advances), and the exchange keeps one identity only when every
 * hop's identity equals the final hop's (observation clocks aside); otherwise `redirect_hops_differ`, so a
 * persona `GET -> 302` cross-origin or a `302 -> /login` hop never binds its identity to the original request line.
 * The raw record then passes the port's fail-closed codec (`freezeHostArmIdentity`), so duplicates and malformed
 * shapes decode to `unattested` exactly as a recorded identity would on hydration.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { headerCI } from '../../core/http/header-read.ts'
import {
  freezeHostArmIdentity,
  isProactiveNegotiationName,
  type ArmIdentityUnattestedReason,
  type ArmNegotiationLine,
  type AttestedWireAtom,
  type HostArmIdentity,
  type PersonaHandle,
  type WireAtomSource,
} from '../../core/ports/arm-identity-port.ts'
import type { NamedSecret } from '../../redact.ts'
import { isRoundEphemeralJarSessionKey } from './broker-jar-csrf-preflight.ts'
import type { LowerCaseHeaders } from '../egress/wire-header-value.ts'
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import { sendsUnprovenCookie } from './broker-jar-vault-write.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'
import {
  canonicalizeUniqueHeaders,
  fillHeaderProfileGaps,
  type HeaderProfile,
  TransportConfigError,
} from './transport-config.ts'
import {
  type BrokerWireAuthCustody,
  noteRenewedCookies,
  projectWireAuthCustody,
  type VaultStampedAtom,
  vaultCredentialValuesOf,
  type WireAuthCustody,
  type WireAuthCustodyInput,
  type WireAuthJar,
  wireCredentialAtomsOf,
} from './wire-auth-atoms.ts'
import type { PersonaRequest } from './renewed-cookie-lineage.ts'

/** Storage event: the broker minted one exchange's arm identity (E1 live-trace counter; kinds and counts only). */
export const ARM_IDENTITY_PROJECTED_EVENT = 'broker.arm_identity.projected'

/** One finalized exchange's wire-auth projection plus the arm identity minted from it. */
export interface HopWireAuthProjection {
  readonly wireAuth: WireAuthCustody
  readonly armIdentity: Readonly<HostArmIdentity>
}

/** The hop facts the projection reads (the hop's own state; `tenant`: the host grant's persona tenant). */
export interface HopWireAuthInput {
  readonly s: Pick<
    ExchangeHopState,
    | 'outboundHeaders'
    | 'url'
    | 'wireCredentialProvenance'
    | 'includePersona'
    | 'personaHandle'
    | 'personaHeaders'
    | 'vaultCookies'
    | 'vaultCookieScopes'
    | 'heldCookieNames'
    | 'companionHeaders'
    | 'hopCookieLineage'
    | 'livenessAblatedAtomHmac'
    | 'sessionStanding'
    | 'sessionVerifiedAlive'
    | 'isMadeUpTwin'
    | 'jar'
    | 'response'
  >
  readonly req: Pick<
    BrokerHttpRequest,
    | 'session'
    | 'hostCookieSlotSwap'
    | 'hostOnlyVaultAtom'
    | 'hostOmitCredentialAtoms'
    | 'hostOmitCookieValues'
  >
  /** What the hop sent, as the renewed cookie ledger reads it. */
  readonly request: PersonaRequest
  readonly secrets: readonly NamedSecret[]
  readonly rawResponseHeaders: IncomingHttpHeaders
  readonly nowMs: number
  readonly tenant: string | null
  /** The transport's header profile (`undefined`: none): its gap fill is part of the hop's final wire headers. */
  readonly headerProfile: HeaderProfile | undefined
}

/**
 * Project one finalized exchange's wire-auth custody (`projectWireAuthCustody`) and mint its arm identity under the
 * same run key, then emit {@link ARM_IDENTITY_PROJECTED_EVENT}. `redirectHops`: the identities every earlier followed
 * hop of the exchange minted ({@link mintRedirectHopArmIdentity}); the exchange keeps the final hop's identity only when
 * every one of them equals it. A closed or failing event sink never alters the exchange.
 */
export function projectHopWireAuth(
  custody: BrokerWireAuthCustody,
  store: SecondOrderStore | undefined,
  runKey: string,
  hop: HopWireAuthInput,
  redirectHops: readonly Readonly<HostArmIdentity>[],
): HopWireAuthProjection {
  const tick = custody.openObservation(runKey)
  const input = wireAuthInputOf(hop, redirectHops.length > 0)
  const sent = projectWireAuthCustody(custody, store, runKey, input)
  const withheld = hop.s.livenessAblatedAtomHmac
  const wireAuth = withheld ? { ...sent, livenessAblatedAtomHmac: withheld } : sent
  const observed = (hmac: AttestedWireAtom['valueHmac']) =>
    custody.observedBefore(runKey, hmac, tick)
  const final = mintArmIdentity(custody, runKey, observed, hop, wireAuth.wireCredentialAtoms)
  const armIdentity = acrossRedirectHops(redirectHops, final)
  emitArmIdentityProjected(store, runKey, armIdentity)
  return { wireAuth, armIdentity }
}

/**
 * One followed redirect hop's arm identity, minted from the bytes that hop sent before the broker advances to the
 * next one. It files what the hop did to the persona's renewed session (the final projection never sees this response)
 * and nothing else: no observation tick, provenance note or event; `observedInRun` is a clock fact the hop comparison
 * never reads, so it stays `false` here.
 */
export function mintRedirectHopArmIdentity(
  custody: BrokerWireAuthCustody,
  runKey: string,
  hop: HopWireAuthInput,
): Readonly<HostArmIdentity> {
  // The hop answered a redirect, which never extends a lineage, wherever it stood in the chain.
  const input = wireAuthInputOf(hop, true)
  const atoms = wireCredentialAtomsOf(custody, runKey, input)
  noteRenewedCookies(custody, runKey, input, atoms)
  return mintArmIdentity(custody, runKey, () => false, hop, atoms)
}

/** `inRedirectChain`: the hop answered, or was reached by, a followed redirect. */
function wireAuthInputOf(hop: HopWireAuthInput, inRedirectChain: boolean): WireAuthCustodyInput {
  const { s, req } = hop
  const prov = s.wireCredentialProvenance
  return {
    outboundHeaders: s.outboundHeaders,
    // A custom header carrying a redeemed token is a credential atom like any vault-attested one.
    attestedHeaderNames: [...prov.vaultHeaderNames, ...prov.callerAuthHeaderNames],
    url: s.url,
    secrets: hop.secrets,
    rawResponseHeaders: hop.rawResponseHeaders,
    nowMs: hop.nowMs,
    vault: vaultCredentialValuesOf({
      ...{ includePersona: s.includePersona, personaHandle: s.personaHandle },
      personaHeaderValue: name => headerCI(s.personaHeaders, name),
      ...{ vaultCookies: s.vaultCookies, provenance: prov },
    }),
    jar: wireAuthJarOf(hop, inRedirectChain),
    callerAuthHeaderNames: prov.callerAuthHeaderNames,
    authMutated: prov.authMutated,
    hostCookieSlotSwapped: req.hostCookieSlotSwap !== undefined,
  }
}

/** The jar the hop rode. DJ-7 S2: a round control / closure jar stamps guest cookies by provenance (never by name). */
function wireAuthJarOf(
  { s, req, request }: HopWireAuthInput,
  inRedirectChain: boolean,
): WireAuthJar {
  if (req.session !== undefined && isRoundEphemeralJarSessionKey(req.session))
    return { kind: 'round_ephemeral', session: req.session }
  if (!s.includePersona) return { kind: 'visitor' }
  // An account nobody has renews no session, and a word it shares with the real one is no second holder's.
  if (!s.personaHandle || !s.jar || s.isMadeUpTwin) return { kind: 'other' }
  // The app may need a cookie the host left out by value, so a `401` there says nothing of the session. Any other answer
  // is the persona's own, and the hop is never read as altered.
  const isPartialRefusal = req.hostOmitCookieValues !== undefined && s.response.status === 401
  return {
    kind: 'persona_store',
    personaHandle: s.personaHandle,
    jarId: s.jar.jarKey,
    vaultCookies: s.vaultCookies,
    vaultCookieScopes: s.vaultCookieScopes,
    jarCookieNames: s.wireCredentialProvenance.jarCookieNames,
    credentialsWithheld:
      req.hostOnlyVaultAtom !== undefined ||
      req.hostOmitCredentialAtoms !== undefined ||
      (request.kind === 'companion_proof' && request.rides !== 'renewed'),
    request: isPartialRefusal ? { kind: 'companion_proof', rides: 'partial' } : request,
    status: s.response.status,
    sessionVerifiedAlive: s.sessionVerifiedAlive,
    inRedirectChain,
    heldCookieNames: s.heldCookieNames,
    standing: s.sessionStanding,
  }
}

const unattested = (reason: ArmIdentityUnattestedReason): Readonly<HostArmIdentity> =>
  freezeHostArmIdentity({ kind: 'unattested', reason })

type AttestedArmIdentity = Extract<HostArmIdentity, { readonly kind: 'attested' }>

/**
 * One attested hop identity as a comparable token: domain, principal, every atom (carrier, name, value HMAC, custody
 * source sans observation clock) and the negotiation plane. A hop's method / target / body differ across a followed
 * redirect by construction (a `303` rewrites to a bodyless `GET`, every hop has its own target), so the token never
 * compares the request line itself: it compares exactly the identity-bearing parts of it, the `query` / `body` carrier
 * atoms (a body credential a `303` dropped, or a query credential the next target lacks, differs) beside every header /
 * cookie atom. Any per-hop credential difference therefore reads `redirect_hops_differ`, never a merged identity.
 */
function hopIdentityKey(id: AttestedArmIdentity): string {
  const source = (a: AttestedWireAtom) =>
    a.source.kind === 'caller_supplied' ? { kind: a.source.kind } : a.source
  const atoms = id.atoms
    .map(a => JSON.stringify([a.carrier, a.name, a.valueHmac, source(a)]))
    .sort()
  const lines = id.negotiation.map(l => JSON.stringify([l.name, l.valueHmac])).sort()
  return JSON.stringify([id.kind, id.domain, id.principal, atoms, lines])
}

/**
 * A hop identity the redirect comparison can read: `attested`, or the fail-closed `unattested` it carries. The broker
 * never mints the version-gated `legacy_pre_w1` marker (only a pre-W1 KIS decode does), so one here is malformed.
 */
function attestedHop(
  id: Readonly<HostArmIdentity>,
): AttestedArmIdentity | Extract<HostArmIdentity, { readonly kind: 'unattested' }> {
  switch (id.kind) {
    case 'attested':
    case 'unattested':
      return id
    case 'legacy_pre_w1':
      return { kind: 'unattested', reason: 'malformed_record' }
    default:
      return assertNeverIdentity(id)
  }
}

function assertNeverIdentity(id: never): never {
  throw new TypeError(`unhandled HostArmIdentity variant: ${JSON.stringify(id)}`)
}

/** The exchange's identity: the final hop's, when every earlier followed hop sent under the same identity. */
function acrossRedirectHops(
  redirectHops: readonly Readonly<HostArmIdentity>[],
  finalHop: Readonly<HostArmIdentity>,
): Readonly<HostArmIdentity> {
  const final = attestedHop(finalHop)
  if (final.kind === 'unattested') return unattested(final.reason)
  const finalKey = hopIdentityKey(final)
  for (const raw of redirectHops) {
    const hop = attestedHop(raw)
    if (hop.kind === 'unattested') return unattested(hop.reason)
    if (hopIdentityKey(hop) !== finalKey) return unattested('redirect_hops_differ')
  }
  return finalHop
}

/**
 * The hop's proactive negotiation lines as they rode the wire, read off the header section the transport itself builds
 * (c60-37d01e6e7f): the outbound headers through the transport's one canonical merge (`canonicalizeUniqueHeaders`, the
 * exact name / value grammar and case-insensitive uniqueness both H1 and H2 send under), then the header profile's gap
 * fill (`fillHeaderProfileGaps`). `null`: a section the transport refuses to send (a case-variant repeat or an invalid
 * name / value), so no identity is minted from bytes that never rode the wire.
 */
function negotiationPlaneOf(
  custody: BrokerWireAuthCustody,
  runKey: string,
  hop: HopWireAuthInput,
): ArmNegotiationLine[] | null {
  let section: LowerCaseHeaders
  try {
    section = canonicalizeUniqueHeaders(hop.s.outboundHeaders, 'arm identity negotiation plane')
  } catch (err) {
    if (err instanceof TransportConfigError) return null
    throw err
  }
  fillHeaderProfileGaps(section, hop.headerProfile)
  return Object.entries(section).flatMap(([name, value]) =>
    isProactiveNegotiationName(name)
      ? [{ name, valueHmac: custody.bind(runKey, value.trim()) }]
      : [],
  )
}

function mintArmIdentity(
  custody: BrokerWireAuthCustody,
  runKey: string,
  observedInRun: (hmac: AttestedWireAtom['valueHmac']) => boolean,
  hop: HopWireAuthInput,
  wireAtoms: readonly VaultStampedAtom[],
): Readonly<HostArmIdentity> {
  const { s, req } = hop
  const prov = s.wireCredentialProvenance
  // The host mints the handle brand here (the broker's own persona custody); the port codec re-validates the record.
  const persona = s.includePersona && s.personaHandle ? (s.personaHandle as PersonaHandle) : null
  const binding = s.hopCookieLineage?.binding
  const merged = binding?.mergedCookies
  const jarNames = new Set(prov.jarCookieNames)
  const swapped = req.hostCookieSlotSwap?.name
  /** Whether the cookie atom's exact value is the one the hop's jar merge supplied under that name. */
  const jarSupplied = (a: VaultStampedAtom): boolean => {
    const value = a.name === swapped || !jarNames.has(a.name) ? undefined : merged?.get(a.name)
    return value !== undefined && custody.bind(runKey, value.trim()) === a.valueHmac
  }
  /**
   * The server's rotation of this persona's own vault cookie: the hop's vault holds the name, yet the jar merge
   * supplied it instead (`jarCookieSupersedesVault`: a `Set-Cookie` minted on a hop that presented the login;
   * one whose cookie is unproven is never attested, below), so the atom stays the persona's vault custody rather than leaving the persona without a vault atom.
   */
  const vaultRotated = (a: VaultStampedAtom): boolean =>
    a.carrier === 'cookie' &&
    s.vaultCookies.has(a.name) &&
    binding !== undefined &&
    !binding.vaultCookieNames.includes(a.name) &&
    jarSupplied(a)
  /**
   * A persona companion header the broker itself injected on this hop (`companionHeaders`), still riding with exactly
   * the injected value: persona session custody beside the vault credential, never a caller credential.
   */
  const companionOnWire = (name: string): boolean => {
    const value = persona === null ? undefined : s.companionHeaders.get(name)
    return value !== undefined && headerCI(s.outboundHeaders, name).trim() === value.trim()
  }
  const companionAtom = (a: VaultStampedAtom): boolean =>
    a.carrier === 'header' &&
    companionOnWire(a.name) &&
    custody.bind(runKey, headerCI(s.outboundHeaders, a.name).trim()) === a.valueHmac
  const sourceOf = (a: VaultStampedAtom): WireAtomSource | null => {
    if (a.vaultOrigin === 'pre_run_vault' && persona !== null)
      return { kind: 'persona_vault', persona }
    if (a.carrier === 'query') return null
    if (persona !== null && vaultRotated(a)) return { kind: 'persona_vault', persona }
    if (a.carrier === 'cookie' && jarSupplied(a))
      return { kind: 'jar_entry', guest: a.jarOrigin === 'ephemeral_guest' }
    return { kind: 'caller_supplied', observedInRun: observedInRun(a.valueHmac) }
  }
  // Beside such a cookie the persona's other credentials do not say who the app takes the request for.
  if (persona !== null && sendsUnprovenCookie(s.hopCookieLineage))
    return unattested('ambiguous_source')
  const atoms: AttestedWireAtom[] = []
  for (const a of wireAtoms) {
    // A broker-injected companion is persona custody but never principal-bearing (module doc): no atom of its own.
    if (persona !== null && companionAtom(a)) continue
    const source = sourceOf(a)
    if (source === null) return unattested('ambiguous_source')
    atoms.push({ carrier: a.carrier, name: a.name, valueHmac: a.valueHmac, source })
  }
  const negotiation = negotiationPlaneOf(custody, runKey, hop)
  if (negotiation === null) return unattested('duplicate_carrier')
  const vaultAtomHmacs = atoms.flatMap(a =>
    a.source.kind === 'persona_vault' ? [a.valueHmac] : [],
  )
  // Every caller-custody credential on the wire (header or cookie atom, a slot swap's stand-in, an auth mutation);
  // a broker-injected persona companion header is persona custody, never a caller credential.
  const callerCredential =
    prov.callerAuthHeaderNames.some(name => !companionOnWire(name)) ||
    prov.authMutated ||
    req.hostCookieSlotSwap !== undefined ||
    atoms.some(a => a.source.kind === 'caller_supplied')
  // A persona hop needs a vault credential atom of its own: a companion header alone never names the persona.
  if (persona !== null && (vaultAtomHmacs.length === 0 || callerCredential))
    return unattested('ambiguous_source')
  const principal =
    persona !== null
      ? { kind: 'persona', handle: persona, tenant: hop.tenant, vaultAtomHmacs }
      : { kind: callerCredential ? 'caller_principal' : 'anonymous' }
  return freezeHostArmIdentity({
    kind: 'attested',
    domain: custody.domain(runKey),
    principal,
    atoms,
    negotiation,
  })
}

function emitArmIdentityProjected(
  store: SecondOrderStore | undefined,
  runKey: string,
  identity: Readonly<HostArmIdentity>,
): void {
  if (!store?.event) return
  try {
    store.event(
      runKey === 'default' ? null : runKey,
      ARM_IDENTITY_PROJECTED_EVENT,
      'Arm identity projected.',
      identity.kind === 'attested'
        ? {
            runId: runKey,
            kind: identity.kind,
            principal: identity.principal.kind,
            atoms: identity.atoms.length,
          }
        : identity.kind === 'unattested'
          ? { runId: runKey, kind: identity.kind, reason: identity.reason }
          : { runId: runKey, kind: identity.kind },
    )
  } catch {
    /* telemetry sink failures never abort the exchange */
  }
}
