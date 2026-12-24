/**
 * COUNCIL-ARM-IDENTITY W1-EGRESS (Seam Edge E1): the broker mints ONE `HostArmIdentity` per exchange at egress, from
 * the same pre-redaction wire-auth projection (`projectWireAuthCustody`) and under the same run-scoped HMAC key, so
 * the kernel relates two arms over sealed host custody instead of re-deriving identity from header strings.
 *
 * Every credential atom on the wire carries its host custody source (never a cookie / header name rule):
 * - `persona_vault`: the exact value the hop's persona vault put on that carrier (the atom's `pre_run_vault` stamp);
 * - `jar_entry`: a cookie whose exact value the hop's session jar supplied on the final cookie merge (`guest`: the
 *   DJ-7 S2 `ephemeral_guest` provenance stamp); a host cookie slot swap's stand-in is never jar custody;
 * - `caller_supplied`: every other header / cookie value (`observedInRun`: the exact value already rode or was minted
 *   on this run's wire before this exchange).
 *
 * The principal is `persona` when vault atoms ride with no caller credential beside them, `caller_principal` when a
 * caller credential carries the request without vault custody (a caller-supplied credential header or cookie, a host
 * cookie slot swap's stand-in, or a broker `authMutation`), and `anonymous` otherwise. Anything the host cannot
 * attribute fails closed to `unattested`: a persona hop with no vault atom or with a caller credential beside its vault
 * atoms, or a query atom (query custody is selected by value only).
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
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'
import { fillHeaderProfileGaps, type HeaderProfile } from './transport-config.ts'
import {
  type BrokerWireAuthCustody,
  projectWireAuthCustody,
  type VaultStampedAtom,
  vaultCredentialValuesOf,
  type WireAuthCustody,
  type WireAuthCustodyInput,
  wireCredentialAtomsOf,
} from './wire-auth-atoms.ts'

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
    | 'hopCookieLineage'
  >
  readonly req: Pick<BrokerHttpRequest, 'session' | 'hostCookieSlotSwap'>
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
  const wireAuth = projectWireAuthCustody(custody, store, runKey, wireAuthInputOf(hop))
  const observed = (hmac: AttestedWireAtom['valueHmac']) =>
    custody.observedBefore(runKey, hmac, tick)
  const final = mintArmIdentity(custody, runKey, observed, hop, wireAuth.wireCredentialAtoms)
  const armIdentity = acrossRedirectHops(redirectHops, final)
  emitArmIdentityProjected(store, runKey, armIdentity)
  return { wireAuth, armIdentity }
}

/**
 * One followed redirect hop's arm identity, minted from the bytes that hop sent before the broker advances to the
 * next one. Read-only on custody (no observation tick, provenance note or event: the exchange's final projection
 * records custody once); `observedInRun` is a clock fact the hop comparison never reads, so it stays `false` here.
 */
export function mintRedirectHopArmIdentity(
  custody: BrokerWireAuthCustody,
  runKey: string,
  hop: HopWireAuthInput,
): Readonly<HostArmIdentity> {
  const atoms = wireCredentialAtomsOf(custody, runKey, wireAuthInputOf(hop))
  return mintArmIdentity(custody, runKey, () => false, hop, atoms)
}

function wireAuthInputOf(hop: HopWireAuthInput): WireAuthCustodyInput {
  const { s, req } = hop
  const prov = s.wireCredentialProvenance
  return {
    outboundHeaders: s.outboundHeaders,
    attestedHeaderNames: prov.vaultHeaderNames,
    url: s.url,
    secrets: hop.secrets,
    rawResponseHeaders: hop.rawResponseHeaders,
    nowMs: hop.nowMs,
    vault: vaultCredentialValuesOf({
      ...{ includePersona: s.includePersona, personaHandle: s.personaHandle },
      personaHeaderValue: name => headerCI(s.personaHeaders, name),
      ...{ vaultCookies: s.vaultCookies, provenance: prov },
    }),
    // DJ-7 S2: a host-minted round control / closure jar stamps guest cookies by provenance (never by name).
    jar:
      req.session !== undefined && isRoundEphemeralJarSessionKey(req.session)
        ? { kind: 'round_ephemeral', session: req.session }
        : { kind: 'other' },
    callerAuthHeaderNames: prov.callerAuthHeaderNames,
    authMutated: prov.authMutated,
    hostCookieSlotSwapped: req.hostCookieSlotSwap !== undefined,
  }
}

const unattested = (reason: ArmIdentityUnattestedReason): Readonly<HostArmIdentity> =>
  freezeHostArmIdentity({ kind: 'unattested', reason })

/** One hop identity as a comparable token: principal, atoms (custody source sans clock) and negotiation plane. */
function hopIdentityKey(id: Readonly<HostArmIdentity>): string {
  if (id.kind === 'unattested') return JSON.stringify([id.kind, id.reason])
  const source = (a: AttestedWireAtom) =>
    a.source.kind === 'caller_supplied' ? { kind: a.source.kind } : a.source
  const atoms = id.atoms
    .map(a => JSON.stringify([a.carrier, a.name, a.valueHmac, source(a)]))
    .sort()
  const lines = id.negotiation.map(l => JSON.stringify([l.name, l.valueHmac])).sort()
  return JSON.stringify([id.kind, id.domain, id.principal, atoms, lines])
}

/** The exchange's identity: the final hop's, when every earlier followed hop sent under the same identity. */
function acrossRedirectHops(
  redirectHops: readonly Readonly<HostArmIdentity>[],
  final: Readonly<HostArmIdentity>,
): Readonly<HostArmIdentity> {
  if (final.kind === 'unattested') return final
  const finalKey = hopIdentityKey(final)
  for (const hop of redirectHops) {
    if (hop.kind === 'unattested') return unattested(hop.reason)
    if (hopIdentityKey(hop) !== finalKey) return unattested('redirect_hops_differ')
  }
  return final
}

/**
 * The hop's proactive negotiation lines as they rode the wire: the outbound plane's negotiation lines, then the header
 * profile's gap fill (`fillHeaderProfileGaps`, the transport's own merge). `null`: a case-variant repeat (ambiguous).
 */
function negotiationPlaneOf(
  custody: BrokerWireAuthCustody,
  runKey: string,
  hop: HopWireAuthInput,
): ArmNegotiationLine[] | null {
  const plane = Object.create(null) as Record<string, string>
  for (const [rawName, value] of Object.entries(hop.s.outboundHeaders)) {
    const name = rawName.trim().toLowerCase()
    if (!isProactiveNegotiationName(name)) continue
    if (Object.hasOwn(plane, name)) return null
    plane[name] = value
  }
  fillHeaderProfileGaps(plane, hop.headerProfile)
  return Object.entries(plane).flatMap(([name, value]) =>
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
  const merged = s.hopCookieLineage?.binding.mergedCookies
  const jarNames = new Set(prov.jarCookieNames)
  const swapped = req.hostCookieSlotSwap?.name
  /** Whether the cookie atom's exact value is the one the hop's jar merge supplied under that name. */
  const jarSupplied = (a: VaultStampedAtom): boolean => {
    const value = a.name === swapped || !jarNames.has(a.name) ? undefined : merged?.get(a.name)
    return value !== undefined && custody.bind(runKey, value.trim()) === a.valueHmac
  }
  const sourceOf = (a: VaultStampedAtom): WireAtomSource | null => {
    if (a.vaultOrigin === 'pre_run_vault' && persona !== null)
      return { kind: 'persona_vault', persona }
    if (a.carrier === 'query') return null
    if (a.carrier === 'cookie' && jarSupplied(a))
      return { kind: 'jar_entry', guest: a.jarOrigin === 'ephemeral_guest' }
    return { kind: 'caller_supplied', observedInRun: observedInRun(a.valueHmac) }
  }
  const atoms: AttestedWireAtom[] = []
  for (const a of wireAtoms) {
    const source = sourceOf(a)
    if (source === null) return unattested('ambiguous_source')
    atoms.push({ carrier: a.carrier, name: a.name, valueHmac: a.valueHmac, source })
  }
  const negotiation = negotiationPlaneOf(custody, runKey, hop)
  if (negotiation === null) return unattested('duplicate_carrier')
  const vaultAtomHmacs = atoms.flatMap(a =>
    a.source.kind === 'persona_vault' ? [a.valueHmac] : [],
  )
  // Every caller-custody credential on the wire (header or cookie atom, a slot swap's stand-in, an auth mutation).
  const callerCredential =
    prov.callerAuthHeaderNames.length > 0 ||
    prov.authMutated ||
    req.hostCookieSlotSwap !== undefined ||
    atoms.some(a => a.source.kind === 'caller_supplied')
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
        : { runId: runKey, kind: identity.kind, reason: identity.reason },
    )
  } catch {
    /* telemetry sink failures never abort the exchange */
  }
}
