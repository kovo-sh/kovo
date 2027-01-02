/**
 * Broker-attested anonymous replay of one recorded persona request (`BL2-PH-01`).
 *
 * The broker attests, on the probe's host fact, the exact lowercased auth header names it put on the wire for the
 * actor (`wireCredentialProvenance`), and records the outbound headers redacted against the actor's credential
 * secrets. An anonymous negative control replays the probe's own request headers minus `REPLAY_REWRITTEN` headers,
 * credential / bypass headers, those broker-attested names, and any header that carried a persona credential. Every
 * other header (framework framing such as `X-Requested-With`, `HX-Request`, `X-Inertia`, `SOAPAction`, `Origin`, API
 * version headers) is kept byte-identical, so a public endpoint that needs framing still answers its anonymous control.
 *
 * Broker attestation is a name set over every persona header the vault put on the wire, credential or not; every
 * attested name is stripped except the vault-attested non-credential routing headers of the probe's actor
 * (`personaRoutingHeaders`: an operator tenant / platform selector), which ride the anonymous control only when the
 * recorded wire value is exactly the declared routing value, since a target that routes on it rejects every request
 * without it, anonymous or not. The decision rests on vault attestation, never on header-name keywords: a primary
 * credential under any operator-chosen header name is never a routing header and is always stripped. Each attestation's
 * provenance picks its name gate: an operator-declared `routingHeaders` name already passed the vault's load-time
 * credential-name floor (`isRedactionCandidateHeader`), so a declared `X-Tenant-Id` survives; an identity-valued extra
 * header never passed any name floor, so it stays under the caller's bypass grammar (an `X-Forwarded-User: <handle>`
 * identity carrier never rides the anonymous control). Every undeclared bypass-grammar header is stripped.
 */
import { isRedactionCandidateHeader } from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import {
  asRawCallerHeaders,
  type RawCallerHeaders,
  type SentRequestHeaders,
} from '../../core/http/header-planes.ts'
import { REPLAY_REWRITTEN } from '../../core/http/hop-by-hop.ts'
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { PersonaRoutingAttestation } from '../custody/vault-secret-needles.ts'

/** The probe's broker-recorded wire facts (a host fact's credential provenance + redacted outbound headers). */
export interface BrokerAttestedWireFact {
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | undefined
  readonly requestHeaders: HeaderBag
}

/** Lowercased header names the broker injected for the actor's credentials on one recorded exchange. */
export function brokerInjectedAuthHeaderNames(
  fact: Pick<BrokerAttestedWireFact, 'wireCredentialProvenance'> | undefined,
): readonly string[] {
  const prov = fact?.wireCredentialProvenance
  if (!prov) return []
  const names = [...prov.headerNames, ...prov.vaultHeaderNames, ...prov.callerAuthHeaderNames]
  if (prov.cookieNames.length > 0) names.push('cookie')
  return [...new Set(names.map(n => n.toLowerCase()))]
}

export interface AttestedAnonReplayHeaders {
  /** The anonymous control's script headers, minted as the frozen caller plane it is sent as. */
  readonly headers: RawCallerHeaders
  /** The probe's host fact carried broker credential provenance (else only the static strip sets applied). */
  readonly attested: boolean
}

/**
 * The anonymous control's request headers: `probeHeaders` minus transport-rewritten, credential / bypass,
 * broker-injected, and persona-credential-bearing headers. `credentialHeaderRe` is the caller's standard credential /
 * bypass header-name grammar. `wireFact` is the probe's broker-recorded host fact: a
 * header whose recorded wire value differs from the caller's (the broker canonicalizes names, never values) was
 * redacted (it carried a persona secret) or overwritten by persona auth, whatever the placeholder format.
 * `routingHeaders` is the vault's routing attestation for the probe's actor (lowercased name -> declared value and
 * provenance, `personaRoutingHeaders`).
 */
export function attestedAnonReplayHeaders(
  probeHeaders: HeaderBag,
  wireFact: BrokerAttestedWireFact | undefined,
  credentialHeaderRe: RegExp,
  routingHeaders: Readonly<Record<string, PersonaRoutingAttestation>>,
): AttestedAnonReplayHeaders {
  const injected = new Set(brokerInjectedAuthHeaderNames(wireFact))
  const wire = new Map<string, string[]>()
  for (const [k, v] of Object.entries(wireFact?.requestHeaders ?? {})) {
    const lower = k.toLowerCase()
    wire.set(lower, [...(wire.get(lower) ?? []), String(v)])
  }
  const declared = new Map(Object.entries(routingHeaders).map(([k, v]) => [k.toLowerCase(), v]))
  const isRoutingName = (lower: string): boolean => {
    const attestation = declared.get(lower)
    if (attestation === undefined || REPLAY_REWRITTEN.has(lower)) return false
    if (isRedactionCandidateHeader(lower)) return false
    switch (attestation.source) {
      case 'declared_routing':
        return true
      case 'identity_extra':
        return !credentialHeaderRe.test(lower)
      default:
        return assertNever(attestation.source, 'routing attestation source')
    }
  }
  // Persona credential values the broker recorded under its attested non-routing names (raw-recording transports).
  const needles = [...injected]
    .filter(name => !isRoutingName(name))
    .flatMap(name => wire.get(name) ?? [])
    .filter(v => v.trim().length > 0)
  // Vault-attested routing headers the broker put on the wire with exactly their declared, unredacted value.
  const routing = new Map<string, string>()
  for (const name of injected) {
    const value = declared.get(name)?.value
    if (!isRoutingName(name) || value === undefined || !value.trim()) continue
    const values = wire.get(name) ?? []
    if (values.length !== 1 || values[0] !== value) continue
    if (isVaultRedactedWireValue(value) || needles.some(n => value.includes(n))) continue
    routing.set(name, value)
  }
  const headers = new Map<string, string>()
  for (const [name, value] of Object.entries(probeHeaders ?? {})) {
    const lower = name.toLowerCase()
    if (REPLAY_REWRITTEN.has(lower)) continue
    if (injected.has(lower)) {
      // The broker's persona value is what reached the wire: the routing value replaces the script's copy.
      const routed = routing.get(lower)
      if (routed !== undefined) headers.set(name, routed)
      routing.delete(lower)
      continue
    }
    if (credentialHeaderRe.test(lower)) continue
    if (wire.get(lower)?.some(w => w !== value)) continue
    if (needles.some(n => value.includes(n))) continue
    headers.set(name, value)
  }
  for (const [name, value] of routing) headers.set(name, value)
  return {
    headers: asRawCallerHeaders(Object.fromEntries(headers)),
    attested: wireFact?.wireCredentialProvenance !== undefined,
  }
}

/**
 * The actor's vault-declared routing headers (`declared_routing` only: names that passed the load-time credential-name
 * floor) eligible to ride a credential-free request, lowercased name -> declared value. A transport-rewritten or
 * credential-candidate name, an empty value, or a vault-redacted value is never eligible.
 */
export function declaredReplayRouting(
  routingHeaders: Readonly<Record<string, PersonaRoutingAttestation>>,
): Map<string, string> {
  const out = new Map<string, string>()
  for (const [name, attestation] of Object.entries(routingHeaders)) {
    const lower = name.toLowerCase()
    if (attestation.source !== 'declared_routing' || REPLAY_REWRITTEN.has(lower)) continue
    if (isRedactionCandidateHeader(lower)) continue
    const value = attestation.value
    if (!value.trim() || isVaultRedactedWireValue(value)) continue
    out.set(lower, value)
  }
  return out
}

/**
 * The host fact's recorded request headers (`C10V13-P0-1`): the caller's pre-broker headers plus each declared routing
 * header of the actor the broker put on the wire, read from the broker's scrubbed outbound headers and kept only when
 * the scrubbed value is exactly the declared value (a redacted or overwritten value never lands). Nothing else from the
 * outbound map is copied: broker-injected credentials, cookies, and CSRF tokens stay off the fact, so the fact carries
 * the routing attestation `attestedAnonReplayHeaders` needs and no secret placeholder.
 */
export function factRequestHeadersWithDeclaredRouting(
  callerHeaders: RawCallerHeaders,
  scrubbedWireHeaders: SentRequestHeaders,
  routingHeaders: Readonly<Record<string, PersonaRoutingAttestation>>,
): RawCallerHeaders {
  const wire = new Map<string, string>()
  for (const [k, v] of Object.entries(scrubbedWireHeaders ?? {})) wire.set(k.toLowerCase(), v)
  const out = new Map(Object.entries(callerHeaders ?? {}))
  for (const [lower, value] of declaredReplayRouting(routingHeaders)) {
    if (wire.get(lower) !== value) continue
    for (const k of [...out.keys()]) if (k.toLowerCase() === lower) out.delete(k)
    out.set(lower, value)
  }
  return asRawCallerHeaders(Object.fromEntries(out))
}

/**
 * A credential-free control's headers before any broker fact exists (the pre-probe anonymous control, a planned WS
 * upgrade control): the script headers minus transport-rewritten names, the caller's credential / bypass grammar, and
 * every routing name the vault attests for the actor (the script's copy never stands in for the vault's), plus the
 * actor's declared routing headers at their declared value, exactly what the broker puts on the actor's wire.
 */
export function preWireAnonReplayHeaders(
  probeHeaders: HeaderBag,
  credentialHeaderRe: RegExp,
  routingHeaders: Readonly<Record<string, PersonaRoutingAttestation>>,
): RawCallerHeaders {
  const attested = new Set(Object.keys(routingHeaders).map(k => k.toLowerCase()))
  const headers = new Map<string, string>()
  for (const [name, value] of Object.entries(probeHeaders ?? {})) {
    const lower = name.toLowerCase()
    if (REPLAY_REWRITTEN.has(lower) || credentialHeaderRe.test(lower) || attested.has(lower))
      continue
    headers.set(name, value)
  }
  for (const [name, value] of declaredReplayRouting(routingHeaders)) headers.set(name, value)
  return asRawCallerHeaders(Object.fromEntries(headers))
}

/**
 * A host control's headers with its proactive negotiation aligned to a recorded probe (COUNCIL-ARM-IDENTITY W0-NEG):
 * when the `control` lines whose lowercased name `isNegotiationName` accepts already carry exactly the `recorded`
 * ones (the probe's recorded wire request headers; folded name and value, repeats counted) the control is kept as is;
 * otherwise those control lines are dropped and every such recorded line is copied verbatim, name casing and repeats
 * included, so a browser probe's `Accept: text/html,...` / `Accept-Language` rides its control and a fetch probe's
 * absent `Accept` stays absent. A vault-redacted recorded value is never replayed (the control then carries none: the
 * kernel's exact negotiation match fails closed). `isNegotiationName` is the kernel's proactive negotiation grammar.
 */
export function withRecordedNegotiation(
  control: HeaderBag,
  recorded: HeaderBag,
  isNegotiationName: (lower: string) => boolean,
): RawCallerHeaders {
  const negotiation = (bag: HeaderBag): [string, string][] =>
    Object.entries(bag ?? {}).filter(([name]) => isNegotiationName(name.trim().toLowerCase()))
  const folded = (lines: readonly [string, string][]): string =>
    JSON.stringify(
      lines.map(([name, value]) => JSON.stringify([name.trim().toLowerCase(), value])).sort(),
    )
  const want = negotiation(recorded)
  if (folded(negotiation(control)) === folded(want)) return asRawCallerHeaders(control ?? {})
  const headers = new Map<string, string>()
  for (const [name, value] of Object.entries(control ?? {}))
    if (!isNegotiationName(name.trim().toLowerCase())) headers.set(name, value)
  for (const [name, value] of want) if (!isVaultRedactedWireValue(value)) headers.set(name, value)
  return asRawCallerHeaders(Object.fromEntries(headers))
}

/** A recorded wire value the vault redacted (`[persona:<handle>:secret]`, `[redacted:...]`): never replayed. */
function isVaultRedactedWireValue(value: string): boolean {
  return value.includes('[persona:') || value.includes('[redacted')
}
