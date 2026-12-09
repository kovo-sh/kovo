/**
 * Broker-attested anonymous replay of one recorded persona request (`BL2-PH-01`).
 *
 * The broker attests, on the probe's host fact, the exact lowercased auth header names it put on the wire for the
 * actor (`wireCredentialProvenance`), and records the outbound headers redacted against the actor's credential
 * secrets. An anonymous negative control replays the probe's own request headers minus hop-by-hop headers,
 * credential / bypass headers, those broker-attested names, and any header that carried a persona credential. Every
 * other header (framework framing such as `X-Requested-With`, `HX-Request`, `X-Inertia`, `SOAPAction`, `Origin`, API
 * version headers) is kept byte-identical, so a public endpoint that needs framing still answers its anonymous control.
 */
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'

/** The probe's broker-recorded wire facts (a host fact's credential provenance + redacted outbound headers). */
export interface BrokerAttestedWireFact {
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | undefined
  readonly requestHeaders: Readonly<Record<string, string>>
}

/** Headers the transport rewrites per request (body length, framing, routing): never replayed verbatim. */
const TRANSPORT_REWRITTEN_HEADER_NAMES: ReadonlySet<string> = new Set([
  'content-length',
  'transfer-encoding',
  'host',
  'connection',
])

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
  readonly headers: Record<string, string>
  /** The probe's host fact carried broker credential provenance (else only the static strip sets applied). */
  readonly attested: boolean
}

/**
 * The anonymous control's request headers: `probeHeaders` minus transport-rewritten, credential / bypass,
 * broker-injected, and persona-credential-bearing headers. `credentialHeaderRe` is the caller's standard credential /
 * bypass header-name grammar. `wireFact` is the probe's broker-recorded host fact: a
 * header whose recorded wire value differs from the caller's (the broker canonicalizes names, never values) was
 * redacted (it carried a persona secret) or overwritten by persona auth, whatever the placeholder format.
 */
export function attestedAnonReplayHeaders(
  probeHeaders: Readonly<Record<string, string>>,
  wireFact: BrokerAttestedWireFact | undefined,
  credentialHeaderRe: RegExp,
): AttestedAnonReplayHeaders {
  const injected = new Set(brokerInjectedAuthHeaderNames(wireFact))
  const wire = new Map<string, string[]>()
  for (const [k, v] of Object.entries(wireFact?.requestHeaders ?? {})) {
    const lower = k.toLowerCase()
    wire.set(lower, [...(wire.get(lower) ?? []), String(v)])
  }
  // Persona credential values the broker recorded under its attested auth header names (raw-recording transports).
  const needles = [...injected]
    .flatMap(name => wire.get(name) ?? [])
    .filter(v => v.trim().length > 0)
  const headers: Record<string, string> = {}
  for (const [name, value] of Object.entries(probeHeaders)) {
    const lower = name.toLowerCase()
    if (TRANSPORT_REWRITTEN_HEADER_NAMES.has(lower) || credentialHeaderRe.test(lower)) continue
    if (injected.has(lower) || wire.get(lower)?.some(w => w !== value)) continue
    if (needles.some(n => value.includes(n))) continue
    headers[name] = value
  }
  return { headers, attested: wireFact?.wireCredentialProvenance !== undefined }
}
