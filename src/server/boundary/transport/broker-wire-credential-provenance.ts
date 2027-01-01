/**
 * Wire credential provenance helpers (split out of `broker-types.ts`, behavior-preserving; re-exported there): the
 * broker's normalized header projection, the principal fingerprint of one wire exchange and the H-14 provenance build.
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import {
  CREDENTIAL_HEADERS,
  isPrincipalCredentialHeader,
  isRfcShapingHeader,
} from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type {
  WireCredentialProvenance,
  WireCredentialSource,
} from '../../core/ports/kernel-host-ports.ts'
import {
  clipWireHeaders,
  joinedHeaderValue,
  type LowerCaseHeaders,
} from '../egress/wire-header-value.ts'

/** The headers of {@link clipWireHeaders} for a reader that needs no clipped state (evidence recorders read the plane). */
export const normalizeHeaders = (
  headers: IncomingHttpHeaders | HeaderBag,
): Readonly<LowerCaseHeaders> => clipWireHeaders(headers).headers

/** The whole (never clipped) joined value of every wire header, keyed by lower-cased name: the input of the hash only. */
const wholeWireValues = (headers: HeaderBag): ReadonlyMap<string, string> => {
  const out = new Map<string, string>()
  for (const [name, raw] of Object.entries(headers ?? {}))
    if (raw !== undefined) out.set(name.toLowerCase(), joinedHeaderValue(raw))
  return out
}

/** Names of the wire headers that carry a principal credential, sorted. */
const credentialHeaderNames = (
  wire: ReadonlyMap<string, string>,
  prov: WireCredentialProvenance,
): readonly string[] => {
  const attested = new Set([...prov.vaultHeaderNames, ...prov.callerAuthHeaderNames])
  return [...wire.keys()].filter(k => isPrincipalCredentialHeader(k, attested)).sort()
}

/**
 * Vault-attested selector headers (tenant, role, impersonation) that join the identity when the only credential is a
 * `Cookie` the app itself set in the session jar. Such a cookie may be a constant (locale, theme) both jars hold, so the
 * selectors the vault sends are what tells two personas apart. Beside a vault or caller credential they stay request
 * shaping: one session used in two tenants is one principal.
 */
const identitySelectorNames = (
  wire: ReadonlyMap<string, string>,
  credentials: readonly string[],
  prov: WireCredentialProvenance,
): readonly string[] => {
  const jarCookiesOnly =
    credentials.every(k => k === 'cookie') &&
    prov.cookieNames.length > 0 &&
    prov.cookieNames.every(n => prov.jarCookieNames.includes(n))
  if (!jarCookiesOnly) return []
  return prov.vaultHeaderNames.filter(k => wire.has(k) && !isRfcShapingHeader(k)).sort()
}

/**
 * The persona label the broker's attested fingerprint hashes. `null` when the wire carries a principal credential: the
 * credential alone is the identity, so two labels on one session read as one principal. Without one the label is the only
 * thing that tells two hops apart, so it stays in the hash and two personas never merge on an empty credential.
 */
export const fingerprintLabelOf = (
  headers: HeaderBag,
  persona: string | null,
  prov: WireCredentialProvenance,
): string | null =>
  credentialHeaderNames(wholeWireValues(headers), prov).length > 0 ? null : persona

/**
 * Principal fingerprint of one wire exchange: hashes only the identity projection (forwarding credentials plus the
 * broker-attested names in `prov`: vault custody headers and headers carrying a redeemed token), plus
 * {@link identitySelectorNames}. Values are hashed whole, so two sessions behind one long shared cookie prefix never
 * merge. A broker-injected anti-forgery header is a `csrf_bind` source, never attested custody, so rotating per-request
 * tokens never split one principal.
 */
export const computeWireCredentialFingerprint = (
  headers: HeaderBag,
  persona: string | null,
  prov: WireCredentialProvenance,
): string => {
  const wire = wholeWireValues(headers)
  const credentials = credentialHeaderNames(wire, prov)
  const identityKeys = [...credentials, ...identitySelectorNames(wire, credentials, prov)]
  return createHash('sha256')
    .update(
      JSON.stringify({
        persona: persona ?? 'anon',
        auth: prov.authenticated,
        sources: prov.sources.filter(src => src !== 'csrf_bind'),
        headers: identityKeys.map(k => [k, wire.get(k)]),
      }),
    )
    .digest('hex')
}

export function buildWireCredentialProvenance(input: {
  outboundHeaders: HeaderBag
  vaultHeaderNames: readonly string[]
  vaultCookieNames: readonly string[]
  jarCookieNames: readonly string[]
  mergedCookieNames: readonly string[]
  injectedCsrfHeaderName?: string | undefined
  personaHandle: string | null
  session: string | null
  authMutated: boolean
  ephemeralObservedAuth?: boolean
  /** The hop's one credential is a token the host signed (`hostForgedSession`). */
  hostForgedSession?: boolean
  /** Lowercased custom headers of the hop that carry a redeemed token (`redeemedHeaderNamesOf`). */
  redeemedHeaderNames?: readonly string[]
}): WireCredentialProvenance {
  const vaultHeaderSet = new Set(input.vaultHeaderNames.map(h => h.toLowerCase()))
  const vaultCookies = [...new Set(input.vaultCookieNames)].sort()
  const jarCookies = [...new Set(input.jarCookieNames)].sort()
  const cookieNames = [...new Set(input.mergedCookieNames)].sort()
  const csrfLower = input.injectedCsrfHeaderName?.toLowerCase()

  const headerNamesSet = new Set<string>()
  const callerAuthSet = new Set<string>()
  const redeemed = new Set(input.redeemedHeaderNames)

  for (const key of Object.keys(input.outboundHeaders ?? {})) {
    const lower = key.toLowerCase()
    if (lower === 'cookie') {
      if (cookieNames.length > 0) headerNamesSet.add('cookie')
      continue
    }
    if (vaultHeaderSet.has(lower)) {
      headerNamesSet.add(lower)
      continue
    }
    if (csrfLower && lower === csrfLower) {
      headerNamesSet.add(lower)
      continue
    }
    if (CREDENTIAL_HEADERS.has(lower) || redeemed.has(lower)) {
      headerNamesSet.add(lower)
      callerAuthSet.add(lower)
    }
  }

  const vaultHeaders = [...vaultHeaderSet].sort()
  const callerAuthHeaders = [...callerAuthSet].sort()
  const headerNames = [...headerNamesSet].sort()

  const hasPersonaVault = vaultHeaders.length > 0 || vaultCookies.length > 0
  const hasSessionJar = jarCookies.length > 0
  const hasCallerAuth = callerAuthHeaders.length > 0
  const hasEphemeralObserved =
    (input.ephemeralObservedAuth === true && callerAuthSet.has('authorization')) ||
    [...callerAuthSet].some(name => redeemed.has(name))

  const sources: WireCredentialProvenance['sources'] = []
  if (hasPersonaVault) sources.push('persona_vault')
  if (hasSessionJar) sources.push('session_jar')
  if (input.hostForgedSession === true) {
    sources.push('host_forged_session')
  } else if (hasEphemeralObserved) {
    sources.push('ephemeral_observed')
  } else if (hasCallerAuth) {
    sources.push('caller_self_minted')
  }
  if (csrfLower && headerNamesSet.has(csrfLower)) sources.push('csrf_bind')

  const source: WireCredentialSource =
    hasPersonaVault && hasSessionJar
      ? 'persona_and_jar'
      : hasPersonaVault
        ? 'persona_vault'
        : hasSessionJar
          ? 'session_jar'
          : input.hostForgedSession === true
            ? 'host_forged_session'
            : hasEphemeralObserved
              ? 'ephemeral_observed'
              : hasCallerAuth
                ? 'caller_self_minted'
                : 'none'

  return {
    authenticated:
      hasPersonaVault || hasSessionJar || hasCallerAuth || input.hostForgedSession === true,
    source,
    sources,
    personaHandle: hasPersonaVault ? input.personaHandle : null,
    session: input.session,
    headerNames,
    cookieNames,
    vaultCookieNames: vaultCookies,
    jarCookieNames: jarCookies,
    vaultHeaderNames: vaultHeaders,
    callerAuthHeaderNames: callerAuthHeaders,
    authMutated: input.authMutated,
  }
}
