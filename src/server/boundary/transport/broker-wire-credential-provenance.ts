/**
 * Wire credential provenance helpers (split out of `broker-types.ts`, behavior-preserving; re-exported there): the
 * broker's normalized header projection, the principal fingerprint of one wire exchange and the H-14 provenance build.
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import {
  CREDENTIAL_HEADERS,
  isPrincipalCredentialHeader,
} from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type {
  WireCredentialProvenance,
  WireCredentialSource,
} from '../../core/ports/kernel-host-ports.ts'
import { HEADER_VALUE_CEILING_CHARS, joinedHeaderValue } from './broker-response-custody.ts'

export function normalizeHeaders(headers: IncomingHttpHeaders | HeaderBag): Record<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (v === undefined) continue
    out.set(k.toLowerCase(), joinedHeaderValue(v).slice(0, HEADER_VALUE_CEILING_CHARS))
  }
  return Object.fromEntries(out)
}

/**
 * Principal fingerprint of one wire exchange: hashes only the identity projection (forwarding credentials plus the
 * broker/vault-attested custody header names in `prov`). A broker-injected anti-forgery header is a `csrf_bind`
 * source, never attested custody, so rotating per-request tokens never split one principal.
 */
export const computeWireCredentialFingerprint = (
  headers: HeaderBag,
  persona: string | null,
  prov: WireCredentialProvenance,
): string => {
  const norm = normalizeHeaders(headers)
  const attested = new Set(prov.vaultHeaderNames)
  const identityKeys = Object.keys(norm)
    .filter(k => isPrincipalCredentialHeader(k, attested))
    .sort()
  return createHash('sha256')
    .update(
      JSON.stringify({
        persona: persona ?? 'anon',
        auth: prov.authenticated,
        sources: prov.sources.filter(src => src !== 'csrf_bind'),
        headers: identityKeys.map(k => [k, norm[k]]),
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
}): WireCredentialProvenance {
  const vaultHeaderSet = new Set(input.vaultHeaderNames.map(h => h.toLowerCase()))
  const vaultCookies = [...new Set(input.vaultCookieNames)].sort()
  const jarCookies = [...new Set(input.jarCookieNames)].sort()
  const cookieNames = [...new Set(input.mergedCookieNames)].sort()
  const csrfLower = input.injectedCsrfHeaderName?.toLowerCase()

  const headerNamesSet = new Set<string>()
  const callerAuthSet = new Set<string>()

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
    if (CREDENTIAL_HEADERS.has(lower)) {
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
    hasCallerAuth && input.ephemeralObservedAuth === true && callerAuthSet.has('authorization')

  const sources: WireCredentialProvenance['sources'] = []
  if (hasPersonaVault) sources.push('persona_vault')
  if (hasSessionJar) sources.push('session_jar')
  if (hasEphemeralObserved) {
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
          : hasEphemeralObserved
            ? 'ephemeral_observed'
            : hasCallerAuth
              ? 'caller_self_minted'
              : 'none'

  return {
    authenticated: hasPersonaVault || hasSessionJar || hasCallerAuth,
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
