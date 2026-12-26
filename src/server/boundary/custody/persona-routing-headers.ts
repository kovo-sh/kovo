/**
 * Operator-declared persona routing headers (`routingHeaders`): non-credential request selectors such as a shared
 * platform tenant (`X-Tenant-Id: default`) that every persona sends while each persona keeps its own `tenantRef`.
 *
 * They are separate from `extraHeaders` on purpose: every extra-header value stays a fail-closed `primary_credential`
 * exact-secret needle, while a routing header is a declaration that the value is public routing state. Routing headers
 * are sent on the persona's wire requests, never registered as needles, and attested to the anonymous-control replay
 * through `personaRoutingHeaders`. A name the shared credential-header vocabulary classifies as credential-bearing
 * (`isRedactionCandidateHeader`: `Authorization`, `Cookie`, `X-Api-Key`, ...), the persona's primary credential name,
 * or an extra-header name is rejected at load time (fail closed), so a credential can never be declared as routing.
 *
 * Persisted in a 0600 `<credential>.routing` sidecar beside the credential file. Errors name the header only.
 */
import { chmodSync, writeFileSync } from 'node:fs'
import { isRedactionCandidateHeader } from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { PERSONA_SIDECARS } from '../../core/ports/persona-sidecars.ts'
import {
  type HeaderSidecarRead,
  normalizePersonaExtraHeaders,
  readHeaderSidecar,
} from './persona-extra-headers.ts'
import {
  custodyHeaderMap,
  type CustodyHeaderMap,
  type PersonaCredentialFrame,
} from './vault-bundle.ts'

/** Primary credential header name of a static persona (lowercased); login sessions use the credential vocabulary. */
function primaryCredentialName(
  authKind: string,
  headerName: string | null | undefined,
): string | null {
  if (authKind === 'header') return (headerName || 'X-Api-Key').toLowerCase()
  return null
}

/**
 * Validate an operator `routingHeaders` map: HTTP header grammar, size, and control-character checks through the
 * shared extra-header normalizer, then reject (naming the header) any credential-bearing name, the primary credential
 * name, or a name also declared in `extraHeaders`.
 */
export function normalizePersonaRoutingHeaders(
  input: unknown,
  primary: { readonly authKind: string; readonly headerName?: string | null | undefined },
  extraHeaders: HeaderBag,
): CustodyHeaderMap {
  const headers = custodyHeaderMap(normalizePersonaExtraHeaders(input, { authKind: 'none' }))
  const primaryName = primaryCredentialName(primary.authKind, primary.headerName)
  const extraNames = new Set(Object.keys(extraHeaders ?? {}).map(name => name.toLowerCase()))
  for (const name of Object.keys(headers)) {
    const lower = name.toLowerCase()
    if (isRedactionCandidateHeader(lower) || lower === primaryName) {
      throw new Error(
        `Persona routing header "${name}" carries credentials; declare it in "headers" (secret) instead.`,
      )
    }
    if (extraNames.has(lower)) {
      throw new Error(`Persona routing header "${name}" is also declared in "headers".`)
    }
  }
  return headers
}

/** Persist the routing-header sidecar (owner-only). No-op for an absent or empty map. */
export function writePersonaRoutingHeadersFile(
  credentialPath: string,
  headers: CustodyHeaderMap | undefined,
): void {
  if (!headers || Object.keys(headers).length === 0) return
  const path = credentialPath + PERSONA_SIDECARS.routing.suffix
  writeFileSync(path, JSON.stringify({ v: 1, headers }), { mode: 0o600, flag: 'wx' })
  chmodSync(path, 0o600)
}

/**
 * Read the routing-header sidecar. Fails closed on an unsafe or malformed file, and re-applies the
 * credential-name rejection so a hand-edited sidecar can never declare a credential header as routing. (An extra-header
 * name collision, rejected at write time, stays harmless here: the frame's extra wins on the wire, so the recorded
 * value never equals the declared routing value and the anonymous replay strips it.)
 */
export function readPersonaRoutingHeadersFile(
  credentialPath: string,
  primary: { readonly authKind: string; readonly headerName?: string | null | undefined },
): HeaderSidecarRead {
  return readHeaderSidecar(credentialPath, 'routing', headers =>
    normalizePersonaRoutingHeaders(headers, primary, undefined),
  )
}

/**
 * A persona credential frame with its declared routing headers layered beneath it: every header the frame already
 * carries (primary credential, extra headers, session headers) wins a case-insensitive name collision.
 */
export function withPersonaRoutingHeaders(
  frame: PersonaCredentialFrame,
  routingHeaders: HeaderBag,
): PersonaCredentialFrame {
  const entries = Object.entries(routingHeaders ?? {})
  if (entries.length === 0) return frame
  const framed = new Set(Object.keys(frame.headers).map(name => name.toLowerCase()))
  const routed = entries.filter(([name]) => !framed.has(name.toLowerCase()))
  return { ...frame, headers: { ...Object.fromEntries(routed), ...frame.headers } }
}
