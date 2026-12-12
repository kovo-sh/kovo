/**
 * Operator-supplied extra request headers for static (cookie / bearer / header) and login personas.
 *
 * Real SaaS targets often need BOTH a browser session cookie (UI / tRPC / RSC routes) AND an
 * API header (for example `x-api-key` on management endpoints) for the same identity. The
 * primary credential stays in the persona's 0600 credential file; the extra headers live in a
 * sibling 0600 `<credential>.headers` JSON sidecar so the legacy single-secret file format is
 * untouched. Every extra header value is a primary credential for redaction purposes.
 *
 * Login personas carry post-login extra headers (for example a workspace-scoping header) the same way; they are
 * separate from `loginConfig.headers`, which only ride the login request itself.
 *
 * Validation errors name the offending header only — never its value.
 */
import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import type { MintedPersonaSession, PersonaCredentialFrame, ResolvedPersona } from './vault.ts'

const PERSONA_EXTRA_HEADERS_SUFFIX = '.headers'
const MAX_PERSONA_EXTRA_HEADERS = 32
const MAX_PERSONA_EXTRA_HEADER_VALUE = 8_192
const extraHeaderNamePattern = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/

/** Hop-by-hop / framing headers an operator may never smuggle onto a persona. */
const FORBIDDEN_EXTRA_HEADERS = new Set([
  'host', 'content-length', 'connection', 'transfer-encoding', 'upgrade', 'keep-alive',
  'te', 'trailer', 'proxy-authorization', 'proxy-connection',
])

/** Headers a login session's primary credential may occupy (its minted session is cookie, bearer or a custom header). */
const LOGIN_PRIMARY_CREDENTIAL_HEADERS = ['cookie', 'authorization'] as const

/** Header names carrying the persona's primary credential, lower-cased. */
function primaryCredentialHeaderNames(authKind: string, headerName?: string | null): string[] {
  if (authKind === 'cookie') return ['cookie']
  if (authKind === 'bearer') return ['authorization']
  if (authKind === 'header') return [(headerName || 'X-Api-Key').toLowerCase()]
  if (authKind === 'login') {
    return headerName ? [...LOGIN_PRIMARY_CREDENTIAL_HEADERS, headerName.toLowerCase()] : [...LOGIN_PRIMARY_CREDENTIAL_HEADERS]
  }
  return []
}

/**
 * Strictly validate an operator-supplied `headers` map. Throws (naming the header, never the
 * value) on anything malformed so misconfiguration fails fast instead of silently dropping.
 */
export function normalizePersonaExtraHeaders(
  input: unknown,
  primary: { authKind: string; headerName?: string | null },
): Record<string, string> {
  if (input === undefined || input === null) return {}
  if (typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Persona "headers" must be an object mapping header names to string values.')
  }
  const entries = Object.entries(input as Record<string, unknown>)
  if (entries.length > MAX_PERSONA_EXTRA_HEADERS) {
    throw new Error(`Persona "headers" may declare at most ${MAX_PERSONA_EXTRA_HEADERS} headers.`)
  }
  const primaryNames = primaryCredentialHeaderNames(primary.authKind, primary.headerName)
  const out: Record<string, string> = {}
  const seen = new Set<string>()
  for (const [rawName, rawValue] of entries) {
    const name = rawName.trim()
    const lower = name.toLowerCase()
    if (!extraHeaderNamePattern.test(name)) {
      throw new Error(`Persona header name ${JSON.stringify(name.slice(0, 64))} is not a valid HTTP header name.`)
    }
    if (FORBIDDEN_EXTRA_HEADERS.has(lower)) throw new Error(`Persona header "${name}" is not allowed.`)
    if (primaryNames.includes(lower)) {
      throw new Error(
        primary.authKind === 'login'
          ? `Persona header "${name}" collides with the login session's primary credential header.`
          : `Persona header "${name}" duplicates the persona's primary credential header; put it in "secret".`,
      )
    }
    if (seen.has(lower)) throw new Error(`Persona header "${name}" is declared more than once.`)
    if (typeof rawValue !== 'string' || !rawValue.trim()) {
      throw new Error(`Persona header "${name}" must have a non-empty string value.`)
    }
    if (rawValue.length > MAX_PERSONA_EXTRA_HEADER_VALUE || /[\r\n\0]/.test(rawValue)) {
      throw new Error(`Persona header "${name}" has an invalid value (too long or contains control characters).`)
    }
    seen.add(lower)
    out[name] = rawValue.trim()
  }
  return out
}

/** Persist the extra-header sidecar (owner-only). No-op for an empty map. */
export function writePersonaExtraHeadersFile(credentialPath: string, headers: Record<string, string> | undefined): void {
  if (!headers || Object.keys(headers).length === 0) return
  const path = credentialPath + PERSONA_EXTRA_HEADERS_SUFFIX
  writeFileSync(path, JSON.stringify({ v: 1, headers }), { mode: 0o600, flag: 'wx' })
  chmodSync(path, 0o600)
}

/** Read the extra-header sidecar; `undefined` when absent. Fails closed on unsafe permissions. */
export function readPersonaExtraHeadersFile(credentialPath: string): Record<string, string> | undefined {
  const path = credentialPath + PERSONA_EXTRA_HEADERS_SUFFIX
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    throw err
  }
  if ((stat.mode & 0o077) !== 0) throw new Error('Persona extra-header file must have owner-only permissions.')
  if (!stat.isFile() || stat.size === 0) return undefined
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as { headers?: unknown }
  // Primary-header collisions are rejected at write time; re-validate shape/size here only.
  const headers = normalizePersonaExtraHeaders(parsed.headers, { authKind: 'none' })
  return Object.keys(headers).length > 0 ? headers : undefined
}

/**
 * Credential frame for a static persona: extra headers first, then the primary credential
 * header, which always wins on a (case-insensitive) name collision.
 */
export function staticPersonaFrame(persona: ResolvedPersona, secret: string): PersonaCredentialFrame {
  const primaryName = persona.authKind === 'bearer'
    ? 'Authorization'
    : persona.authKind === 'cookie' ? 'Cookie' : (persona.headerName ?? 'X-Api-Key')
  const headers: Record<string, string> = {}
  for (const [name, value] of Object.entries(persona.extraHeaders ?? {})) {
    if (name.toLowerCase() !== primaryName.toLowerCase()) headers[name] = value
  }
  headers[primaryName] = persona.authKind === 'bearer' ? 'Bearer ' + secret : secret
  return { headers, cookies: [], storage: null }
}

/**
 * Credential frame for a login persona: the operator's post-login extra headers merged into the minted session frame.
 * An extra header replaces a same-named (case-insensitive) captured session header, but never the session's primary
 * credential: `Cookie`, `Authorization` and a custom session header name always win, and are never taken from the
 * extras even when the session itself does not carry them. No session frame means no extras either.
 */
export function loginPersonaFrame(
  persona: ResolvedPersona,
  session: MintedPersonaSession | null,
  frame: PersonaCredentialFrame | null,
): PersonaCredentialFrame | null {
  const extras = Object.entries(persona.extraHeaders ?? {})
  if (!frame || !session || extras.length === 0) return frame
  const sessionHeaderName = session.headerType === 'header' ? (session.headerName || persona.headerName) : null
  const primaryNames = new Set(primaryCredentialHeaderNames('login', sessionHeaderName))
  const extraNames = new Set(extras.map(([name]) => name.toLowerCase()))
  const headers: Record<string, string> = {}
  for (const [name, value] of extras) {
    if (!primaryNames.has(name.toLowerCase())) headers[name] = value
  }
  for (const [name, value] of Object.entries(frame.headers)) {
    const lower = name.toLowerCase()
    if (primaryNames.has(lower) || !extraNames.has(lower)) headers[name] = value
  }
  return { ...frame, headers }
}
