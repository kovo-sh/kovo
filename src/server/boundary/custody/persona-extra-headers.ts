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
import { z } from 'zod'
import { hasFieldValueCtl, isHttpToken } from '../../core/http/field-syntax.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { PERSONA_SIDECARS } from '../../core/ports/persona-sidecars.ts'
import { admitSessionSnapshot } from './persona-session-snapshot-budget.ts'
import { custodyHeaderMap } from './vault-bundle.ts'
import type { CustodyHeaderMap } from './vault-bundle.ts'
import type { PersonaCredentialFrame, ResolvedPersona } from './vault.ts'

const PERSONA_EXTRA_HEADERS_SUFFIX = PERSONA_SIDECARS.headers.suffix

/**
 * A declared header sidecar that cannot be read as one. The persona fails to resolve: running it without the headers
 * would silently change its credential or its tenant. The message never quotes file content.
 */
export class PersonaHeaderSidecarError extends Error {
  constructor(sidecar: 'headers' | 'routing', problem: string) {
    super(`Persona ${sidecar === 'headers' ? 'extra' : 'routing'}-header file ${problem}.`)
    this.name = 'PersonaHeaderSidecarError'
  }
}

/** A header sidecar as read: only a file that does not exist is `undeclared`. */
export type HeaderSidecarRead =
  | { readonly kind: 'undeclared' }
  | { readonly kind: 'declared'; readonly headers: CustodyHeaderMap }

/** `z.custom`, not `z.record`: a record silently drops a `__proto__` header, which is a legal field name. */
const HEADER_SIDECAR = z.strictObject({
  v: z.literal(1),
  headers: z.custom<Readonly<Record<string, string>>>(raw => {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return false
    const values = Object.values(raw)
    return values.length > 0 && values.every(value => typeof value === 'string')
  }, 'expected a non-empty object of string values'),
})

/** Read one header sidecar strictly; `normalize` applies the plane's own header-name rules. */
export function readHeaderSidecar(
  credentialPath: string,
  sidecar: 'headers' | 'routing',
  normalize: (headers: Readonly<Record<string, string>>) => CustodyHeaderMap,
): HeaderSidecarRead {
  const path = credentialPath + PERSONA_SIDECARS[sidecar].suffix
  let stat: ReturnType<typeof statSync>
  try {
    stat = statSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'undeclared' }
    throw err
  }
  if (!stat.isFile()) throw new PersonaHeaderSidecarError(sidecar, 'is not a regular file')
  if ((stat.mode & 0o077) !== 0)
    throw new PersonaHeaderSidecarError(sidecar, 'must have owner-only permissions')
  if (stat.size === 0) throw new PersonaHeaderSidecarError(sidecar, 'is empty')
  const text = readFileSync(path, 'utf8')
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch {
    throw new PersonaHeaderSidecarError(sidecar, 'is not valid JSON')
  }
  const parsed = HEADER_SIDECAR.safeParse(raw)
  if (!parsed.success) {
    const fields = parsed.error.issues.map(issue => issue.path.join('.') || '<root>')
    throw new PersonaHeaderSidecarError(sidecar, `is malformed at ${fields.join(', ')}`)
  }
  return { kind: 'declared', headers: normalize(parsed.data.headers) }
}

/** `Authorization` value of a `basic` persona: `user:pass` is base64-encoded, a `Basic ...` / bare token passes. */
export function basicAuthorizationValue(secret: string): string {
  const trimmed = secret.trim()
  if (/^basic\s/i.test(trimmed)) return trimmed
  return `Basic ${trimmed.includes(':') ? Buffer.from(trimmed, 'utf8').toString('base64') : trimmed}`
}

/** Hop-by-hop / framing headers an operator may never smuggle onto a persona. */
const FORBIDDEN_EXTRA_HEADERS: Readonly<Record<string, true>> = {
  host: true,
  'content-length': true,
  connection: true,
  'transfer-encoding': true,
  upgrade: true,
  'keep-alive': true,
  te: true,
  trailer: true,
  'proxy-authorization': true,
  'proxy-connection': true,
}

/** Header names carrying the persona's primary credential, lower-cased. */
function primaryCredentialHeaderNames(authKind: string, headerName?: string | null): string[] {
  if (authKind === 'cookie') return ['cookie']
  if (authKind === 'bearer') return ['authorization']
  if (authKind === 'header') return [(headerName || 'X-Api-Key').toLowerCase()]
  return []
}

/**
 * Strictly validate an operator-supplied `headers` map into a {@link CustodyHeaderMap}. Throws (naming the header,
 * never the value) on anything malformed so misconfiguration fails fast instead of silently dropping.
 */
export function normalizePersonaExtraHeaders(
  input: unknown,
  primary: { authKind: string; headerName?: string | null },
): CustodyHeaderMap {
  if (input === undefined || input === null) return custodyHeaderMap({})
  if (typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('Persona "headers" must be an object mapping header names to string values.')
  }
  const entries = Object.entries(input as Record<string, unknown>)
  // Login personas resolve primary-credential collisions at frame time (vault-login-headers.ts), not here.
  const primaryNames = primaryCredentialHeaderNames(primary.authKind, primary.headerName)
  const out = new Map<string, string>()
  const seen = new Set<string>()
  for (const [rawName, rawValue] of entries) {
    const name = rawName.trim()
    const lower = name.toLowerCase()
    if (!isHttpToken(name)) {
      throw new Error(`Persona header name ${JSON.stringify(name.slice(0, 64))} is not a valid HTTP header name.`)
    }
    if (Object.hasOwn(FORBIDDEN_EXTRA_HEADERS, lower)) throw new Error(`Persona header "${name}" is not allowed.`)
    if (primaryNames.includes(lower)) {
      throw new Error(`Persona header "${name}" duplicates the persona's primary credential header; put it in "secret".`)
    }
    if (seen.has(lower)) throw new Error(`Persona header "${name}" is declared more than once.`)
    if (typeof rawValue !== 'string' || !rawValue.trim()) {
      throw new Error(`Persona header "${name}" must have a non-empty string value.`)
    }
    if (hasFieldValueCtl(rawValue)) {
      throw new Error(`Persona header "${name}" has an invalid value (contains control characters).`)
    }
    seen.add(lower)
    out.set(name, rawValue.trim())
  }
  return admitSessionSnapshot('extra_headers', custodyHeaderMap(Object.fromEntries(out)))
}

/** Persist the extra-header sidecar (owner-only). No-op for an empty map. */
export function writePersonaExtraHeadersFile(credentialPath: string, headers: HeaderBag): void {
  if (!headers || Object.keys(headers).length === 0) return
  const path = credentialPath + PERSONA_EXTRA_HEADERS_SUFFIX
  writeFileSync(path, JSON.stringify({ v: 1, headers }), { mode: 0o600, flag: 'wx' })
  chmodSync(path, 0o600)
}

/** Read the extra-header sidecar. Primary-header collisions are rejected at write time, so not re-checked here. */
export function readPersonaExtraHeadersFile(credentialPath: string): HeaderSidecarRead {
  return readHeaderSidecar(credentialPath, 'headers', headers =>
    normalizePersonaExtraHeaders(headers, { authKind: 'none' }),
  )
}

/**
 * Credential frame for a static persona: extra headers first, then the primary credential
 * header, which always wins on a (case-insensitive) name collision.
 */
export function staticPersonaFrame(persona: ResolvedPersona, secret: string): PersonaCredentialFrame {
  const primaryName = persona.authKind === 'bearer'
    ? 'Authorization'
    : persona.authKind === 'cookie' ? 'Cookie' : (persona.headerName ?? 'X-Api-Key')
  const headers = new Map<string, string>()
  for (const [name, value] of Object.entries(persona.extraHeaders ?? {})) {
    if (name.toLowerCase() !== primaryName.toLowerCase()) headers.set(name, value)
  }
  headers.set(primaryName, persona.authKind === 'bearer' ? 'Bearer ' + secret : secret)
  return { headers: Object.fromEntries(headers), cookies: [], storage: null }
}

