/**
 * Login-persona header custody: `loginConfig.headers` ride on the login request only, while post-login
 * `extraHeaders` ride on authenticated resource requests and may reference values captured from the login
 * response through `$ref(capture:<name>)` slots. Every slot is resolved before a header leaves the host;
 * an unresolved or malformed slot fails closed so a literal `$ref(...)` never reaches the wire.
 *
 * The persona's primary session credential always wins a case-insensitive name collision with an extra
 * header: `Cookie` and `Authorization` are never taken from the extras (even when the session does not carry
 * them), nor is any header the session credential itself occupies. Every resolved extra-header value is
 * primary credential material for exact-secret redaction.
 *
 * Errors name the header and capture slot only — never a header or capture value.
 */
import type { PersonaLoginConfig } from '../../../domain.ts'
import { normalizePersonaExtraHeaders } from './persona-extra-headers.ts'
import type { MintedPersonaSession, PersonaCredentialFrame } from './vault-bundle.ts'
import type { SecretNeedleBuilder } from './vault-secret-needles.ts'

const CAPTURE_REF_RE = /\$ref\(capture:([A-Za-z0-9_.-]{1,64})\)/g
const REF_OPEN_MARKER = '$ref('
/** Credential headers a login session may occupy; extras never supply them. */
const LOGIN_CREDENTIAL_HEADER_NAMES: readonly string[] = ['cookie', 'authorization']
/** Minted sessions carry no login-response captures yet, so every post-login `$ref(capture:...)` slot fails closed. */
const NO_LOGIN_CAPTURES: Readonly<Record<string, string>> = Object.freeze({})

export type LoginHeaderRefErrorCode =
  | 'malformed_capture_ref'
  | 'unresolved_capture_ref'
  | 'capture_ref_in_login_request'

/** Typed fail-closed error for `$ref(capture:...)` header slots. */
export class LoginHeaderRefError extends Error {
  readonly code: LoginHeaderRefErrorCode
  readonly header: string
  readonly capture: string | null

  constructor(
    code: LoginHeaderRefErrorCode,
    header: string,
    capture: string | null,
    message: string,
  ) {
    super(message)
    this.name = 'LoginHeaderRefError'
    this.code = code
    this.header = header
    this.capture = capture
  }
}

/**
 * Capture names referenced by one header value. Throws `malformed_capture_ref` when a `$ref(` opener is
 * left over after removing every well-formed `$ref(capture:<name>)` slot.
 */
export function captureRefNames(header: string, value: string): string[] {
  const names = [...value.matchAll(CAPTURE_REF_RE)].map(match => match[1] ?? '')
  if (value.replace(CAPTURE_REF_RE, '').includes(REF_OPEN_MARKER)) {
    throw new LoginHeaderRefError(
      'malformed_capture_ref',
      header,
      null,
      `Persona header "${header}" has a malformed "$ref(...)" slot (expected "$ref(capture:<name>)").`,
    )
  }
  return names
}

/**
 * Headers for the login request itself: transport defaults first, then operator `loginConfig.headers`.
 * Login-request headers can never reference a capture (none exist before the login response).
 */
export function loginRequestHeaders(
  loginConfig: PersonaLoginConfig,
  defaults: Readonly<Record<string, string>>,
): Record<string, string> {
  const headers: Record<string, string> = { ...defaults }
  for (const [name, value] of Object.entries(loginConfig.headers ?? {})) {
    if (captureRefNames(name, value).length > 0) {
      throw new LoginHeaderRefError(
        'capture_ref_in_login_request',
        name,
        null,
        `Login header "${name}" cannot reference a login-response capture.`,
      )
    }
    for (const existing of Object.keys(headers)) {
      if (existing.toLowerCase() === name.toLowerCase()) delete headers[existing]
    }
    headers[name] = value
  }
  return headers
}

/** Substitute every `$ref(capture:<name>)` slot in one header value; missing/empty captures fail closed. */
function resolveHeaderValue(
  header: string,
  value: string,
  captures: Readonly<Record<string, string>>,
): string {
  for (const capture of captureRefNames(header, value)) {
    const captured = Object.hasOwn(captures, capture) ? captures[capture] : undefined
    if (captured === undefined || !captured.trim()) {
      throw new LoginHeaderRefError(
        'unresolved_capture_ref',
        header,
        capture,
        `Persona header "${header}" references capture "${capture}", which the login response did not provide.`,
      )
    }
  }
  return value.replace(CAPTURE_REF_RE, (_slot, capture: string) => captures[capture] ?? '')
}

export interface ResolvedLoginHeaders {
  /** Wire headers for authenticated resource requests: resolved extras, then the primary credential. */
  headers: Record<string, string>
  /** Resolved extra headers that reached the wire (primary-shadowed extras excluded) — redaction input. */
  secretHeaders: Record<string, string>
}

/**
 * Resolve post-login `extraHeaders` against login-response `captures` and frame them with the primary
 * session credential headers. Resolved values are re-validated (name grammar, CR/LF/NUL, length) through
 * the shared persona extra-header normalizer before reaching the wire.
 */
export function resolvePostLoginHeaders(input: {
  extraHeaders: Readonly<Record<string, string>>
  captures: Readonly<Record<string, string>>
  primaryHeaders: Readonly<Record<string, string>>
}): ResolvedLoginHeaders {
  const resolved: Record<string, string> = {}
  for (const [name, value] of Object.entries(input.extraHeaders)) {
    resolved[name] = resolveHeaderValue(name, value, input.captures)
  }
  const validated = normalizePersonaExtraHeaders(resolved, { authKind: 'login' })
  const primaryNames = new Set([
    ...LOGIN_CREDENTIAL_HEADER_NAMES,
    ...Object.keys(input.primaryHeaders).map(name => name.toLowerCase()),
  ])
  const secretHeaders = Object.fromEntries(
    Object.entries(validated).filter(([name]) => !primaryNames.has(name.toLowerCase())),
  )
  return { headers: { ...secretHeaders, ...input.primaryHeaders }, secretHeaders }
}

/**
 * Credential frame for a login persona: the minted session frame with the operator's post-login extra headers
 * resolved and framed through {@link resolvePostLoginHeaders}. The session's credential headers stay primary; an
 * extra header replaces a same-named (case-insensitive) captured non-credential session header. No session frame
 * means no extras either.
 */
export function loginPersonaFrame(
  persona: {
    extraHeaders?: Readonly<Record<string, string>> | undefined
    headerName: string | null
  },
  session: MintedPersonaSession | null,
  frame: PersonaCredentialFrame | null,
): PersonaCredentialFrame | null {
  const extraHeaders = persona.extraHeaders ?? {}
  if (!frame || !session || Object.keys(extraHeaders).length === 0) return frame
  // Mirrors frameForSessionOrigin's custom-header naming so the session credential header is always primary.
  const credentialName =
    session.headerType === 'header'
      ? (session.headerName || persona.headerName || 'X-Api-Key').toLowerCase()
      : null
  const primaryHeaders: Record<string, string> = {}
  const sessionHeaders: Record<string, string> = {}
  for (const [name, value] of Object.entries(frame.headers)) {
    const lower = name.toLowerCase()
    const isCredential = LOGIN_CREDENTIAL_HEADER_NAMES.includes(lower) || lower === credentialName
    if (isCredential) primaryHeaders[name] = value
    else sessionHeaders[name] = value
  }
  const { headers } = resolvePostLoginHeaders({
    extraHeaders,
    captures: NO_LOGIN_CAPTURES,
    primaryHeaders,
  })
  const framed = new Set(Object.keys(headers).map(name => name.toLowerCase()))
  const kept = Object.entries(sessionHeaders).filter(([name]) => !framed.has(name.toLowerCase()))
  return { ...frame, headers: { ...Object.fromEntries(kept), ...headers } }
}

/** Register every resolved extra-header value as a primary-credential exact-secret needle. */
export function registerLoginHeaderNeedles(
  builder: SecretNeedleBuilder,
  placeholder: string,
  resolved: ResolvedLoginHeaders,
): void {
  for (const [name, value] of Object.entries(resolved.secretHeaders)) {
    builder.addHeader(placeholder, name, value, 'primary_credential')
  }
}
