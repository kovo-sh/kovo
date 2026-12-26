/**
 * Login-persona header custody: `loginConfig.headers` ride on the login request only, while post-login
 * `extraHeaders` ride on authenticated resource requests and may reference values captured from the login
 * response through `$ref(capture:<name>)` slots. Every slot is resolved before a header leaves the host;
 * an unresolved or malformed slot fails closed so a literal `$ref(...)` never reaches the wire.
 *
 * The persona's primary session credential always wins a case-insensitive name collision with an extra
 * header: `Cookie` and `Authorization` are never taken from the extras (even when the session does not carry
 * them), nor is any header the session credential itself occupies. Every resolved extra-header value is
 * primary credential material for exact-secret redaction (only operator-declared persona identity is exempt).
 *
 * Errors name the header and capture slot only — never a header or capture value.
 */
import type { PersonaLoginConfig } from '../../../domain.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { BoundaryStore } from '../../core/ports/boundary-storage.ts'
import { enforcePersonaCanaryByteCeiling } from '../../run-safety-budgets.ts'
import {
  normalizePersonaExtraHeaders,
  readPersonaExtraHeadersFile,
} from './persona-extra-headers.ts'
import {
  custodyHeaderMap,
  type CustodyHeaderMap,
  type MintedPersonaSession,
  type PersonaCredentialFrame,
} from './vault-bundle.ts'
import type { SecretNeedleProvenance } from './vault-secret-needles.ts'

const CAPTURE_REF_RE = /\$ref\(capture:([A-Za-z0-9_.-]{1,64})\)/g
const REF_OPEN_MARKER = '$ref('
/** Credential headers a login session may occupy; extras never supply them. */
const LOGIN_CREDENTIAL_HEADER_NAMES: readonly string[] = ['cookie', 'authorization']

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
): CustodyHeaderMap {
  const headers = new Map(Object.entries(defaults))
  for (const [name, value] of Object.entries(loginConfig.headers ?? {})) {
    if (captureRefNames(name, value).length > 0) {
      throw new LoginHeaderRefError(
        'capture_ref_in_login_request',
        name,
        null,
        `Login header "${name}" cannot reference a login-response capture.`,
      )
    }
    for (const existing of [...headers.keys()]) {
      if (existing.toLowerCase() === name.toLowerCase()) headers.delete(existing)
    }
    headers.set(name, value)
  }
  return custodyHeaderMap(Object.fromEntries(headers))
}

/** A capture fills a slot only when present and non-blank. */
function captureResolves(captures: Readonly<Record<string, string>>, capture: string): boolean {
  const captured = Object.hasOwn(captures, capture) ? captures[capture] : undefined
  return captured !== undefined && captured.trim() !== ''
}

/** Substitute every `$ref(capture:<name>)` slot in one header value; missing/empty captures fail closed. */
function resolveHeaderValue(
  header: string,
  value: string,
  captures: Readonly<Record<string, string>>,
): string {
  for (const capture of captureRefNames(header, value)) {
    if (!captureResolves(captures, capture)) {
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
  headers: CustodyHeaderMap
  /** Resolved extra headers that reached the wire (primary-shadowed extras excluded) — redaction input. */
  secretHeaders: CustodyHeaderMap
}

/**
 * Resolve post-login `extraHeaders` against login-response `captures` and frame them with the primary
 * session credential headers. Resolved values are re-validated (name grammar, CR/LF/NUL, length) through
 * the shared persona extra-header normalizer before reaching the wire.
 */
export function resolvePostLoginHeaders(input: {
  extraHeaders: HeaderBag
  captures: Readonly<Record<string, string>>
  primaryHeaders: HeaderBag
}): ResolvedLoginHeaders {
  const resolved = new Map<string, string>()
  for (const [name, value] of Object.entries(input.extraHeaders ?? {})) {
    resolved.set(name, resolveHeaderValue(name, value, input.captures))
  }
  const validated = normalizePersonaExtraHeaders(Object.fromEntries(resolved), {
    authKind: 'login',
  })
  const primaryNames = new Set([
    ...LOGIN_CREDENTIAL_HEADER_NAMES,
    ...Object.keys(input.primaryHeaders ?? {}).map(name => name.toLowerCase()),
  ])
  const secretHeaders = custodyHeaderMap(
    Object.fromEntries(
      Object.entries(validated).filter(([name]) => !primaryNames.has(name.toLowerCase())),
    ),
  )
  return { headers: custodyHeaderMap({ ...secretHeaders, ...input.primaryHeaders }), secretHeaders }
}

/**
 * Credential frame for a login persona: the minted session frame with the operator's post-login extra-header
 * templates resolved against THIS session's captures and framed through {@link resolvePostLoginHeaders}. Resolving at
 * frame time binds every `$ref(capture:...)` slot to the live session (refreshed, rotated, or a worker clone's pool
 * session), never to a stale one. The session's credential headers stay primary; an extra header replaces a
 * same-named (case-insensitive) captured non-credential session header. No session frame means no extras either.
 */
export function loginPersonaFrame(
  persona: {
    extraHeaders?: HeaderBag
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
  const primaryHeaders = new Map<string, string>()
  const sessionHeaders = new Map<string, string>()
  for (const [name, value] of Object.entries(frame.headers)) {
    const lower = name.toLowerCase()
    const isCredential = LOGIN_CREDENTIAL_HEADER_NAMES.includes(lower) || lower === credentialName
    if (isCredential) primaryHeaders.set(name, value)
    else sessionHeaders.set(name, value)
  }
  const { headers } = resolvePostLoginHeaders({
    extraHeaders,
    captures: loginSessionCaptures(session),
    primaryHeaders: Object.fromEntries(primaryHeaders),
  })
  const framed = new Set(Object.keys(headers).map(name => name.toLowerCase()))
  const kept = [...sessionHeaders].filter(([name]) => !framed.has(name.toLowerCase()))
  return { ...frame, headers: { ...Object.fromEntries(kept), ...headers } }
}

/** The needle-builder member {@link registerLoginHeaderNeedles} feeds (structural: no builder import cycle). */
interface LoginHeaderNeedleSink {
  addHeader(
    placeholder: string,
    headerName: string,
    headerValue: string,
    provenance: SecretNeedleProvenance,
  ): void
}

/** Register every resolved extra-header value as a primary-credential exact-secret needle. */
export function registerLoginHeaderNeedles(
  builder: LoginHeaderNeedleSink,
  placeholder: string,
  resolved: Pick<ResolvedLoginHeaders, 'secretHeaders'>,
): void {
  for (const [name, value] of Object.entries(resolved.secretHeaders)) {
    builder.addHeader(placeholder, name, value, 'primary_credential')
  }
}

type PersonaTelemetrySink = Pick<BoundaryStore, 'event'>

/**
 * A login persona's canary markers with its login email appended, bounded by the registered physical byte ceiling
 * (`PERSONA_CANARY_MARKERS_MAX_BYTES`): the email counts toward the ceiling, and a cut emits
 * `persona.canary_markers.truncated` instead of silently dropping the email.
 */
export function withLoginEmailCanary(
  storage: PersonaTelemetrySink,
  handle: string,
  markers: readonly string[],
  email: string,
): string[] {
  if (!email || markers.some(m => m.toLowerCase() === email.toLowerCase())) return [...markers]
  const bounded = enforcePersonaCanaryByteCeiling([...markers, email])
  if (bounded.truncatedCount > 0) {
    storage.event(
      null,
      'persona.canary_markers.truncated',
      `Persona ${handle} canary markers hit the physical byte ceiling; ${bounded.truncatedCount} marker(s) not stored.`,
      {
        handle,
        truncatedCount: bounded.truncatedCount,
        totalBytes: bounded.totalBytes,
        source: 'login_email',
      },
    )
  }
  return bounded.markers
}

/**
 * Validate a login persona's post-login extra-header templates before they are persisted: header grammar and
 * forbidden names via the shared normalizer, and every `$ref(...)` slot must be a well-formed capture reference.
 */
export function loginHeaderTemplates(extraHeaders: HeaderBag): CustodyHeaderMap {
  const templates = custodyHeaderMap(
    normalizePersonaExtraHeaders(extraHeaders, { authKind: 'login' }),
  )
  for (const [name, value] of Object.entries(templates)) captureRefNames(name, value)
  return templates
}

/**
 * Named values the minted login session exposes to `$ref(capture:<name>)` slots: the session's response headers and
 * cookies (bundle cookies, plus the pairs of a cookie-typed session value). First declaration of a name wins.
 */
function loginSessionCaptures(session: MintedPersonaSession): Record<string, string> {
  const captures = new Map<string, string>()
  const add = (name: string, value: string) => {
    if (name && value && !captures.has(name)) captures.set(name, value)
  }
  for (const [name, value] of Object.entries(session.bundle?.headers ?? {})) add(name, value)
  for (const cookie of session.bundle?.cookies ?? []) add(cookie.name, cookie.value)
  if (session.headerType === 'cookie') {
    for (const pair of session.value.split(';')) {
      const eq = pair.indexOf('=')
      if (eq > 0) add(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim())
    }
  }
  return Object.fromEntries(captures)
}

function sessionPrimaryHeaders(session: MintedPersonaSession): Record<string, string> {
  if (!session.value) return {} // a session held in web storage alone leads with no header
  switch (session.headerType) {
    case 'cookie':
      return { Cookie: session.value }
    case 'bearer':
      return { Authorization: `Bearer ${session.value}` }
    case 'header':
      return { [session.headerName || 'X-Api-Key']: session.value }
    default: {
      const unknownType: never = session.headerType
      throw new Error(`Unknown minted session header type: ${JSON.stringify(unknownType)}`)
    }
  }
}

/** One `$ref(capture:<name>)` slot the persona's current session cannot fill (names only, never values). */
interface UnresolvedCaptureRef {
  header: string
  capture: string
}

interface BoundLoginExtraHeaders extends ResolvedLoginHeaders {
  /** Slot-bearing templates held back because no session exists yet (never sent as a literal `$ref(...)`). */
  deferredCaptureHeaders: number
  /** Slots the current session lacks: held back here, and {@link loginPersonaFrame} refuses to frame them. */
  unresolvedCaptureRefs: UnresolvedCaptureRef[]
  /** Templates considered for the wire (slot-free ones, plus slotted ones this session fills). */
  considered: number
}

/**
 * A login persona's extra-header templates bound to one session. Slot-free headers always bind; a slotted header binds
 * only when the session fills every slot. Without a session slotted headers are deferred; with a session that lacks a
 * capture (stale or rotated) they are reported as unresolved. Neither case throws: persona resolution must survive a
 * stale session so the re-login that repairs it (and the redaction keyring) can run. The wire stays fail-closed, since
 * {@link loginPersonaFrame} throws `unresolved_capture_ref` rather than send such a header.
 */
function bindLoginExtraHeaders(
  templates: Readonly<Record<string, string>>,
  session: MintedPersonaSession | null,
): BoundLoginExtraHeaders {
  const captures = session ? loginSessionCaptures(session) : {}
  const considered = new Map<string, string>()
  const unresolvedCaptureRefs: UnresolvedCaptureRef[] = []
  let deferredCaptureHeaders = 0
  for (const [header, value] of Object.entries(templates)) {
    const refs = captureRefNames(header, value)
    if (refs.length > 0 && !session) {
      deferredCaptureHeaders++
      continue
    }
    const missing = refs.filter(capture => !captureResolves(captures, capture))
    if (missing.length > 0) {
      unresolvedCaptureRefs.push(...missing.map(capture => ({ header, capture })))
      continue
    }
    considered.set(header, value)
  }
  const resolved = resolvePostLoginHeaders({
    extraHeaders: Object.fromEntries(considered),
    captures,
    primaryHeaders: session ? sessionPrimaryHeaders(session) : {},
  })
  return {
    ...resolved,
    deferredCaptureHeaders,
    unresolvedCaptureRefs,
    considered: considered.size,
  }
}

/**
 * Exact-secret needle input for a persona's extra headers: static sidecar values as stored; login templates bound to
 * the persona's current session through {@link bindLoginExtraHeaders}, so needles track the values the frame sends.
 */
export function personaExtraHeaderSecrets(persona: {
  readonly authKind: string
  readonly extraHeaders?: HeaderBag
  readonly session?: MintedPersonaSession | null | undefined
}): Pick<ResolvedLoginHeaders, 'secretHeaders'> {
  const extraHeaders = persona.extraHeaders ?? {}
  if (persona.authKind !== 'login') return { secretHeaders: custodyHeaderMap(extraHeaders) }
  return bindLoginExtraHeaders(extraHeaders, persona.session ?? null)
}

/**
 * Post-login extra-header TEMPLATES for one login persona, read from its 0600 `.headers` sidecar. The templates (not
 * resolved values) ride on `ResolvedPersona.extraHeaders`: {@link loginPersonaFrame} resolves them against the live
 * session on every frame, so a session minted, refreshed, or rotated after this call is never paired with stale or
 * missing slot values. Binding against the session on disk feeds the `vault.login_extra_headers.attached` telemetry;
 * a slot that session cannot fill is reported (`unresolvedCaptureRefs`), never thrown, so a stale session never blocks
 * the persona resolution its own re-login depends on. Malformed slots still throw.
 */
export function resolveLoginPersonaExtraHeaders(
  storage: PersonaTelemetrySink,
  persona: { readonly id: string; readonly handle: string },
  credentialPath: string,
  session: MintedPersonaSession | null,
): CustodyHeaderMap | undefined {
  const sidecar = readPersonaExtraHeadersFile(credentialPath)
  if (sidecar.kind === 'undeclared') return undefined
  const templates = sidecar.headers
  const bound = bindLoginExtraHeaders(templates, session)
  const attached = Object.keys(bound.secretHeaders).length
  const unresolved = bound.unresolvedCaptureRefs.length
  const staleNote =
    unresolved > 0
      ? ` ${unresolved} capture slot(s) missing from the stored session; re-login required before framing.`
      : ''
  storage.event(
    null,
    'vault.login_extra_headers.attached',
    `Persona ${persona.handle}: ${attached} post-login extra header(s) attached.${staleNote}`,
    {
      personaId: persona.id,
      handle: persona.handle,
      attached,
      shadowedByPrimary: bound.considered - attached,
      deferredCaptureHeaders: bound.deferredCaptureHeaders,
      unresolvedCaptureRefs: bound.unresolvedCaptureRefs,
    },
  )
  return templates
}
