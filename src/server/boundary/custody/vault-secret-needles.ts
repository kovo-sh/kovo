import { isRedactionCandidateHeader } from '../../core/http/credential-headers.ts'
import { shannonEntropyBitsPerChar } from '../../core/text/entropy.ts'
import { isStructuralCookieValue } from '../identity/cookie-ablation.ts'
import { buildSecretEncodingVariants, type NamedSecret } from '../../redact.ts'
import {
  type BrowserStorageBundle,
  isBrowserSessionConfig,
  type ResolvedPersona,
} from './vault-types.ts'
import type { PersonaCredentialBundle, PersonaStorageSnapshot } from './vault-bundle.ts'
import { refreshPersonaSecret, refreshPersonaSession } from './vault-credential-files.ts'
import { personaExtraHeaderSecrets, registerLoginHeaderNeedles } from './vault-login-headers.ts'

/** Minimum length for exact-scrub heuristic/derived persona secret needles (R3-H-10; raised from 4 to 8). */
export const MIN_PERSONA_SECRET_NEEDLE_LENGTH = 8
/** Minimum length for primary operator credentials (R4-H-2: never dropped by heuristic entropy/dictionary gates). */
export const MIN_PRIMARY_SECRET_NEEDLE_LENGTH = 4
/**
 * Explicit provenance tier for secret needles (R4-H-2):
 *  - `'primary_credential'`: operator-supplied credentials (`persona.secret`, static `secretHistory`,
 *    minted non-cookie session value, every value in an operator-configured `Cookie` header).
 *    Always registered with only the minimal length floor (`>= 4` chars) so weak/short/dictionary
 *    test credentials are never leaked in plaintext.
 *  - `'heuristic_derived'`: target-emitted or harvested tokens (`Set-Cookie`, `scrubTokens`,
 *    `bundleSecrets`, `extractBrowserBundleSecrets`, login session history). Filtered strictly by
 *    `isScrubbableDerivedValue` (value shape only, never the cookie/storage key name) so target-injected
 *    protocol substrings or structural URL/boolean values never pollute exact scrubbing.
 */
export type SecretNeedleProvenance = 'primary_credential' | 'heuristic_derived'

const NON_SECRET_SENTINELS = new Set(['browser_session', 'browser-session-state'])
/**
 * JSON literal grammar tokens. A cookie flag pair such as XWiki's `rememberme=true` inside an operator-supplied
 * `Cookie` header is not credential material; registering it as an exact needle rewrites every boolean/null token
 * in serialized JSON into an unquoted `[persona:<handle>:secret]` and corrupts the document.
 */
const JSON_LITERAL_TOKENS = new Set(['true', 'false', 'null'])
const PROVIDER_PROTOCOL_EVENT_RE =
  /^(?:response\.[a-z0-9_.]+|message_(?:start|delta|stop)|content_block_(?:start|delta|stop)|(?:text|thinking|signature|input_json)_delta)$/i

const PROTOCOL_AND_GENERIC_WORDS = new Set([
  'user',
  'auto',
  'text',
  'true',
  'false',
  'none',
  'null',
  'system',
  'model',
  'input',
  'output',
  'concise',
  'detailed',
  'assistant',
  'developer',
  'function',
  'function_call',
  'function_call_output',
  'custom_tool_call',
  'custom_tool_call_output',
  'input_text',
  'output_text',
  'summary_text',
  'tool_use',
  'tool_result',
  'tool_choice',
  'required',
  'optional',
  'completed',
  'in_progress',
  'incomplete',
  'disabled',
  'enabled',
  'adaptive',
  'summarized',
  'ephemeral',
  'undefined',
  'standard',
  'default',
  'anonymous',
  'localhost',
  'unused',
  'ready',
  'pending',
  'error',
  'aborted',
  'browser_session',
  'browser-session-state',
  'application/json',
  'text/html',
  'text/plain',
  'message',
  'messages',
  'reasoning',
  'thinking',
  'refusal',
  'image',
  'document',
  'object',
  'string',
  'number',
  'boolean',
  'array',
  'properties',
  'strict',
  'high',
  'medium',
  'low',
])

const JWT_LIKE_RE = /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?$/
const COOKIE_PAIR_SINGLE_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}=[^;\r\n]*$/
function distinctCharCount(value: string): number {
  return new Set(value).size
}

/**
 * Minimal floor for primary operator-supplied credentials (R4-H-2):
 * accepts any non-sentinel secret of >= 4 chars regardless of dictionary class, casing, or entropy,
 * except bare JSON literal tokens (`true`/`false`/`null`), which are flags, never credentials.
 */
export function isAcceptablePrimarySecretNeedle(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed.length < MIN_PRIMARY_SECRET_NEEDLE_LENGTH) return false
  if (NON_SECRET_SENTINELS.has(trimmed)) return false
  if (JSON_LITERAL_TOKENS.has(trimmed.toLowerCase())) return false
  return true
}

/**
 * Quality gate for heuristic/derived exact-scrub secret needles (R3-H-10 / R4-H-2 / R4-H-17):
 *  - length >= 8 characters (blocks short words like `user`, `auto`, `text`, `true`, `none`)
 *  - rejects protocol/generic dictionary tokens, provider SSE event names, and low-entropy strings
 *  - for 8..11 char values, rejects plain lowercase/underscore dictionary words (e.g. `input_text`,
 *    `standard`, `dark_mode`) while retaining real mixed-class tokens, passwords, and session IDs
 */
export function isAcceptableSecretNeedle(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed.length < MIN_PERSONA_SECRET_NEEDLE_LENGTH) return false
  if (JWT_LIKE_RE.test(trimmed)) return true
  if (PROTOCOL_AND_GENERIC_WORDS.has(trimmed.toLowerCase())) return false
  if (PROVIDER_PROTOCOL_EVENT_RE.test(trimmed)) return false
  if (distinctCharCount(trimmed) < 4) return false
  if (shannonEntropyBitsPerChar(trimmed) < 1.8) return false
  if (trimmed.length < 12 && /^[a-z_]+$/.test(trimmed)) return false
  return true
}

/**
 * Value-shape gate for heuristic/derived cookie and web-storage values (R4-H-17). The cookie name or storage
 * key is never consulted: names are framework-/target-chosen (see `identity/cookie-ablation.ts`), so a name
 * wordlist both misses opaque session names (leak) and admits auxiliary ones. A value qualifies when it passes
 * `isAcceptableSecretNeedle` and is not a structural URL / path / boolean value. Long enum-like values
 * (`dark_mode_enabled`) are over-redacted rather than risk leaking a lowercase session value (fail closed).
 */
export function isScrubbableDerivedValue(value: string): boolean {
  const cleaned = value.trim().replace(/^["']|["']$/g, '')
  return isAcceptableSecretNeedle(cleaned) && !isStructuralCookieValue(cleaned)
}

function stripBase64Padding(value: string): string {
  let end = value.length
  while (end > 0 && value[end - 1] === '=') end -= 1
  return value.slice(0, end)
}

/**
 * Secret parts of an HTTP `Basic` credential (`Basic <b64(user:password)>`): the bare base64 token, the decoded
 * `user:password` pair, and the password. The user id alone is an identifier, never a needle. Returns `[]` for
 * non-Basic values and only the token when it does not canonically decode as UTF-8 base64 (no garbage needles).
 */
function basicCredentialSecretParts(value: string): string[] {
  const trimmed = value.trim()
  if (trimmed.slice(0, 6).toLowerCase() !== 'basic ') return []
  const token = trimmed.slice(6).trim()
  if (!token) return []
  const decoded = Buffer.from(token, 'base64').toString('utf8')
  const canonical = Buffer.from(decoded, 'utf8').toString('base64')
  if (!decoded || stripBase64Padding(canonical) !== stripBase64Padding(token)) return [token]
  const colon = decoded.indexOf(':')
  return colon < 0 ? [token, decoded] : [token, decoded, decoded.slice(colon + 1)]
}

export function looksLikeCookieHeaderString(raw: string): boolean {
  const trimmed = raw.trim()
  if (!trimmed || !trimmed.includes('=')) return false
  if (COOKIE_PAIR_SINGLE_RE.test(trimmed)) return true
  if (!trimmed.includes(';')) return false
  const parts = trimmed
    .split(';')
    .map(p => p.trim())
    .filter(Boolean)
  if (parts.length === 0) return false
  return parts.every(p => COOKIE_PAIR_SINGLE_RE.test(p))
}

export interface SecretNeedleBuilder {
  addRaw(
    placeholder: string,
    value: string | undefined,
    provenance: SecretNeedleProvenance,
  ): boolean
  addCookiePair(
    placeholder: string,
    name: string,
    value: string,
    provenance: SecretNeedleProvenance,
  ): boolean
  addCookieHeader(
    placeholder: string,
    rawCookieHeader: string | undefined,
    provenance: SecretNeedleProvenance,
    options?: { isSetCookie?: boolean },
  ): boolean
  addHeader(
    placeholder: string,
    headerName: string,
    headerValue: string,
    provenance: SecretNeedleProvenance,
  ): void
  addBundle(
    placeholder: string,
    bundle: PersonaCredentialBundle | undefined,
    provenance?: SecretNeedleProvenance,
  ): void
  addBrowserBundle(
    placeholder: string,
    bundle: BrowserStorageBundle | undefined,
    provenance?: SecretNeedleProvenance,
  ): void
  addPersona(
    persona: ResolvedPersona,
    options?: { placeholder?: string; refreshFromDisk?: boolean | undefined },
  ): void
  build(): NamedSecret[]
  values(): string[]
}

/**
 * Shared provenance-tiered exact-secret needle builder (R4-H-2 / R4-H-17).
 *
 * Single authoritative policy shared by `personaSecrets`, `bundleSecrets`,
 * `extractBrowserBundleSecrets`, `writePersonaSessionFile`, `extractScrubbableCookieMapNeedles`,
 * and `verify-rpc.ts` (`getKernelSecrets`).
 */
export function createSecretNeedleBuilder(): SecretNeedleBuilder {
  const out: NamedSecret[] = []
  const seen = new Set<string>()
  // Operator-declared persona identity (handle, role label, tenant ref) is published to the model and UI by design;
  // it is never secret material, so an exact needle equal to one would only corrupt RBAC reasoning text.
  const personaIdentityLabels = new Set<string>()

  const pushVerified = (placeholder: string, value: string): boolean => {
    if (!value) return false
    const key = `${placeholder}\0${value}`
    if (seen.has(key)) return false
    seen.add(key)
    out.push({ value, placeholder })
    return true
  }

  const addRaw = (
    placeholder: string,
    value: string | undefined,
    provenance: SecretNeedleProvenance,
  ): boolean => {
    if (!value) return false
    const accept =
      provenance === 'primary_credential'
        ? isAcceptablePrimarySecretNeedle
        : isAcceptableSecretNeedle
    if (!accept(value)) return false
    const pushed = pushVerified(placeholder, value)
    // A `Basic` credential also leaks as its bare token, decoded pair, or password: register each under the same gate.
    for (const part of basicCredentialSecretParts(value)) {
      if (accept(part)) pushVerified(placeholder, part)
    }
    return pushed
  }

  const addCookiePair = (
    placeholder: string,
    name: string,
    value: string,
    provenance: SecretNeedleProvenance,
  ): boolean => {
    if (!name.trim()) return false
    const cleaned = value.trim().replace(/^["']|["']$/g, '')
    if (!cleaned) return false
    const accept =
      provenance === 'primary_credential'
        ? isAcceptablePrimarySecretNeedle
        : isScrubbableDerivedValue
    if (!accept(cleaned)) return false
    pushVerified(placeholder, cleaned)
    // A percent-encoded cookie value also leaks decoded (JSON echoes, rendered pages): register it under the same gate.
    const decoded = urlDecodedCookieValue(cleaned)
    if (decoded !== null && accept(decoded)) pushVerified(placeholder, decoded)
    return true
  }

  /** Web-storage values are admitted by value shape alone; primary-tier storage keeps the minimal floor. */
  const addStorageValue = (
    placeholder: string,
    value: string,
    provenance: SecretNeedleProvenance,
  ): void => {
    if (provenance === 'heuristic_derived' && !isScrubbableDerivedValue(value)) return
    addRaw(placeholder, value, provenance)
  }

  const addCookieHeader = (
    placeholder: string,
    rawCookieHeader: string | undefined,
    provenance: SecretNeedleProvenance,
    options: { isSetCookie?: boolean } = {},
  ): boolean => {
    const trimmedHeader = (rawCookieHeader ?? '').trim()
    if (!trimmedHeader) return false
    const isSetCookie = Boolean(options.isSetCookie)
    const pairs = cookieHeaderPairs(trimmedHeader, isSetCookie)
    let matchedAny = false
    for (const pair of pairs) {
      const eq = pair.indexOf('=')
      if (eq <= 0) continue
      const cookieName = pair.slice(0, eq).trim()
      const cookieValue = pair
        .slice(eq + 1)
        .trim()
        .replace(/^["']|["']$/g, '')
      if (addCookiePair(placeholder, cookieName, cookieValue, provenance)) {
        matchedAny = true
      }
    }
    if (!matchedAny && provenance === 'primary_credential' && !trimmedHeader.includes('=')) {
      return addRaw(placeholder, trimmedHeader, 'primary_credential')
    }
    const headerMinLen =
      provenance === 'primary_credential'
        ? MIN_PRIMARY_SECRET_NEEDLE_LENGTH
        : MIN_PERSONA_SECRET_NEEDLE_LENGTH
    if (matchedAny && trimmedHeader.length >= headerMinLen) {
      const fullValue = isSetCookie ? pairs[0]!.trim() : trimmedHeader
      if (fullValue.length >= headerMinLen) {
        pushVerified(placeholder, fullValue)
      }
    }
    return matchedAny
  }

  const addHeader = (
    placeholder: string,
    headerName: string,
    headerValue: string,
    provenance: SecretNeedleProvenance,
  ): void => {
    if (provenance === 'heuristic_derived' && !isRedactionCandidateHeader(headerName)) return
    const lower = headerName.toLowerCase()
    if (lower === 'cookie' || lower === 'set-cookie') {
      addCookieHeader(placeholder, headerValue, provenance, { isSetCookie: lower === 'set-cookie' })
      return
    }
    const trimmed = headerValue.replace(/^Bearer\s+/i, '').trim()
    addRaw(placeholder, trimmed, provenance)
  }

  const addBundle = (
    placeholder: string,
    bundle: PersonaCredentialBundle | undefined,
    provenance: SecretNeedleProvenance = 'heuristic_derived',
  ): void => {
    if (!bundle) return
    for (const cookie of bundle.cookies ?? []) {
      addCookiePair(placeholder, cookie.name, cookie.value, provenance)
    }
    for (const [name, value] of Object.entries(bundle.headers ?? {})) {
      addHeader(placeholder, name, value, provenance)
    }
    const collectStorageSecrets = (snapshot: PersonaStorageSnapshot | undefined) => {
      for (const scope of [snapshot?.localStorage, snapshot?.sessionStorage]) {
        for (const value of Object.values(scope ?? {})) {
          addStorageValue(placeholder, value, provenance)
        }
      }
    }
    collectStorageSecrets(bundle.storage)
    for (const snapshot of Object.values(bundle.storageByOrigin ?? {})) {
      collectStorageSecrets(snapshot)
    }
    for (const attachment of bundle.attachments ?? []) {
      for (const [name, value] of Object.entries(attachment.headers ?? {})) {
        addHeader(placeholder, name, value, provenance)
      }
    }
  }

  const addBrowserBundle = (
    placeholder: string,
    bundle: BrowserStorageBundle | undefined,
    provenance: SecretNeedleProvenance = 'heuristic_derived',
  ): void => {
    if (!bundle) return
    for (const cookie of bundle.storageState.cookies) {
      addCookiePair(placeholder, cookie.name, cookie.value, provenance)
    }
    for (const origin of bundle.storageState.origins) {
      for (const item of origin.localStorage) {
        addStorageValue(placeholder, item.value, provenance)
      }
    }
    const addHeaderMap = (headers: Record<string, string> | undefined) => {
      for (const [name, value] of Object.entries(headers ?? {})) {
        addHeader(placeholder, name, value, provenance)
      }
    }
    addHeaderMap(bundle.observedHeaders)
    for (const originHeaders of Object.values(bundle.observedHeadersByOrigin ?? {})) {
      addHeaderMap(originHeaders)
    }
  }

  const addPersona = (
    persona: ResolvedPersona,
    options: { placeholder?: string; refreshFromDisk?: boolean | undefined } = {},
  ): void => {
    if (options.refreshFromDisk !== false) {
      try {
        if (persona.authKind === 'login') {
          refreshPersonaSession(persona)
        } else {
          refreshPersonaSecret(persona)
        }
      } catch {
        /* keep cached history if file permissions changed */
      }
    }

    for (const label of [persona.handle, persona.roleLabel, persona.tenantRef]) {
      const trimmed = label?.trim()
      if (trimmed) personaIdentityLabels.add(trimmed)
    }
    const placeholder = options.placeholder ?? `[persona:${persona.handle}:secret]`
    const isBrowserSession =
      persona.authKind === 'login' &&
      isBrowserSessionConfig(persona.loginConfig as { adapter?: string } | null)

    // 1. Primary static operator credential (always primary_credential except browser_session sentinel/bundle fallback).
    if (persona.secret) {
      if (persona.authKind === 'cookie') {
        addCookieHeader(placeholder, persona.secret, 'primary_credential')
      } else if (isBrowserSession) {
        const isPrimaryNonCookieSession =
          persona.session &&
          persona.session.headerType !== 'cookie' &&
          persona.secret === persona.session.value
        if (isPrimaryNonCookieSession) {
          addRaw(placeholder, persona.secret, 'primary_credential')
        } else if (looksLikeCookieHeaderString(persona.secret)) {
          addCookieHeader(placeholder, persona.secret, 'heuristic_derived')
        } else {
          addRaw(placeholder, persona.secret, 'heuristic_derived')
        }
      } else {
        // bearer, header, or login email+password / imported cookie or token: ALWAYS primary_credential!
        addRaw(placeholder, persona.secret, 'primary_credential')
      }
    }

    // 2. Active minted session value.
    if (persona.session?.value) {
      if (persona.session.headerType === 'cookie') {
        // Target-emitted Set-Cookie session header: apply the value-shape heuristic gate (R4-H-17).
        addCookieHeader(placeholder, persona.session.value, 'heuristic_derived')
      } else {
        // Single minted bearer/header credential: always primary_credential (R4-H-2).
        addRaw(placeholder, persona.session.value, 'primary_credential')
      }
    }

    // 3. Historical operator secrets (primary for static personas; heuristic for login mixed history).
    for (const raw of persona.secretHistory ?? []) {
      if (!raw) continue
      if (persona.authKind === 'cookie') {
        addCookieHeader(placeholder, raw, 'primary_credential')
      } else if (persona.authKind !== 'login') {
        addRaw(placeholder, raw, 'primary_credential')
      } else {
        // Never misparse a login password containing `=` as a cookie pair.
        if (!isBrowserSession && raw === persona.secret) {
          addRaw(placeholder, raw, 'primary_credential')
        } else if (looksLikeCookieHeaderString(raw)) {
          addCookieHeader(placeholder, raw, 'heuristic_derived')
        } else {
          addRaw(placeholder, raw, 'heuristic_derived')
        }
      }
    }

    // 4. Target-derived session scrubTokens & bundle secrets: always heuristic_derived.
    for (const tok of persona.session?.scrubTokens ?? []) {
      if (!tok) continue
      if (looksLikeCookieHeaderString(tok)) {
        addCookieHeader(placeholder, tok, 'heuristic_derived')
      } else {
        addRaw(placeholder, tok, 'heuristic_derived')
      }
    }
    addBundle(placeholder, persona.session?.bundle, 'heuristic_derived')
    // 5. Operator extra headers (static sidecar values, or login templates bound to the current session): primary.
    registerLoginHeaderNeedles({ addHeader }, placeholder, personaExtraHeaderSecrets(persona))
  }

  const finalize = (): NamedSecret[] =>
    disjointFromPlaceholders(out.filter(entry => !personaIdentityLabels.has(entry.value.trim())))

  return {
    addRaw,
    addCookiePair,
    addCookieHeader,
    addHeader,
    addBundle,
    addBrowserBundle,
    addPersona,
    build: finalize,
    values: () => [...new Set(finalize().map(entry => entry.value))],
  }
}

/**
 * `name=value` pairs of one `Cookie` / `Set-Cookie` header value. A `Cookie` value carries `;`-separated pairs. A
 * `Set-Cookie` value carries one leading pair per cookie, and several cookies arrive newline- or comma-joined when a
 * header map flattens them: a comma only starts a new cookie when the next segment opens a `token=` pair, so an
 * attribute such as `Expires=Wed, 21 Oct 2026 07:28:00 GMT` stays inside its cookie.
 */
export function cookieHeaderPairs(raw: string, isSetCookie: boolean): string[] {
  if (!isSetCookie) return raw.split(';')
  return raw.split(/\r?\n|,(?=\s*[^\s;,=]+=)/).map(cookie => cookie.split(';')[0] ?? '')
}

/** URL-decoded form of a percent-encoded cookie value; `null` when nothing decodes or the escapes are malformed. */
export function urlDecodedCookieValue(value: string): string | null {
  if (!/%[0-9A-Fa-f]{2}/.test(value)) return null
  let decoded: string
  try {
    decoded = decodeURIComponent(value)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
  return decoded !== value && decoded.length > 0 ? decoded : null
}

/** Opaque fallback for a persona whose `[persona:<handle>:secret]` placeholder embeds a registered needle. */
const COLLISION_FALLBACK_PLACEHOLDER = '[persona:redacted]'
/** Last-resort fallback when a needle also occurs inside `COLLISION_FALLBACK_PLACEHOLDER` (e.g. `persona`). */
const COLLISION_TERMINAL_PLACEHOLDER = '[redacted]'

/**
 * Idempotency guard: an emitted placeholder must never contain a registered needle (or any of its encoded forms),
 * otherwise a second redaction pass re-wraps it (`[persona:[persona:a:secret]:secret]`) and a handle equal to the
 * secret discloses it. Colliding placeholders are swapped for the first opaque fallback that embeds no needle; the
 * needle itself is always kept (fail closed).
 */
function disjointFromPlaceholders(entries: readonly NamedSecret[]): NamedSecret[] {
  const forms = new Set<string>()
  for (const { value } of entries) {
    for (const form of buildSecretEncodingVariants(value)) forms.add(form)
  }
  const embedsNeedle = (placeholder: string): boolean => {
    for (const form of forms) if (placeholder.includes(form)) return true
    return false
  }
  const resolved = new Map<string, string>()
  const placeholderFor = (placeholder: string): string => {
    let next = resolved.get(placeholder)
    if (next === undefined) {
      if (!embedsNeedle(placeholder)) next = placeholder
      else if (!embedsNeedle(COLLISION_FALLBACK_PLACEHOLDER)) next = COLLISION_FALLBACK_PLACEHOLDER
      else next = COLLISION_TERMINAL_PLACEHOLDER
      resolved.set(placeholder, next)
    }
    return next
  }
  return entries.map(entry => {
    const placeholder = placeholderFor(entry.placeholder)
    return placeholder === entry.placeholder ? entry : { value: entry.value, placeholder }
  })
}

/**
 * Extracts scrubbable exact-needle values from a target-emitted `Set-Cookie` / browser cookie map,
 * applying the value-shape gate (`isScrubbableDerivedValue`) per cookie value (R4-H-17).
 */
export function extractScrubbableCookieMapNeedles(cookies: ReadonlyMap<string, string>): string[] {
  if (cookies.size === 0) return []
  const builder = createSecretNeedleBuilder()
  let matchedAny = false
  const pairs: string[] = []
  for (const [name, value] of cookies.entries()) {
    pairs.push(`${name}=${value}`)
    if (builder.addCookiePair('[cookie]', name, value, 'heuristic_derived')) {
      matchedAny = true
    }
  }
  const fullHeader = pairs.join('; ')
  if (matchedAny && fullHeader.length >= MIN_PERSONA_SECRET_NEEDLE_LENGTH) {
    builder.addCookieHeader('[cookie]', fullHeader, 'heuristic_derived')
  }
  return builder.values()
}

/** All secret material inside a bundle (secret-shaped cookie/storage values, sensitive headers). */
export function bundleSecrets(bundle: PersonaCredentialBundle | undefined): string[] {
  if (!bundle) return []
  const builder = createSecretNeedleBuilder()
  builder.addBundle('[bundle]', bundle, 'heuristic_derived')
  return builder.values()
}
