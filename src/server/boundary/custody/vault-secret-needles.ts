import { credentialBareForms } from '../../core/http/auth-credentials.ts'
import { isRedactionCandidateHeader } from '../../core/http/credential-headers.ts'
import { shannonEntropyBitsPerChar } from '../../core/text/entropy.ts'
import { isAsciiHex } from '../../core/text/ascii-chars.ts'
import { isStructuralCookieValue } from '../identity/cookie-ablation.ts'
import { classifyDerivedNeedleValue, isFailClosedScrubWordChain } from './derived-needle-gate.ts'
import { createObservedHeaderVariance } from './observed-header-variance.ts'
import { buildSecretEncodingVariants, type NamedSecret } from '../../redact.ts'
import { canonicalOrigin, type PersonaSessionSnapshot } from './persona-session-snapshot.ts'
import { isBrowserSessionConfig, type ResolvedPersona } from './vault-types.ts'
import {
  custodyHeaderMap,
  type PersonaCredentialBundle,
  type PersonaStorageSnapshot,
} from './vault-bundle.ts'
import {
  readSessionFileState,
  refreshPersonaSecret,
  refreshPersonaSession,
} from './vault-credential-files.ts'
import { issuedHeaderValues } from './vault-header-custody.ts'
import { indexedDbSecretCandidates } from './vault-indexeddb.ts'
import { personaSlotSecrets, personaTotpSeed } from './vault-persona-slots.ts'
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
 *    value shape only (never the cookie/storage key name; `isScrubbableDerivedValue`) so target-injected
 *    protocol substrings or structural URL/boolean values never pollute exact scrubbing.
 */
export type SecretNeedleProvenance = 'primary_credential' | 'heuristic_derived'

/** Host-owned session-state sentinels stored where a secret value would sit; never credential material. */
type NonSecretSentinel = 'browser_session' | 'browser-session-state'
const NON_SECRET_SENTINELS: Readonly<Record<NonSecretSentinel, true>> = {
  browser_session: true,
  'browser-session-state': true,
}
/**
 * JSON literal grammar tokens. A cookie flag pair such as app-a's `rememberme=true` inside an operator-supplied
 * `Cookie` header is not credential material; registering it as an exact needle rewrites every boolean/null token
 * in serialized JSON into an unquoted `[persona:<handle>:secret]` and corrupts the document.
 */
type JsonLiteralToken = 'true' | 'false' | 'null'
const JSON_LITERAL_TOKENS: Readonly<Record<JsonLiteralToken, true>> = {
  true: true,
  false: true,
  null: true,
}
/**
 * One `cookie-pair`: a `token` name, also bracketed (`app[session]`), `=` a value free of `;` / CR / LF. Narrower than
 * the custody cookie-name grammar on purpose: a URL or JSON secret that holds a `=` must stay one whole needle.
 */
const isSingleCookiePair = (text: string): boolean =>
  // @syntactic-regex: rfc RFC 6265 §4.1.1 cookie-pair — RFC 9110 §5.6.2 tchar token name, `[` and `]`
  /^[!#$%&'*+\-.^_`|~0-9A-Za-z[\]]+=[^;\r\n]*$/.test(text)
const isQuoteChar = (ch: string | undefined): boolean => ch === '"' || ch === "'"
/** Drop one leading and one trailing quote character (`"` or `'`, independently) from a cookie value. */
function stripEdgeQuotes(value: string): string {
  let start = 0
  let end = value.length
  if (end > 0 && isQuoteChar(value[0])) start = 1
  if (end > start && isQuoteChar(value[end - 1])) end -= 1
  return value.slice(start, end)
}
/** RFC 3986 `pct-encoded` triplet (`%` HEXDIG HEXDIG) anywhere in the value. */
function hasPercentEscape(value: string): boolean {
  for (let i = value.indexOf('%'); i >= 0; i = value.indexOf('%', i + 1)) {
    if (isAsciiHex(value[i + 1]) && isAsciiHex(value[i + 2])) return true
  }
  return false
}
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
  if (Object.hasOwn(NON_SECRET_SENTINELS, trimmed)) return false
  if (Object.hasOwn(JSON_LITERAL_TOKENS, trimmed.toLowerCase())) return false
  return true
}

/**
 * Quality gate for heuristic/derived exact-scrub secret needles (R3-H-10 / R4-H-2 / R4-H-17 / c83):
 *  - length >= 8 characters (blocks short words like `user`, `auto`, `text`, `true`, `none`)
 *  - JWTs are accepted unconditionally; protocol event names, field / enum identifiers, media types, and static
 *    routes are rejected by their grammar (`derived-needle-gate.ts`), never by a wordlist
 *  - low-diversity / low-entropy strings are rejected
 */
export function isAcceptableSecretNeedle(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed.length < MIN_PERSONA_SECRET_NEEDLE_LENGTH) return false
  const verdict = classifyDerivedNeedleValue(trimmed)
  if (verdict.kind === 'structural') return false
  if (verdict.basis === 'jwt') return true
  return distinctCharCount(trimmed) >= 4 && shannonEntropyBitsPerChar(trimmed) >= 1.8
}

/**
 * Derived values fail closed on long single-case word chains (shared `isFailClosedScrubWordChain`): over-redacting a
 * long enum (`dark_mode_enabled`) costs nothing while leaking an app-minted lowercase token
 * (`app_local_token_secret_aaaa`) is a custody breach. Only the target-emitted cookie path (`addCookiePair`) keeps
 * the strict gate (R4-H-17: a target-planted `Set-Cookie` provider event name must never become an exact-scrub needle).
 */
function isLongDerivedWordChain(cleaned: string): boolean {
  return !isStructuralCookieValue(cleaned) && isFailClosedScrubWordChain(cleaned)
}

/**
 * Value-shape gate for heuristic/derived cookie and web-storage values (R4-H-17). The cookie name or storage
 * key is never consulted: names are framework-/target-chosen (see `identity/cookie-ablation.ts`), so a name
 * wordlist both misses opaque session names (leak) and admits auxiliary ones. A value qualifies when it passes
 * `isAcceptableSecretNeedle` and is not a structural URL / path / boolean value, or when it is a long single-case
 * word chain (`dark_mode_enabled`): such a value may be a lowercase session id, so it is scrubbed (fail closed).
 */
export function isScrubbableDerivedValue(value: string): boolean {
  const cleaned = stripEdgeQuotes(value.trim())
  return isStrictDerivedCookieValue(cleaned) || isLongDerivedWordChain(cleaned)
}

/**
 * Strict gate for target-emitted cookie values (R4-H-17): single-case word chains (`content_block_delta`) are
 * identifiers, never needles; a random lowercase session value carries a long high-entropy run and is kept.
 */
function isStrictDerivedCookieValue(cleaned: string): boolean {
  return isAcceptableSecretNeedle(cleaned) && !isStructuralCookieValue(cleaned)
}

/**
 * One vault routing attestation. `declared_routing`: an operator `routingHeaders` entry, whose name passed the
 * load-time credential-name floor (`normalizePersonaRoutingHeaders`). `identity_extra`: an operator extra header whose
 * value is the persona's identity label; no name floor ever judged it, so it may be an identity carrier.
 */
export interface PersonaRoutingAttestation {
  readonly source: 'declared_routing' | 'identity_extra'
  readonly value: string
}

/**
 * The vault's attestation of a persona's non-credential routing headers (an operator tenant / platform selector):
 * lowercased name -> declared value for every operator extra header whose value is the persona's declared identity
 * (`handle` / `roleLabel` / `tenantRef`), the exact set the needle builder's `finalize` exempts from exact-secret
 * needles. Every other extra-header value is a primary needle (fail closed; neither the header name nor the value
 * shape decides), so it is never attested. The primary credential is never an extra (identity, not name:
 * `normalizePersonaExtraHeaders` / `resolvePostLoginHeaders` exclude it), so it is never attested here either.
 * The operator's declared `routingHeaders` (`persona-routing-headers.ts`: credential names rejected at load, never
 * needles) are attested as declared; an identity-valued extra header of the same name wins (it is what the frame sends).
 * Anonymous / lower-tier replays may carry only these names, and only with this value. Each attestation carries its
 * provenance: only a `declared_routing` name passed the load-time credential-name floor, so an `identity_extra` name
 * (an `X-Forwarded-User: <handle>` identity carrier on a trusted-header target) stays under the replay's bypass grammar.
 */
export function personaRoutingHeaders(
  persona: Parameters<typeof personaExtraHeaderSecrets>[0] & {
    readonly handle: string
    readonly roleLabel?: string | null | undefined
    readonly tenantRef?: string | null | undefined
    readonly routingHeaders?: Readonly<Record<string, string>> | undefined
  },
): Record<string, PersonaRoutingAttestation> {
  const identity = new Set(
    [persona.handle, persona.roleLabel, persona.tenantRef]
      .map(label => label?.trim())
      .filter((label): label is string => Boolean(label)),
  )
  const attest =
    (source: PersonaRoutingAttestation['source']) =>
    ([name, value]: [string, string]): [string, PersonaRoutingAttestation] => [
      name.toLowerCase(),
      { source, value },
    ]
  return Object.fromEntries([
    ...Object.entries(persona.routingHeaders ?? {}).map(attest('declared_routing')),
    ...Object.entries(personaExtraHeaderSecrets(persona).secretHeaders)
      .filter(([, value]) => identity.has(value.trim()))
      .map(attest('identity_extra')),
  ])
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
  // `=` only as trailing padding is a base64 / token68 value (`Q2xh==`), not a cookie pair with an empty value.
  if (!stripBase64Padding(trimmed).includes('=')) return false
  if (isSingleCookiePair(trimmed)) return true
  if (!trimmed.includes(';')) return false
  const parts = trimmed
    .split(';')
    .map(p => p.trim())
    .filter(Boolean)
  if (parts.length === 0) return false
  return parts.every(isSingleCookiePair)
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
  addCapture(
    placeholder: string,
    capture: PersonaSessionSnapshot<'capture_full'>,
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
 * `captureSecrets`, `commitPersonaSessionSnapshot`, `extractScrubbableCookieMapNeedles`,
 * and `verify-rpc.ts` (`getKernelSecrets`).
 */
export function createSecretNeedleBuilder(): SecretNeedleBuilder {
  const out: NamedSecret[] = []
  const seen = new Set<string>()
  // Operator-declared persona identity (handle, role label, tenant ref) is published to the model and UI by design;
  // it is never secret material, so an exact needle equal to one would only corrupt RBAC reasoning text.
  const personaIdentityLabels = new Set<string>()
  // Browser-/target-observed headers: admitted by the name floor below, or by value variance across personas and
  // generations on the same origin (no name gate), resolved once every persona/generation has been fed (`finalize`).
  const observedHeaders = createObservedHeaderVariance()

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
    // The wire drops surrounding OWS (RFC 9110 §5.5), so the trimmed value is a needle too. A credentials value of ANY
    // auth-scheme (`Token abc`, `ApiKey abc`, `Token token="abc"`) also leaks as its bare token68 / auth-param values
    // (`credentialBareForms`, RFC 9110 §11.4), and a `Basic` one as its decoded pair or password: register each under
    // the same gate.
    for (const part of [
      value.trim(),
      ...credentialBareForms(value),
      ...basicCredentialSecretParts(value),
    ]) {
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
    const cleaned = stripEdgeQuotes(value.trim())
    if (!cleaned) return false
    const accept =
      provenance === 'primary_credential'
        ? isAcceptablePrimarySecretNeedle
        : isStrictDerivedCookieValue
    if (!accept(cleaned)) return false
    pushVerified(placeholder, cleaned)
    // A percent-encoded cookie value also leaks decoded (JSON echoes, rendered pages): register it under the same gate.
    const decoded = urlDecodedCookieValue(cleaned)
    if (decoded !== null && accept(decoded)) pushVerified(placeholder, decoded)
    return true
  }

  /** Web-storage values are admitted by value shape alone (long word chains fail closed); primary keeps its floor. */
  const addStorageValue = (
    placeholder: string,
    value: string,
    provenance: SecretNeedleProvenance,
  ): void => {
    if (provenance === 'primary_credential') {
      addRaw(placeholder, value, provenance)
    } else if (isScrubbableDerivedValue(value) && !addRaw(placeholder, value, provenance)) {
      // A long word chain fails `addRaw`'s strict needle gate but is still scrubbed (fail closed).
      pushVerified(placeholder, value)
    }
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
      const cookieValue = stripEdgeQuotes(pair.slice(eq + 1).trim())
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
    // `addRaw` registers the whole value plus the bare credential of every auth-scheme, never only `Bearer`.
    addRaw(placeholder, headerValue.trim(), provenance)
  }

  /** A bundle header: a primary one is always a needle; an observed one also joins the cross-persona variance test. */
  const addScopedHeader = (
    placeholder: string,
    scope: string,
    headerName: string,
    headerValue: string,
    provenance: SecretNeedleProvenance,
  ): void => {
    if (provenance === 'heuristic_derived') {
      observedHeaders.observe(scope, headerName, headerValue, placeholder)
    }
    addHeader(placeholder, headerName, headerValue, provenance)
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
      addScopedHeader(placeholder, '', name, value, provenance)
    }
    const collectStorageSecrets = (snapshot: PersonaStorageSnapshot | undefined) => {
      for (const scope of [snapshot?.localStorage, snapshot?.sessionStorage]) {
        for (const value of Object.values(scope ?? {})) {
          addStorageValue(placeholder, value, provenance)
        }
      }
      for (const value of indexedDbSecretCandidates(snapshot?.indexedDB ?? []))
        addStorageValue(placeholder, value, provenance)
    }
    for (const snapshot of Object.values(bundle.storageByOrigin ?? {})) {
      collectStorageSecrets(snapshot)
    }
    for (const attachment of bundle.attachments ?? []) {
      for (const [name, value] of Object.entries(attachment.headers ?? {})) {
        addScopedHeader(placeholder, attachment.origin, name, value, provenance)
      }
    }
  }

  const addCapture = (
    placeholder: string,
    capture: PersonaSessionSnapshot<'capture_full'>,
    provenance: SecretNeedleProvenance = 'heuristic_derived',
  ): void => {
    for (const cookie of capture.cookies)
      addCookiePair(placeholder, cookie.name, cookie.value, provenance)
    const byOrigin = { [capture.targetOrigin]: capture.observedHeaders }
    for (const scoped of [byOrigin, capture.observedHeadersByOrigin])
      for (const [origin, headers] of Object.entries(scoped))
        for (const [name, value] of Object.entries(headers))
          addScopedHeader(placeholder, origin, name, value, provenance)
    addBundle(placeholder, { storageByOrigin: { ...capture.origins } }, provenance)
  }

  const addPersona = (
    persona: ResolvedPersona,
    options: { placeholder?: string; refreshFromDisk?: boolean | undefined } = {},
  ): void => {
    // An unreadable, corrupt, or permission-widened credential/session file fails the keyring build closed: a stale
    // cached history would silently miss the rotated value.
    if (options.refreshFromDisk !== false) {
      if (persona.authKind === 'login') refreshPersonaSession(persona)
      else refreshPersonaSecret(persona)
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

    // 1b. The remaining operator vault slots a `user.secret(slot)` placeholder can put on the wire (`email`, `apiKey`;
    // `password` / `secret` are `persona.secret` above): a target echoing one back must mask exactly like a password.
    // A bare login name (`admin`) is an identifier, never a needle (`personaSlotSecrets`).
    for (const value of personaSlotSecrets(persona))
      addRaw(placeholder, value, 'primary_credential')
    // The enrolled TOTP seed never rides a request, but an enrollment page may render it.
    const totpSeed = personaTotpSeed(persona)
    if (totpSeed !== null) addRaw(placeholder, totpSeed, 'primary_credential')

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
    // 4b. Every header value a browser sign-in issued, current and retired, qualified or not: primary whatever its
    // name, length or padding, also beside a cookie. An older file that is no session any more keeps its values too.
    for (const value of persona.session ? issuedHeaderValues(persona.session) : [])
      addRaw(placeholder, value, 'primary_credential')
    if (!persona.session && persona.authKind === 'login' && persona.sessionPath) {
      const state = readSessionFileState(persona.sessionPath)
      for (const value of state.kind === 'drained_legacy' ? state.needles : [])
        addRaw(placeholder, value, 'primary_credential')
    }
    // 5. Operator extra headers (static sidecar values, or login templates bound to the current session): every value
    // is primary (fail closed; neither the header name nor the value shape decides). A routing / tenant selector value
    // is non-secret only when the operator declares it as persona identity (`tenantRef`), which `finalize` excludes, or
    // declares the header in `routingHeaders`, which is never registered here (credential names rejected at load).
    // A value naming one of the persona's own allowlisted origins (an `Origin` / `Referer` extra) is the target's
    // public address, never a credential (same guard as 5b); every other value stays primary.
    const extraSecrets = Object.entries(personaExtraHeaderSecrets(persona).secretHeaders).filter(
      ([, value]) => !namesAllowlistedOrigin(value, persona.originAllowlist),
    )
    registerLoginHeaderNeedles({ addHeader }, placeholder, {
      secretHeaders: custodyHeaderMap(Object.fromEntries(extraSecrets)),
    })
    // 5b. Operator-declared login-request headers (`loginConfig.headers`: public client keys, custom auth headers) are
    // primary with no name gate. A value naming one of the persona's own allowlisted origins (an `Origin` / `Referer`
    // override) is the target's public address, never a credential.
    for (const [name, value] of Object.entries(persona.loginConfig?.headers ?? {})) {
      if (!namesAllowlistedOrigin(value, persona.originAllowlist)) {
        addHeader(placeholder, name, value, 'primary_credential')
      }
    }
    // 6. Needles retired by persona edits: each already passed its provenance gate when it was live.
    for (const raw of persona.retiredNeedles ?? []) addRaw(placeholder, raw, 'primary_credential')
  }

  const finalize = (): NamedSecret[] => {
    // Idempotent: `pushVerified` dedupes, so repeated build()/values() calls never duplicate a varying header.
    for (const { placeholder, value } of observedHeaders.varying()) {
      addRaw(placeholder, value, 'heuristic_derived')
    }
    return disjointFromPlaceholders(
      out.filter(entry => !personaIdentityLabels.has(entry.value.trim())),
    )
  }

  return {
    addRaw,
    addCookiePair,
    addCookieHeader,
    addHeader,
    addBundle,
    addCapture,
    addPersona,
    build: finalize,
    values: () => [...new Set(finalize().map(entry => entry.value))],
  }
}

/**
 * `value` is a plain URL on one of `allowlist`'s origins (`https://app.example/login`). Both sides compare as
 * `URL.origin`, so a trailing slash, path or default port never matters. A URL carrying userinfo, a query or a
 * fragment is never exempt: each can hold a credential.
 */
export function namesAllowlistedOrigin(value: string, allowlist: readonly string[]): boolean {
  const origin = canonicalOrigin(value)
  if (origin === null || value.includes('?') || value.includes('#')) return false
  return allowlist.some(entry => canonicalOrigin(entry) === origin)
}

/**
 * `name=value` pairs of one `Cookie` / `Set-Cookie` header value. A `Cookie` value carries `;`-separated pairs. A
 * `Set-Cookie` value carries one leading pair per cookie, and several cookies arrive newline- or comma-joined when a
 * header map flattens them: a comma only starts a new cookie when the next segment opens a `token=` pair, so an
 * attribute such as `Expires=Wed, 21 Oct 2026 07:28:00 GMT` stays inside its cookie.
 */
export function cookieHeaderPairs(raw: string, isSetCookie: boolean): string[] {
  if (!isSetCookie) return raw.split(';')
  // @syntactic-regex: rfc RFC 6265 §4.1 Set-Cookie list split — line break, or a comma opening the next `token=` pair
  return raw.split(/\r?\n|,(?=\s*[^\s;,=]+=)/).map(cookie => cookie.split(';')[0] ?? '')
}

/** URL-decoded form of a percent-encoded cookie value; `null` when nothing decodes or the escapes are malformed. */
export function urlDecodedCookieValue(value: string): string | null {
  if (!hasPercentEscape(value)) return null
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
 * applying the strict cookie value-shape gate (`isStrictDerivedCookieValue`) per cookie value (R4-H-17).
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
