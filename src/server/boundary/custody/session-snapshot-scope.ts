/**
 * `capture_full` -> `allowlist_scoped`: what a persona's own origins may use of a browser sign-in, as the session its
 * requests ride. The one place identity-provider state is left behind.
 */
import { recordedCookieAdmitsHost } from '../../core/http/cookie-scope.ts'
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import { canonicalOrigin, type SessionPrimary } from './persona-session-snapshot.ts'
import {
  type CaptureSnapshot,
  recordedDomainOf,
  recordOfCustodyCookie,
  sessionCredentialOf,
  storageByOriginOf,
} from './session-snapshot-codec.ts'
import {
  type MintedPersonaSession,
  normalizePersonaBundle,
  type PersonaCookieRecord,
  type PersonaCredentialBundle,
  type PersonaOriginAttachment,
} from './vault-bundle.ts'
import type { SignInHeaderCustody } from './custody-manifest-schema.ts'
import { bundleSecrets, createSecretNeedleBuilder } from './vault-secret-needles.ts'

/** Sensitive tokens, cookies, headers and storage values of a capture, for redaction. */
export function captureSecrets(snapshot: CaptureSnapshot): string[] {
  const builder = createSecretNeedleBuilder()
  builder.addCapture('[browser_bundle]', snapshot, 'heuristic_derived')
  return builder.values()
}

/**
 * When the session ends as far as its credentials say: the earliest `exp` of a JWT it carries, else the time its last
 * dated cookie is gone. A short-lived cookie beside a longer one says nothing about the session.
 */
function sessionExpiry(
  bearer: string | null,
  cookies: readonly PersonaCookieRecord[],
): number | null {
  const exps = [...(bearer ? [bearer] : []), ...cookies.map(c => c.value)].flatMap(value => {
    const exp = value.startsWith('eyJ') ? decodeJwtClaims(value)?.exp : undefined
    return typeof exp === 'number' && exp > 0 ? [exp * 1000] : []
  })
  if (exps.length) return Math.floor(Math.min(...exps))
  if (bearer || !cookies.length || cookies.some(c => c.expires === undefined)) return null
  return Math.max(...cookies.map(c => c.expires ?? 0))
}

// @syntactic-regex: rfc RFC 6750 §2.1 Bearer credentials, kept as lenient as the servers that mint `1|opaque` tokens
const BEARER_CREDENTIAL = /^Bearer\s+(\S+)$/i

const headerNamed = (headers: Readonly<Record<string, string>>, name: string): string | undefined =>
  Object.entries(headers).find(([key]) => key.toLowerCase() === name)?.[1]

/** The header custody of the allowed origins alone; what the others sent stays a redaction needle. */
function scopedHeaderCustody(
  { minted, companions, retired }: SignInHeaderCustody,
  isAllowed: (origin: string) => boolean,
): SignInHeaderCustody {
  const dropped = Object.entries(companions).filter(([origin]) => !isAllowed(origin))
  return {
    minted: Object.fromEntries(Object.entries(minted).filter(([origin]) => isAllowed(origin))),
    companions: Object.fromEntries(
      Object.entries(companions).filter(([origin]) => isAllowed(origin)),
    ),
    retired: [...new Set([...retired, ...dropped.flatMap(([, sent]) => Object.values(sent))])],
  }
}

/**
 * Narrow a capture to what `originAllowlist` may use: cookies reaching an allowlisted host, each origin's own headers
 * and web storage. Identity-provider state never crosses. Throws when nothing usable is left.
 */
export function scopeToPersona(
  capture: CaptureSnapshot,
  originAllowlist: readonly string[],
  extraScrubTokens: readonly string[] = [],
): MintedPersonaSession {
  const allowed = [...new Set(originAllowlist.flatMap(entry => canonicalOrigin(entry) ?? []))]
  const nowMs = Date.now()
  const cookies = capture.cookies
    .filter(
      c =>
        c.value !== '' &&
        !(c.lifetime.kind === 'until' && c.lifetime.at < nowMs) &&
        allowed.some(origin =>
          recordedCookieAdmitsHost(recordedDomainOf(c), new URL(origin).hostname),
        ),
    )
    .map(recordOfCustodyCookie)
  const storageByOrigin = storageByOriginOf(
    Object.fromEntries(
      Object.entries(capture.origins).filter(([origin]) => allowed.some(a => a === origin)),
    ),
  )
  const { observedHeaders, observedHeadersByOrigin } = capture
  const perOrigin = Object.keys(observedHeadersByOrigin).length > 0
  const hasStorage = Object.keys(storageByOrigin).length > 0
  const hasHeaders = perOrigin || Object.keys(observedHeaders).length > 0
  if (!cookies.length && !hasHeaders && !hasStorage) {
    throw new Error(
      'Browser session contains no usable cookies, auth headers, or web storage for the allowed origins.',
    )
  }
  const attachments = allowed.map((origin): PersonaOriginAttachment => {
    const headers = observedHeadersByOrigin[origin] ?? (perOrigin ? {} : observedHeaders)
    return {
      origin,
      ...(Object.keys(headers).length ? { headers: { ...headers } } : {}),
      ...(storageByOrigin[origin] ? { storage: 'both' } : {}),
    }
  })
  const bundle = normalizePersonaBundle({
    cookies,
    ...(perOrigin ? {} : { headers: observedHeaders }),
    storageByOrigin,
    attachments,
  } satisfies PersonaCredentialBundle)

  const lead = allowed.find(origin => origin === capture.targetOrigin) ?? allowed[0]
  const leadHeaders =
    (lead !== undefined ? observedHeadersByOrigin[lead] : undefined) ??
    (Object.keys(observedHeaders).length
      ? observedHeaders
      : (Object.values(observedHeadersByOrigin)[0] ?? {}))
  const bearer =
    BEARER_CREDENTIAL.exec(headerNamed(leadHeaders, 'authorization')?.trim() ?? '')?.[1] ?? null
  const leadCookies = cookies.filter(
    c => lead !== undefined && recordedCookieAdmitsHost(c.domain, new URL(lead).hostname),
  )
  const cookieHeader = (leadCookies.length ? leadCookies : cookies)
    .map(c => `${c.name}=${c.value}`)
    .join('; ')
  const [custom] = Object.entries(leadHeaders)
  const primary: SessionPrimary = bearer
    ? { kind: 'bearer', value: bearer }
    : cookieHeader
      ? { kind: 'cookie', value: cookieHeader }
      : custom
        ? { kind: 'header', name: custom[0], value: custom[1] }
        : { kind: 'storage_only' }
  const expiresAt = sessionExpiry(bearer, cookies)
  return {
    ...sessionCredentialOf(primary),
    ...(expiresAt !== null ? { expiresAt } : {}),
    adapterUsed: 'browser_session',
    scrubTokens: [
      ...new Set([
        ...captureSecrets(capture),
        ...bundleSecrets(bundle),
        ...extraScrubTokens.filter(Boolean),
      ]),
    ],
    ...(bundle ? { bundle } : {}),
    ...(capture.headerCustody
      ? {
          headerCustody: scopedHeaderCustody(capture.headerCustody, origin =>
            allowed.some(entry => entry === origin),
          ),
        }
      : {}),
  }
}
