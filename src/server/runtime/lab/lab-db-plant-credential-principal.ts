/**
 * Credential-derived planting principal of a static persona (`layer: runtime`, `lab-db-plant-identity.ts` sibling).
 *
 * A static persona's own credential frame may name its principal by protocol: the RFC 7617 `Basic` user-id (the
 * decoded `user-id:password` text before its first `:`; the password is never kept, returned, logged, or matched) or
 * the RFC 7519 `sub` claim of a JWS compact token (an `Authorization: Bearer` token, a whole header value, or a cookie
 * value; the signature is never checked because the claim is only a DB catalog lookup key, never an authorization
 * authority). Codec only: no header, cookie, or claim name beyond the RFCs' own is read.
 *
 * Such a value becomes a `CredentialPrincipal` ONLY through `CredentialPrincipal.accept`, the wire gate: the
 * credentialed request was answered `2xx` without a redirect AND the same request with the carrier removed (the
 * negative control) was NOT answered `2xx`, so the carrier is what the app authenticated. Two different values in one
 * frame never yield a principal. A principal serializes as its scheme only (`toJSON`), so no report or telemetry line
 * ever carries the value.
 */
import { assertNever } from '../../../shared/run-status.ts'

export type CredentialScheme = 'basic_userid' | 'jwt_sub'

/** One frame's credential-derived principal candidate and the frame with its carrier(s) removed (negative control). */
export type CredentialCarrier =
  | { readonly kind: 'none' }
  /** Two different credential-derived values in one frame: never a principal (fail closed). */
  | { readonly kind: 'ambiguous' }
  | {
      readonly kind: 'carrier'
      readonly scheme: CredentialScheme
      readonly value: string
      readonly controlHeaders: Readonly<Record<string, string>>
    }

/** The negative-control request's wire answer. */
export type CredentialControlWire =
  | { readonly kind: 'status'; readonly status: number }
  | { readonly kind: 'transport_error' }
  /** No control request was sent (no carrier to remove, or the credentialed request already failed). */
  | { readonly kind: 'not_sent' }

export type CredentialRejection =
  | 'carrier_ambiguous'
  | 'credentialed_not_2xx'
  | 'anonymous_control_2xx'
  | 'anonymous_control_transport_error'
  | 'anonymous_control_not_sent'

export type CredentialAcceptance =
  | { readonly kind: 'none' }
  | { readonly kind: 'rejected'; readonly reason: CredentialRejection }
  | { readonly kind: 'accepted'; readonly principal: CredentialPrincipal }

const is2xx = (status: number): boolean => status >= 200 && status <= 299

/** A wire-accepted credential-derived principal; only `accept` mints one, and it serializes without its value. */
export class CredentialPrincipal {
  readonly scheme: CredentialScheme
  readonly #value: string

  private constructor(scheme: CredentialScheme, value: string) {
    this.scheme = scheme
    this.#value = value
  }

  /** The exact principal value (a DB catalog lookup key only). */
  get value(): string {
    return this.#value
  }

  toJSON(): { readonly scheme: CredentialScheme } {
    return { scheme: this.scheme }
  }

  /**
   * The wire gate: `credentialedStatus` answered the frame carrying `carrier` (redirects never followed), `control`
   * answered the same request with `carrier.controlHeaders`. Only a `2xx` credentialed answer whose control was
   * answered non-`2xx` accepts.
   */
  static accept(
    carrier: CredentialCarrier,
    credentialedStatus: number,
    control: CredentialControlWire,
  ): CredentialAcceptance {
    switch (carrier.kind) {
      case 'none':
        return { kind: 'none' }
      case 'ambiguous':
        return { kind: 'rejected', reason: 'carrier_ambiguous' }
      case 'carrier':
        break
      default:
        return assertNever(carrier, 'CredentialCarrier')
    }
    if (!is2xx(credentialedStatus)) return { kind: 'rejected', reason: 'credentialed_not_2xx' }
    switch (control.kind) {
      case 'not_sent':
        return { kind: 'rejected', reason: 'anonymous_control_not_sent' }
      case 'transport_error':
        return { kind: 'rejected', reason: 'anonymous_control_transport_error' }
      case 'status':
        return is2xx(control.status)
          ? { kind: 'rejected', reason: 'anonymous_control_2xx' }
          : { kind: 'accepted', principal: new CredentialPrincipal(carrier.scheme, carrier.value) }
      default:
        return assertNever(control, 'CredentialControlWire')
    }
  }
}

/** `s` without its trailing `=` padding (canonical base64 may legally omit it; base64url never carries it). */
function unpadded(s: string): string {
  let end = s.length
  while (end > 0 && s[end - 1] === '=') end--
  return s.slice(0, end)
}

/** Strict canonical base64 / base64url decode to UTF-8 text (`null`: not canonical, or not valid UTF-8). */
function decodeCanonical(segment: string, encoding: 'base64' | 'base64url'): string | null {
  if (segment.length === 0) return null
  const bytes = Buffer.from(segment, encoding)
  if (unpadded(bytes.toString(encoding)) !== unpadded(segment)) return null
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    return null
  }
}

/** A JSON object (never an array), else `null`. */
function jsonObject(text: string | null): Record<string, unknown> | null {
  if (text === null) return null
  let doc: unknown
  try {
    doc = JSON.parse(text) as unknown
  } catch {
    return null
  }
  return typeof doc === 'object' && doc !== null && !Array.isArray(doc)
    ? (doc as Record<string, unknown>)
    : null
}

/** RFC 7519 `sub` of a JWS compact token (header with a string `alg`; signature ignored), else `null`. */
function jwtSub(token: string): string | null {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const header = jsonObject(decodeCanonical(parts[0]!, 'base64url'))
  if (header === null || typeof header['alg'] !== 'string') return null
  const sub = jsonObject(decodeCanonical(parts[1]!, 'base64url'))?.['sub']
  return typeof sub === 'string' && sub.length > 0 ? sub : null
}

/** RFC 7617 `Basic` user-id (the password half is dropped here and never leaves this function), else `null`. */
function basicUserId(token68: string): string | null {
  const decoded = decodeCanonical(token68, 'base64')
  const colon = decoded?.indexOf(':') ?? -1
  return colon > 0 ? decoded!.slice(0, colon) : null
}

type Found = {
  readonly scheme: CredentialScheme
  readonly value: string
  readonly header: string
  /** The cookie pair carrying it (`null`: the whole header carries it). */
  readonly cookie: string | null
}

/** RFC 7235 `<scheme> <token>` of an `Authorization` value: `Basic` user-id or `Bearer` JWT `sub`. */
function authorizationPrincipal(raw: string): Omit<Found, 'header' | 'cookie'> | null {
  const value = raw.trim()
  const space = value.indexOf(' ')
  if (space <= 0) return null
  const scheme = value.slice(0, space).toLowerCase()
  const token = value.slice(space + 1).trim()
  if (scheme === 'basic') {
    const userId = basicUserId(token)
    return userId === null ? null : { scheme: 'basic_userid', value: userId }
  }
  if (scheme !== 'bearer') return null
  const sub = jwtSub(token)
  return sub === null ? null : { scheme: 'jwt_sub', value: sub }
}

/** RFC 6265 `name=value` pairs of a `Cookie` header value. */
const cookiePairs = (raw: string): { name: string; value: string; pair: string }[] =>
  raw.split(';').flatMap(part => {
    const pair = part.trim()
    const eq = pair.indexOf('=')
    return eq > 0 ? [{ name: pair.slice(0, eq), value: pair.slice(eq + 1), pair }] : []
  })

/** The credential-derived principal candidate `headers` (a static persona's own frame) carry. */
export function credentialCarrierOf(headers: Readonly<Record<string, string>>): CredentialCarrier {
  const found: Found[] = []
  for (const [header, raw] of Object.entries(headers)) {
    const name = header.toLowerCase()
    if (name === 'authorization') {
      const hit = authorizationPrincipal(raw)
      if (hit !== null) found.push({ ...hit, header, cookie: null })
    } else if (name === 'cookie') {
      for (const c of cookiePairs(raw)) {
        const sub = jwtSub(c.value)
        if (sub !== null) found.push({ scheme: 'jwt_sub', value: sub, header, cookie: c.name })
      }
    } else {
      const sub = jwtSub(raw.trim())
      if (sub !== null) found.push({ scheme: 'jwt_sub', value: sub, header, cookie: null })
    }
  }
  const [first] = found
  if (first === undefined) return { kind: 'none' }
  if (found.some(f => f.scheme !== first.scheme || f.value !== first.value))
    return { kind: 'ambiguous' }
  const controlHeaders: Record<string, string> = {}
  for (const [header, raw] of Object.entries(headers)) {
    const carried = found.filter(f => f.header === header)
    if (carried.length === 0) controlHeaders[header] = raw
    else if (carried.every(f => f.cookie !== null)) {
      const dropped = new Set(carried.map(f => f.cookie))
      const kept = cookiePairs(raw).filter(c => !dropped.has(c.name))
      if (kept.length > 0) controlHeaders[header] = kept.map(c => c.pair).join('; ')
    }
  }
  return { kind: 'carrier', scheme: first.scheme, value: first.value, controlHeaders }
}
