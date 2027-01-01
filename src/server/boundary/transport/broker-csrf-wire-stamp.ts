/**
 * ABN R6 (Rule 8): the sealed, non-secret `WireCsrfBinding` of one outbound hop, stamped by the shared CSRF binder
 * (`bindCsrfCarrier`) from the RAW outbound plane, before `scrubOutboundRequestPlane` redacts the injected header to
 * `[redacted]` and every jar token value to `[redacted:csrf:...]`. Names only, never a value:
 *   - `headerName`: the anti-forgery header the binder itself injected (a caller-supplied value never counts);
 *   - `mirroredCookie`: `N` only when that header's value equals the value of exactly one outgoing cookie, `N`, as sent or as
 *     the binder's own decoder reads it (app script echoes a percent-encoded cookie decoded), the token was read from a session-jar cookie (`sourceKind === 'cookie'`), `N` is no vault cookie, and every jar
 *     entry named `N` is readable by app script (not `HttpOnly`);
 *   - `bodyFields`: the field names the binder attached to the body (its carrier field and same-`<form>` companions);
 *   - `literalPlaceholderCarriers`: carriers whose echoed custody placeholder stayed literal on the wire.
 * No header, cookie or field vocabulary is consulted: the stamp records what the binder did, not what names mean.
 */
import type { WireCsrfBinding, WireCsrfBodyField } from '../../core/ports/kernel-host-ports.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import {
  formFieldNames,
  jsonObjectOf,
  wireBodyTextOf,
} from '../../protocol/request-body-encoder.ts'
import type { SessionJar, StoredCsrfToken } from './broker-jar.ts'
import type { BrokerMultipartPart } from './broker-types.ts'

/** One body as the binder saw it: raw text / bytes, structured multipart parts, and its `content-type`. */
export interface CsrfStampBody {
  readonly body: string | Buffer | undefined
  readonly multipartParts: readonly BrokerMultipartPart[] | undefined
  readonly contentType: string
}

export interface CsrfWireStampInput {
  readonly jar: SessionJar
  readonly token: StoredCsrfToken
  /** Lower-cased header name the binder injected itself (`null` = it injected none). */
  readonly injectedHeaderName: string | null
  /** The raw value the binder wrote into that header. */
  readonly headerValue: string
  /** The decoder the binder read the cookie-carried token with. */
  readonly decodeToken: (raw: string) => string
  readonly outgoingCookies: ReadonlyMap<string, string>
  readonly vaultCookies: ReadonlyMap<string, string>
  /** The binder's own form carrier field name (every other attached form field is a companion; `null` = none). */
  readonly carrierField: string | null
  readonly before: CsrfStampBody
  readonly after: CsrfStampBody
  /** Carriers whose echoed custody placeholder the echo gate left literal on the wire (`broker-csrf-echo-gate.ts`). */
  readonly literalPlaceholderCarriers: readonly string[]
}

/** Field names of one body (urlencoded keys, multipart part names, or top-level JSON keys); empty when unreadable. */
function bodyFieldNames(b: CsrfStampBody): Set<string> {
  const ct = b.contentType.toLowerCase()
  if (b.multipartParts?.length && b.body === undefined)
    return new Set(b.multipartParts.map(p => p.name))
  if (ct.includes('multipart/form-data')) {
    // Binary parts frame one char per byte (latin1); each field name is then read back as the UTF-8 it was sent in.
    const { body } = b
    const raw = Buffer.isBuffer(body) ? body.toString('latin1') : body
    const nameOf = (n: string): string =>
      Buffer.isBuffer(body) ? (wireBodyTextOf(Buffer.from(n, 'latin1')) ?? n) : n
    const env = decodeMultipartEnvelope(b.contentType, raw)
    return new Set(env?.parts.flatMap(p => (p.name === null ? [] : [nameOf(p.name)])) ?? [])
  }
  const text = wireBodyTextOf(b.body)
  if (text === null) return new Set()
  if (ct.includes('application/x-www-form-urlencoded')) return formFieldNames(text)
  return new Set(ct.includes('json') ? Object.keys(jsonObjectOf(text) ?? {}) : [])
}

/** The one outgoing jar cookie the injected header mirrors (see the module header), else `null`. */
function mirroredJarCookie(i: CsrfWireStampInput): string | null {
  const name = i.token.detectedName
  if (i.injectedHeaderName === null || i.token.sourceKind !== 'cookie' || name === undefined)
    return null
  const equal = [...i.outgoingCookies].filter(
    ([, raw]) => raw === i.headerValue || i.decodeToken(raw) === i.headerValue,
  )
  if (equal.length !== 1 || equal[0]![0] !== name || i.vaultCookies.has(name)) return null
  const entries = [...i.jar.cookies.values()].filter(c => c.cookie.name === name)
  return entries.length > 0 && entries.every(c => !c.cookie.httpOnly) ? name : null
}

/**
 * The hop's CSRF wire binding; `null` when the binder injected no header, attached no body field and left no echoed
 * placeholder literal.
 */
export function stampWireCsrfBinding(i: CsrfWireStampInput): WireCsrfBinding | null {
  const before = bodyFieldNames(i.before)
  const json = i.after.contentType.toLowerCase().includes('json')
  const bodyFields: WireCsrfBodyField[] = [...bodyFieldNames(i.after)]
    .filter(n => !before.has(n))
    .map(name => ({ name, kind: json || name === i.carrierField ? 'carrier' : 'companion' }))
  const literal = i.literalPlaceholderCarriers
  if (i.injectedHeaderName === null && bodyFields.length === 0 && literal.length === 0) return null
  return {
    ...{ headerName: i.injectedHeaderName, mirroredCookie: mirroredJarCookie(i), bodyFields },
    ...(literal.length > 0 ? { literalPlaceholderCarriers: literal } : {}),
  }
}

/**
 * Double-submit custody: a cookie-carried CSRF token is valid only as the value of the SAME cookie the hop sends. When
 * the hop's outgoing `Cookie` header carries that cookie with another value (the app rotated it, a persona vault
 * re-login superseded the jar copy, a sibling jar write), the binder mirrors the live outgoing value instead of the
 * stored one. Non-cookie carriers (`<meta>` / body / response header) are never rewritten: a framework may keep a
 * secret, not the token, in its CSRF-named cookie.
 */
export function mirrorOutgoingCsrfCookie(
  token: StoredCsrfToken,
  outgoingCookies: ReadonlyMap<string, string>,
  decode: (raw: string) => string,
): StoredCsrfToken {
  if (token.sourceKind !== 'cookie' && token.sourceKind !== 'vault_cookie') return token
  const raw = token.detectedName === undefined ? undefined : outgoingCookies.get(token.detectedName)
  if (!raw) return token
  const value = decode(raw)
  return value === token.value ? token : { ...token, value, updatedAt: Date.now() }
}
