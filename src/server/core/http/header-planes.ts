/**
 * Branded HTTP header planes: the caller's raw script headers, the broker's scrubbed outbound projection (secrets
 * redacted, declared non-secret routing headers, pre-redaction credential fingerprint), and the lossless header line
 * list a duplicate-sensitive reader needs. The brands make a raw caller bag unassignable where the scrubbed outbound
 * plane is required. The brand types live in `src/shared/brands.ts`; this module is their single minter.
 * Pure, synchronous, zero I/O.
 */

import type {
  LosslessHeaderList,
  RawCallerHeaders,
  ScrubbedOutboundHeaders,
  SentRequestHeaders,
} from '../../../shared/brands.ts'

export type { LosslessHeaderList, RawCallerHeaders, ScrubbedOutboundHeaders, SentRequestHeaders }

export type SingleHeaderValue =
  | { readonly kind: 'absent' }
  | { readonly kind: 'unique'; readonly value: string }
  | { readonly kind: 'duplicate'; readonly values: readonly string[] }

const SHA256_HEX_RE = /^[0-9a-f]{64}$/
/** ASCII-only case fold (a non-ASCII code point never aliases an ASCII header name, e.g. U+212A KELVIN SIGN). */
const asciiLower = (s: string): string =>
  s.replace(/[A-Z]/g, c => String.fromCharCode(c.charCodeAt(0) + 32))

export function asRawCallerHeaders(headers: Readonly<Record<string, string>>): RawCallerHeaders {
  return Object.freeze({ ...headers }) as RawCallerHeaders
}

/** The sent headers as a plain record, for a reader that looks up names or stores them (the kernel's included). */
export function sentHeaderFields(sent: SentRequestHeaders): Record<string, string> {
  return Object.fromEntries(Object.entries(sent))
}

export function toLosslessHeaderList(
  lines: Iterable<readonly [string, string]> | Readonly<Record<string, string>>,
): LosslessHeaderList {
  const entries = Symbol.iterator in lines ? [...lines] : Object.entries(lines)
  return Object.freeze(
    entries.map(([name, value]) => Object.freeze([name, value] as const)),
  ) as LosslessHeaderList
}

/** Mint the scrubbed plane; fails closed on any fingerprint that is not a lowercase SHA-256 hex digest. */
export function asScrubbedOutboundHeaders<R>(input: {
  readonly headers: SentRequestHeaders
  readonly routingHeaders: Readonly<Record<string, R>>
  readonly credentialFingerprint: string | null
}): ScrubbedOutboundHeaders<R> {
  const fp = input.credentialFingerprint
  if (fp !== null && !SHA256_HEX_RE.test(fp)) {
    throw new TypeError('credentialFingerprint must be a lowercase SHA-256 hex digest')
  }
  return Object.freeze({
    headers: input.headers,
    routingHeaders: Object.freeze({ ...input.routingHeaders }),
    credentialFingerprint: fp,
  }) as ScrubbedOutboundHeaders<R>
}

/** Case-insensitive (ASCII) lookup that never folds: two lines of one name are `duplicate`, never last-wins. */
export function singleHeaderValue(list: LosslessHeaderList, name: string): SingleHeaderValue {
  const want = asciiLower(name)
  const values = list.filter(([k]) => asciiLower(k) === want).map(([, v]) => v)
  if (values.length === 0) return { kind: 'absent' }
  if (values.length === 1) return { kind: 'unique', value: values[0]! }
  return { kind: 'duplicate', values }
}
