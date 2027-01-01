/**
 * WireTap resource + request-shaping bedrock (sibling of `wire-tap.ts`):
 *
 *  - {@link BrowserResourceSurface}: what a hop is to the operation ledger and the round exchange ledger. Bundle types
 *    (styles, fonts, scripts, manifests, text tracks) never carry an operation; an image or media request is judged once
 *    it is answered, so a route that serves one (`/invoices/7/scan`) is recorded and a static file (`/logo.png`) is not.
 *  - B4 cache bedrock: a page hop never carries an HTTP cache validator (`If-None-Match` / `If-Modified-Since`), so
 *    the target always answers with a full representation (a `304` would leave the recorded exchange body-less), and
 *    each live page root disables Chromium's HTTP cache over CDP (`Network.setCacheDisabled`).
 *  - B5 credential + byte bedrock: an anonymous or `control` hop forwards NO `CREDENTIAL_HEADERS` value the page set
 *    (an `x-api-key` the page learnt never rides a credential-free probe); `Origin` / `Referer` and every other page
 *    header pass through verbatim; a request body is sent as Chromium's exact bytes (`postDataBuffer`, base64 when the
 *    bytes are not lossless UTF-8, e.g. a binary multipart upload), and a body-bearing request whose body Chromium does
 *    not expose is refused (`request_body_unavailable`), never sent body-less, unless Chromium attests that it is empty.
 *  - RFC 9111 `Cache-Control` / `Vary` reads of the run's immutable static-chunk cache.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { type HeaderBag, headerCI } from '../../core/http/header-read.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { HOP_BY_HOP_HEADERS } from '../../core/http/hop-by-hop.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isRfcRequestCredentialHeader } from '../transport/request-admission-headers.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** What one page hop is to the ledgers that record operations. */
export type BrowserResourceSurface =
  /** A document, `fetch`, `xhr`, socket, or any type Chromium does not name as a sub-resource. */
  | { readonly kind: 'operation' }
  /** A style, font, script, manifest or text track of the page's own bundle. */
  | { readonly kind: 'static_bundle' }
  /** An image or media request no answer has judged yet (unsent, refused or unanswered). */
  | { readonly kind: 'unanswered_media' }
  /** An answered image or media file the app serves as is ({@link isServedStaticFile}). */
  | { readonly kind: 'static_media' }
  /** Any other answered image or media request: a route produced it. */
  | { readonly kind: 'dynamic_media' }

/** The surface of a hop before its answer. */
export function requestSurfaceOf(
  resourceType: string,
): Extract<
  BrowserResourceSurface,
  { readonly kind: 'operation' | 'static_bundle' | 'unanswered_media' }
> {
  switch (resourceType) {
    case 'image':
    case 'media':
      return { kind: 'unanswered_media' }
    case 'stylesheet':
    case 'font':
    case 'script':
    case 'manifest':
    case 'texttrack':
      return { kind: 'static_bundle' }
    default:
      return { kind: 'operation' }
  }
}

/** The surface of an answered hop: an image or media request is decided by its URL and response headers. */
export function answeredSurfaceOf(
  resourceType: string,
  url: URL,
  responseHeaders: HeaderBag,
): Exclude<BrowserResourceSurface, { readonly kind: 'unanswered_media' }> {
  const asked = requestSurfaceOf(resourceType)
  if (asked.kind !== 'unanswered_media') return asked
  return { kind: isServedStaticFile(url, responseHeaders) ? 'static_media' : 'dynamic_media' }
}

/** Whether the operation ledger, the captured frames and the round exchange ledger record the hop. */
export function carriesOperation(surface: BrowserResourceSurface): boolean {
  switch (surface.kind) {
    case 'operation':
    case 'dynamic_media':
      return true
    case 'static_bundle':
    case 'unanswered_media':
    case 'static_media':
      return false
    default:
      return assertNever(surface, 'BrowserResourceSurface')
  }
}

/**
 * The URL names a file (an extension, no query) and the answer says it is one file for everybody: a file-system
 * `Last-Modified`, or a shared cache lifetime. An answer that is `private`, `no-store` or varies by credential never
 * is. Any doubt reads as a route, so the hop is recorded.
 */
function isServedStaticFile(url: URL, headers: HeaderBag): boolean {
  const file = url.pathname.slice(url.pathname.lastIndexOf('/') + 1)
  const dot = file.lastIndexOf('.')
  if (url.search !== '' || dot <= 0 || dot === file.length - 1) return false
  const cacheControl = headerCI(headers, 'cache-control')
  const directives = cacheControlDirectives(cacheControl)
  if (directives.has('private') || directives.has('no-store')) return false
  if (variesOnCredentials(headerCI(headers, 'vary'))) return false
  return headerCI(headers, 'last-modified') !== '' || isImmutableCacheControl(cacheControl)
}

/**
 * RFC 9110 §13.1.2 / §13.1.3 cache validators (`If-None-Match`, `If-Modified-Since`), lower-cased: a page hop never
 * forwards one, so the target answers with the full representation. Write preconditions (`If-Match`,
 * `If-Unmodified-Since`) are request semantics and always ride.
 */
export function isCacheValidatorHeader(lower: string): boolean {
  return lower === 'if-none-match' || lower === 'if-modified-since'
}

/**
 * Who a hop speaks for: `credentialed` = a persona hop (the broker injects persona custody); `credentialless` = an
 * anonymous or `control` hop (no page-set credential value may ride it).
 */
export type HopPrincipal = 'credentialed' | 'credentialless'

/**
 * Page header the broker owns and never takes from Chromium (exact lowercase equality): the RFC credential carriers
 * (the broker injects persona custody), RFC 9110 hop-by-hop / framing fields, and the `sec-fetch-*` / `sec-ch-*`
 * fetch-metadata families of the page's own navigation context.
 */
function isBrowserForwardForbidden(lower: string): boolean {
  return (
    isRfcRequestCredentialHeader(lower) ||
    HOP_BY_HOP_HEADERS.has(lower) ||
    lower.startsWith('sec-fetch-') ||
    lower.startsWith('sec-ch-')
  )
}

/**
 * The page request headers one hop forwards to the broker: broker-owned names, cache validators, every credential
 * value on a credential-less hop, and (passive asset hydration) every `x-*` context header dropped; `Origin`,
 * `Referer` and the rest pass through byte for byte.
 */
export function browserForwardedHeaders(
  headers: RawCallerHeaders,
  hop: { readonly assetHydration: boolean; readonly principal: HopPrincipal },
): RawCallerHeaders {
  const forwarded = Object.entries(headers).filter(([name]) => {
    const lower = name.toLowerCase()
    if (isBrowserForwardForbidden(lower)) return false
    if (isCacheValidatorHeader(lower)) return false
    if (hop.principal === 'credentialless' && CREDENTIAL_HEADERS.has(lower)) return false
    // Passive asset hydration never carries persona/tenant context (`x-*`) headers to a CDN origin.
    return !(hop.assetHydration && lower.startsWith('x-'))
  })
  // Chromium hands one value per (unique) header name, so the projection is the identity on the kept entries.
  return asRawCallerHeaders(Object.fromEntries(forwarded))
}

/**
 * The exact request body Chromium sent: `none`, lossless UTF-8 `text`, or `bytes` (not lossless UTF-8, e.g. a binary
 * multipart upload; `text` is the UTF-8 view the ledgers decode, `base64` the bytes the broker sends).
 */
export type TappedBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'bytes'; readonly text: string; readonly base64: string }

/** The request side of a Playwright `Request` the WireTap reads its body from. */
export interface TappedBodySource {
  postData(): string | null
  /** Playwright's raw body bytes; a structural double without it is read through `postData()` (lossy bytes refused). */
  postDataBuffer?(): Buffer | null
}

/**
 * A request that declares a body on a body-bearing method: a non-zero (or malformed) `content-length`, or a
 * `content-type` without a `content-length`. An explicit `content-length: 0` declares an empty body even beside a
 * `content-type` (a legitimate empty-body POST / `fetch(url, { method: 'POST', headers })`).
 */
function declaresBody(method: string, headers: RawCallerHeaders): boolean {
  // A replay-safe read carries no body by RFC 9110 semantics (a stray body Chromium exposes is still forwarded).
  if (isReplaySafeReadMethod(method)) return false
  let contentType = false
  let length: number | null = null
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase()
    if (lower === 'content-type' && value.trim() !== '') contentType = true
    // A malformed length reads as declared (fail closed): `Number('')` is 0, `Number('x')` NaN.
    if (lower === 'content-length') length = Number(value.trim())
  }
  if (length !== null) return Number.isNaN(length) || length !== 0
  return contentType
}

/** Requests Chromium itself said carry no body byte, by the identity of the Playwright request. */
const attestedEmptyBodies = new WeakSet<TappedBodySource>()

/** Chromium paused `request` with no body byte (`wire-tap-native-hops.ts`): a declared body is then empty, not hidden. */
export function attestEmptyBody(request: TappedBodySource): void {
  attestedEmptyBodies.add(request)
}

/**
 * Read the request body Chromium exposes, losslessly. `unavailable` (fail closed): the request declares a body that
 * Chromium does not expose (a streamed upload) nor attests empty ({@link attestEmptyBody}), or only a lossy UTF-8 decode of non-UTF-8 bytes is readable.
 */
export function tappedBodyOf(
  method: string,
  headers: RawCallerHeaders,
  source: TappedBodySource,
): TappedBody | { readonly kind: 'unavailable' } {
  const text = source.postData()
  const bytes = typeof source.postDataBuffer === 'function' ? source.postDataBuffer() : null
  if (bytes !== null && bytes.length > 0) {
    const utf8 = bytes.toString('utf8')
    return Buffer.from(utf8, 'utf8').equals(bytes)
      ? { kind: 'text', text: utf8 }
      : { kind: 'bytes', text: utf8, base64: bytes.toString('base64') }
  }
  if (text !== null && text !== '') {
    // Without the raw bytes a replacement character means Chromium's decode already lost them.
    return text.includes('\uFFFD') ? { kind: 'unavailable' } : { kind: 'text', text }
  }
  if (attestedEmptyBodies.has(source)) return { kind: 'none' }
  return declaresBody(method, headers) ? { kind: 'unavailable' } : { kind: 'none' }
}

/** The UTF-8 view of a tapped body (`null` when the request carried none). */
export function tappedBodyText(body: TappedBody): string | null {
  return body.kind === 'none' ? null : body.text
}

/** The broker request body fields of a tapped body: the exact bytes, never a re-encoded decode. */
export function brokerBodyFieldsOf(body: TappedBody): {
  readonly body?: string
  readonly bodyBase64?: string
} {
  switch (body.kind) {
    case 'none':
      return {}
    case 'text':
      return { body: body.text }
    case 'bytes':
      return { bodyBase64: body.base64 }
    default:
      return assertNever(body, 'TappedBody')
  }
}

/** RFC 9111 §5.2 `Cache-Control` as a lower-cased name -> value map (quoted-string unquoted; first occurrence wins). */
function cacheControlDirectives(value: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of value.split(',')) {
    const eq = part.indexOf('=')
    const name = (eq < 0 ? part : part.slice(0, eq)).trim().toLowerCase()
    if (!name || out.has(name)) continue
    const raw = eq < 0 ? '' : part.slice(eq + 1).trim()
    out.set(
      name,
      raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"') ? raw.slice(1, -1) : raw,
    )
  }
  return out
}

/** `Cache-Control` admits cross-visit reuse: `immutable`, or `public` + positive `max-age`, never private / no-store. */
export function isImmutableCacheControl(value: string): boolean {
  if (!value) return false
  const directives = cacheControlDirectives(value)
  if (directives.has('private') || directives.has('no-store') || directives.has('no-cache'))
    return false
  if (directives.has('immutable')) return true
  // RFC 9111 §1.2.2 delta-seconds: ASCII digits only (no sign, exponent, or fraction).
  const maxAge = directives.get('max-age') ?? ''
  // @syntactic-regex: rfc RFC 9111 §1.2.2 delta-seconds = 1*DIGIT
  return directives.has('public') && /^[0-9]+$/.test(maxAge) && Number(maxAge) > 0
}

/** `Vary` names a canonical credential header (or `*`): the representation is per-principal and never replayable. */
export function variesOnCredentials(value: string): boolean {
  return value
    .toLowerCase()
    .split(',')
    .some(v => v.trim() === '*' || CREDENTIAL_HEADERS.has(v.trim()))
}
