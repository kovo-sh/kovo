/**
 * Request-broker pure helpers shared across layers: multipart encoding, caller-header
 * canonicalization, redirect header stripping, and the public-root
 * observation classifiers (security headers, CORS, Set-Cookie summaries).
 *
 * Split out of `broker-http.ts` (behavior-preserving, verbatim moves).
 */
import { randomBytes } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { isIP } from 'node:net'
import { preparedObservation, referrerPolicies } from '../../../domain.ts'
import {
  setCookieAttributes,
  setCookieLines,
  type SetCookieLine,
} from '../../core/http/html-wire-codec.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { containsWebshellSignature } from '../../../replay-spec.ts'
import type { CsrfCarrierHop } from './broker-jar-csrf.ts'
import { isBehavioralIdentityCookie } from '../identity/cookie-ablation.ts'
import {
  hasDestructiveContent,
  validateCallerHeaders,
  type ValidateCallerHeadersOptions,
} from './request-admission.ts'
import {
  BrokerDenied,
  type BrokerMultipartPart,
  type PublicAddress,
  type PublicObservation,
  type RawHttpResponse,
  type SetCookieSummary,
} from './broker-types.ts'
import type { EgressRefusalCode } from './broker-lifecycle-custody.ts'

/** A pinned address the socket layer can dial: a literal IP of its declared family (`node:net` `isIP`). */
const isDialableAddress = (a: PublicAddress): boolean =>
  (a.family === 4 || a.family === 6) && isIP(a.address) === a.family

/**
 * IPv4-preferred dial address for a DNS-pinned hop among the DIALABLE validated addresses. A set with no dialable
 * address (empty, or only malformed / family-mismatched entries) fails closed with the typed `egress_no_address` refusal
 * rather than handing the socket layer an address it would re-resolve or reject opaquely.
 */
export function preferredPinnedAddress(addresses: readonly PublicAddress[]): PublicAddress {
  const dialable = addresses.filter(isDialableAddress)
  const chosen = dialable.find(a => a.family === 4) ?? dialable[0]
  if (chosen === undefined)
    throw new BrokerDenied(
      'The target hostname resolved to no dialable validated public address.',
      'egress_no_address' satisfies EgressRefusalCode,
    )
  return chosen
}

const maxMultipartBytes = 256 * 1024
const maxMultipartParts = 16
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

export const crossOriginSensitiveHeaders: ReadonlySet<string> = CREDENTIAL_HEADERS
const POST_TO_GET_CONTENT_HEADERS: Readonly<Record<string, true>> = {
  'content-type': true,
  'content-encoding': true,
  'content-length': true,
}

/** Strictly decode one `contentBase64` payload (canonical base64 only; never a lossy re-encode). */
function decodeBinaryPart(part: BrokerMultipartPart, index: number): Buffer | null {
  if (part.contentBase64 === undefined) return null
  const raw = part.contentBase64.trim()
  if (!raw || !BASE64_RE.test(raw)) {
    throw new BrokerDenied(`Invalid multipart contentBase64 encoding on part ${index}.`)
  }
  const bytes = Buffer.from(raw, 'base64')
  if (bytes.length === 0 || bytes.toString('base64') !== raw) {
    throw new BrokerDenied(`Invalid multipart contentBase64 payload on part ${index}.`)
  }
  return bytes
}

export function encodeMultipartParts(parts: readonly BrokerMultipartPart[]): {
  contentType: string
  body: string | Buffer
} {
  if (parts.length === 0 || parts.length > maxMultipartParts) {
    throw new BrokerDenied(`multipartParts must contain between 1 and ${maxMultipartParts} parts.`)
  }
  const binaries: Array<Buffer | null> = []
  let totalBytes = 0
  for (const [index, part] of parts.entries()) {
    if (!part.name || /[\r\n\0"]/.test(part.name) || part.name.length > 128) {
      throw new BrokerDenied('Invalid multipart part name.')
    }
    if (part.filename && (/[\r\n\0"]/.test(part.filename) || part.filename.length > 256)) {
      throw new BrokerDenied('Invalid multipart filename.')
    }
    if (!part.contentType || /[\r\n\0]/.test(part.contentType) || part.contentType.length > 128) {
      throw new BrokerDenied('Invalid multipart contentType.')
    }
    const binary = decodeBinaryPart(part, index)
    if ((binary === null) === (part.content === undefined)) {
      throw new BrokerDenied('Multipart part requires exactly one of content or contentBase64.')
    }
    binaries.push(binary)
    const text = binary ? `${binary.toString('utf8')}\n${binary.toString('latin1')}` : part.content!
    const serialized = `${part.name}\n${part.filename ?? ''}\n${part.contentType}\n${text}`
    if (hasDestructiveContent(serialized)) {
      throw new BrokerDenied('Multipart upload blocked by Kovo destructive-payload denylist.')
    }
    if (containsWebshellSignature(serialized)) {
      throw new BrokerDenied('Multipart upload blocked by Kovo webshell signature filter.')
    }
    totalBytes += binary ? binary.byteLength : Buffer.byteLength(part.content!, 'utf8')
    if (totalBytes > maxMultipartBytes) {
      throw new BrokerDenied(`Multipart upload exceeds Kovo 256 KiB limit (${totalBytes} bytes).`)
    }
  }

  const boundary = `----KovoBoundary${randomBytes(12).toString('hex')}`
  const headerOf = (part: BrokerMultipartPart): string => {
    const disposition = part.filename
      ? `Content-Disposition: form-data; name="${part.name}"; filename="${part.filename}"\r\n`
      : `Content-Disposition: form-data; name="${part.name}"\r\n`
    return `--${boundary}\r\n${disposition}Content-Type: ${part.contentType}\r\n\r\n`
  }
  const hasBinary = binaries.some(b => b !== null)
  if (!hasBinary) {
    const chunks: string[] = []
    for (const part of parts) {
      chunks.push(headerOf(part), part.content!, '\r\n')
    }
    chunks.push(`--${boundary}--\r\n`)
    return { contentType: `multipart/form-data; boundary=${boundary}`, body: chunks.join('') }
  }
  // Binary parts are serialized as raw bytes (a Buffer body), never re-encoded through UTF-8.
  const chunks: Buffer[] = []
  for (const [index, part] of parts.entries()) {
    chunks.push(Buffer.from(headerOf(part), 'utf8'))
    const binary = binaries[index]
    chunks.push(binary ?? Buffer.from(part.content!, 'utf8'), Buffer.from('\r\n', 'utf8'))
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'))
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(chunks),
  }
}

/**
 * Re-encode `parts` (deterministic boundary) as a hop's multipart body and swap its content type into the hop's
 * outbound wire bag (mutated in place). Shared by the CSRF echo gate and the binder's field / companion parts.
 */
export function reencodeMultipartBody(
  { outboundHeaders }: Pick<CsrfCarrierHop, 'outboundHeaders'>,
  parts: readonly BrokerMultipartPart[],
): string | Buffer {
  const encoded = encodeMultipartParts(parts)
  for (const key of Object.keys(outboundHeaders))
    if (key.toLowerCase() === 'content-type') delete outboundHeaders[key]
  outboundHeaders['content-type'] = encoded.contentType
  return encoded.body
}

/** Admit the caller's script headers; the admitted bag is minted as the frozen {@link RawCallerHeaders} plane. */
export function canonicalizeCallerHeaders(
  headers: HeaderBag,
  options: ValidateCallerHeadersOptions = {},
): RawCallerHeaders {
  const checked = validateCallerHeaders(headers ?? undefined, options)
  if (!checked.ok) throw new BrokerDenied(checked.reason)
  return asRawCallerHeaders(checked.headers)
}

export function stripRedirectHeaders(
  headers: HeaderBag,
  crossOrigin: boolean,
  postToGet: boolean,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, value] of Object.entries(headers ?? {})) {
    const lower = name.toLowerCase()
    if (crossOrigin && crossOriginSensitiveHeaders.has(lower)) continue
    if (postToGet && Object.hasOwn(POST_TO_GET_CONTENT_HEADERS, lower)) continue
    out[lower] = value
  }
  return out
}

function header(headers: IncomingHttpHeaders, key: string): string | undefined {
  const value = headers[key]
  return Array.isArray(value) ? value.join(', ') : value
}

function referrerPolicy(value: string | undefined): PublicObservation['referrerPolicy'] {
  if (value === undefined) return 'absent'
  if (value.includes('"')) return 'unrecognized'
  const tokens = value.split(',').map(token => token.trim())
  return (
    tokens.findLast((token): token is (typeof referrerPolicies)[number] =>
      referrerPolicies.some(policy => policy === token),
    ) ?? 'unrecognized'
  )
}

function contentSecurityPolicy(
  headers: IncomingHttpHeaders,
): PublicObservation['contentSecurityPolicy'] {
  const enforced = header(headers, 'content-security-policy')
  const reportOnly = header(headers, 'content-security-policy-report-only')
  if (enforced !== undefined) return enforced.trim() ? 'enforced' : 'unrecognized'
  if (reportOnly !== undefined) return reportOnly.trim() ? 'report-only' : 'unrecognized'
  return 'absent'
}

/** Every field line of one header, in wire order (Node folds most duplicates into one `, `-joined string). */
function headerLines(headers: IncomingHttpHeaders, key: string): readonly string[] {
  const value = headers[key]
  return value === undefined ? [] : Array.isArray(value) ? value : [value]
}

const isAsciiWhitespace = (c: string): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\f' || c === '\r'

function splitAsciiWhitespace(value: string): string[] {
  const out: string[] = []
  let token = ''
  for (const c of value) {
    if (isAsciiWhitespace(c)) {
      if (token) out.push(token)
      token = ''
    } else token += c
  }
  if (token) out.push(token)
  return out
}

/**
 * CSP3 §2.2.1 "parse a serialized CSP": each comma-separated policy of each enforced `Content-Security-Policy` line
 * is parsed on its own; within one policy the first `frame-ancestors` directive wins and later duplicates are ignored.
 * Returns one entry per policy that carries the directive (its source list, possibly empty).
 */
function frameAncestorsLists(headers: IncomingHttpHeaders): readonly (readonly string[])[] {
  const lists: string[][] = []
  for (const line of headerLines(headers, 'content-security-policy')) {
    for (const policy of line.split(',')) {
      for (const directive of policy.split(';')) {
        const [name, ...sources] = splitAsciiWhitespace(directive)
        if (name === undefined) continue
        if (name.toLowerCase() !== 'frame-ancestors') continue
        lists.push(sources)
        break
      }
    }
  }
  return lists
}

/** RFC 3986 `scheme` (ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )). */
function isScheme(value: string): boolean {
  const first = value[0]
  return (
    first !== undefined &&
    ((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) &&
    [...value].every(
      c =>
        (c >= 'a' && c <= 'z') ||
        (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') ||
        c === '+' ||
        c === '-' ||
        c === '.',
    )
  )
}

/**
 * CSP3 source-expression grammar: a `scheme-source` (`https:`) or a `host-source` whose host-part is exactly `*`
 * (`*`, `https://*`, `*:443`) matches every origin of that scheme, so it grants framing to arbitrary origins.
 */
function isAnyOriginSource(source: string): boolean {
  if (source.endsWith(':') && isScheme(source.slice(0, -1))) return true
  const schemeEnd = source.indexOf('://')
  const rest =
    schemeEnd > 0 && isScheme(source.slice(0, schemeEnd)) ? source.slice(schemeEnd + 3) : source
  let host = ''
  for (const c of rest) {
    if (c === ':' || c === '/') break
    host += c
  }
  return host === '*'
}

/**
 * HTML "check a navigation response's adherence to `X-Frame-Options`": the lower-cased, comma-split value set blocks
 * cross-origin framing when it is exactly {deny} / {sameorigin}, or when it holds several values and any of them is
 * `deny`, `sameorigin`, or `allowall` (conflicting values fail closed to blocked). Every other shape permits framing.
 */
function xFrameOptionsBlocks(lines: readonly string[]): boolean {
  const values = new Set(lines.flatMap(line => line.split(',')).map(v => v.trim().toLowerCase()))
  if (values.size > 1)
    return values.has('deny') || values.has('sameorigin') || values.has('allowall')
  return values.has('deny') || values.has('sameorigin')
}

/**
 * Enforced framing protection per CSP3 + HTML: when any enforced policy carries `frame-ancestors`, `X-Frame-Options`
 * is ignored and framing is blocked iff some such policy's source list (empty ≡ `'none'`) grants no arbitrary origin.
 * `Content-Security-Policy-Report-Only` never enforces and never displaces `X-Frame-Options`.
 */
function frameProtection(headers: IncomingHttpHeaders): PublicObservation['frameProtection'] {
  const xfoLines = headerLines(headers, 'x-frame-options')
  const xfoBlocks = xFrameOptionsBlocks(xfoLines)
  const ancestors = frameAncestorsLists(headers)
  if (ancestors.length) {
    if (!ancestors.some(sources => !sources.some(isAnyOriginSource))) return 'unrecognized'
    return xfoBlocks ? 'both' : 'csp-frame-ancestors'
  }
  if (xfoBlocks) return 'x-frame-options'
  return xfoLines.length ? 'unrecognized' : 'absent'
}

/** RFC 9110 §5.6.2 `tchar`. */
const isTchar = (c: string): boolean =>
  (c >= '0' && c <= '9') ||
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  "!#$%&'*+-.^_`|~".includes(c)

/** A `Server` product (`token "/" token`, RFC 9110 §10.2.4) carries a product-version. */
function isVersionedProduct(word: string): boolean {
  const slash = word.indexOf('/')
  const tokens =
    slash > 0 && slash < word.length - 1 ? [word.slice(0, slash), word.slice(slash + 1)] : []
  return tokens.length === 2 && tokens.every(t => [...t].every(isTchar))
}

/**
 * RFC 9110 §10.2.4 product-version fact: `technology` when `X-Powered-By` is present or `Server` names a versioned
 * product (`token/token`) or carries any digit; a bare product token (`Server: nginx`) is `generic`.
 */
function serverDisclosure(headers: IncomingHttpHeaders): PublicObservation['serverDisclosure'] {
  if (header(headers, 'x-powered-by')) return 'technology'
  const server = header(headers, 'server')?.trim()
  if (!server) return 'absent'
  if ([...server].some(c => c >= '0' && c <= '9')) return 'technology'
  const words = server.replaceAll('\t', ' ').split(' ')
  return words.some(isVersionedProduct) ? 'technology' : 'generic'
}

function corsPolicy(
  headers: IncomingHttpHeaders,
  requestOrigin?: string,
): PublicObservation['corsPolicy'] | undefined {
  const acao = header(headers, 'access-control-allow-origin')?.trim()
  const acac = header(headers, 'access-control-allow-credentials')?.trim().toLowerCase() === 'true'
  if (!acao) return undefined
  if (acao === '*') return 'wildcard'
  if (requestOrigin && acao === requestOrigin) {
    return acac ? 'reflected-origin-with-credentials' : 'reflected-origin'
  }
  return 'restricted'
}

/** Every parsed `Set-Cookie` line of a response (array lines and folded `, `-joined lines alike). */
function setCookiesOf(headers: IncomingHttpHeaders): SetCookieLine[] {
  const raw = headers['set-cookie']
  const items = raw === undefined ? [] : Array.isArray(raw) ? raw : [raw]
  return items
    .flatMap(setCookieLines)
    .map(setCookieAttributes)
    .filter((c): c is SetCookieLine => c !== null)
}

/** Reporting projection of the shared Set-Cookie codec (storage lives in `auth-credential-codec`). */
export function parseSetCookies(headers: IncomingHttpHeaders): SetCookieSummary[] {
  // kovo-cap: render:Set-Cookie summary window of the PublicObservation report (not a frontier)
  return setCookiesOf(headers)
    .slice(0, 32)
    .map(({ name, attributes }) => ({
      name: name.slice(0, 128),
      secure: attributes.has('secure'),
      httpOnly: attributes.has('httponly'),
      sameSite: attributes.get('samesite')?.toLowerCase() || null,
    }))
}

function sessionCookiePolicy(
  headers: IncomingHttpHeaders,
): PublicObservation['sessionCookiePolicy'] | undefined {
  const cookies = setCookiesOf(headers)
  if (!cookies.length) return undefined
  // Behavioral, name-agnostic: a Set-Cookie is identity-bearing when its value is high-entropy or JWT-shaped.
  const sessionCookies = cookies.filter(c => isBehavioralIdentityCookie(c.value))
  if (!sessionCookies.length) return 'none'
  const allSecure = sessionCookies.every(c => c.attributes.has('secure'))
  const allHttpOnly = sessionCookies.every(c => c.attributes.has('httponly'))
  if (allSecure && allHttpOnly) return 'secure-httponly'
  if (allSecure) return 'secure-only'
  return 'insecure'
}

export function observed(
  origin: string,
  url: URL,
  response: RawHttpResponse,
  source: PublicObservation['source'],
  requestOriginHeader?: string,
): PublicObservation {
  const transport = header(response.headers, 'strict-transport-security') ?? ''
  const ages = transport.split(';').filter(directive => /^\s*max-age\s*(?:=|$)/i.test(directive))
  const parsed =
    ages.length === 1 ? (ages[0]?.match(/^\s*max-age\s*=\s*(?:"(\d+)"|(\d+))\s*$/i) ?? null) : null
  const maxAge = parsed ? Number(parsed[1] ?? parsed[2]) : NaN
  const rawType =
    header(response.headers, 'content-type')?.split(';', 1)[0]?.trim().toLowerCase() ?? ''
  const typeOptions = header(response.headers, 'x-content-type-options')
  const nosniff = typeOptions?.split(',', 1)[0]?.trim().toLowerCase() === 'nosniff'
  const cors = corsPolicy(response.headers, requestOriginHeader)
  const cookies = sessionCookiePolicy(response.headers)
  return {
    origin,
    finalOrigin: url.origin,
    status: response.status,
    mediaType: preparedObservation.shape.mediaType.safeParse(rawType).success ? rawType : 'unknown',
    transportMaxAge: Number.isSafeInteger(maxAge) && maxAge >= 0 ? maxAge : null,
    includeSubDomains: /(?:^|;)\s*includeSubDomains\s*(?:;|$)/i.test(transport),
    source,
    contentTypeOptions: typeOptions === undefined ? 'absent' : nosniff ? 'nosniff' : 'unrecognized',
    referrerPolicy: referrerPolicy(header(response.headers, 'referrer-policy')),
    contentSecurityPolicy: contentSecurityPolicy(response.headers),
    frameProtection: frameProtection(response.headers),
    serverDisclosure: serverDisclosure(response.headers),
    ...(cors ? { corsPolicy: cors } : {}),
    ...(cookies ? { sessionCookiePolicy: cookies } : {}),
  }
}
