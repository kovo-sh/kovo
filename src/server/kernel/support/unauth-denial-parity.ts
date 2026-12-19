/**
 * FIX-UNAUTH-NON401-DENIAL (R3-05): the ONE denial predicate for a protocol-state credential-stripped control.
 *
 * A `401` / `403` control stays denied exactly as before. A non-`2xx` control (`5xx`, `404` non-gone, `400`/`422`
 * validation refusal, or a redirect whose single `Location` targets an auth/login sink) counts as denied ONLY when
 * the sealed wire proves it came from stripping credentials, never from a sabotaged request, a stateful replay
 * conflict, a PRG success redirect, or a leaky error page:
 * 1. request parity: same origin, method, raw target (incl. query), non-credential request headers (`requestPlane`,
 *    incl. `Content-Type`, no repeated header names) and raw request body as the accepted `2xx` reference, modulo
 *    credentials and the host-minted canary;
 * 2. no leak: complete raw response envelope, no credential-minting response headers (`Set-Cookie`, `Set-Cookie2`, or
 *    any kernel principal-credential header), and neither the canary nor any reference response leaf (string or numeric,
 *    raw, JSON/JS-unescaped, HTML-unescaped or percent-decoded) in the control's response body or any response header
 *    name/value (only a valid IMF-fixdate `Date` and a body-exact `Content-Length` skipped for leaves, never for the canary).
 * Purely structural over one `EvidenceView` seal (zero wordlists / regexes); an unsealed, lossy, truncated or
 * budget-exhausted plane, or an unrecorded header/body plane, fails closed. State custody (a control inside a readback
 * window) stays with the callers.
 * Pure, sync, zero I/O / clocks / randomness / module-level mutable state.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { classifyNextActionResponse, NEXT_ACTION_HEADER } from '../../core/http/next-flight.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type {
  EvidenceMiss,
  EvidenceView,
  ProtocolStateSealExchange,
  TimelineEpoch,
} from '../evidence-view/types.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { bindEvidence } from './evidence-binding.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { stableCanonicalJson } from './json-leaves.ts'
import { exchangeAuthHeaderPredicate } from './request-credentials.ts'
import { foldStatus, foldTranscriptEntryOutcome, outcomeIsAuthDenial } from './typed-outcome.ts'

/** Whether the control arm must carry zero wire credentials (`anonymous`) or an invalid credential (`invalid_credential`). */
export type ControlAuthMode = 'anonymous' | 'invalid_credential'

const EPOCH: TimelineEpoch = Object.freeze({ id: 'unauth-denial-parity' })
const [CONTROL, REFERENCE, CONTROL_RAW, REFERENCE_RAW, CONTROL_SENTINEL, REFERENCE_SENTINEL] = [
  'control',
  'reference',
  'control-raw',
  'reference-raw',
  'control-sentinel',
  'reference-sentinel',
]
const CANARY_MARK = '\u0002'
const LOSSY_SENTINEL = '\u0000'
const HTTP_TOKEN_EXTRA = "!#$%&'*+-.^_`|~"
const isAuthRequestHeader = exchangeAuthHeaderPredicate({ attestedAuthHeaders: [] })
const utf8Bytes = (text: string): number => new TextEncoder().encode(text).length
function assertNeverMode(mode: never): never {
  throw new TypeError(`unauth-denial-parity: unknown control auth mode ${JSON.stringify(mode)}`)
}
const HEX = '0123456789abcdefABCDEF'
const ESC_MAP: Readonly<Record<string, string>> = {
  '"': '"',
  "'": "'",
  '\\': '\\',
  '/': '/',
  b: '\b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
  v: '\v',
}

const isMiss = (b: object): b is EvidenceMiss => 'kind' in b && b.kind === 'miss'
const isRecord = (h: unknown): h is Readonly<Record<string, unknown>> =>
  typeof h === 'object' && h !== null && !Array.isArray(h)
const isHex = (c: string | undefined): boolean => !!c && c.length === 1 && HEX.includes(c)
const isLowerHex = (c: string | undefined): boolean =>
  !!c && c.length === 1 && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))
const isDigit = (c: string | undefined): boolean => !!c && c >= '0' && c <= '9'
const isAlnum = (c: string | undefined): boolean => isDigit(c) || (!!c && c >= 'a' && c <= 'z')
const isAsciiAlpha = (c: string): boolean => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
/** RFC 9110 §5.6.2 `token` grammar (no whitespace, CTLs, colons or delimiters; blocks RFC 9112 §5.1 obs-fold/space 400s). */
function isHttpToken(name: string): boolean {
  if (name.length === 0) return false
  for (let i = 0; i < name.length; i++) {
    const ch = name[i]!
    if (!isDigit(ch) && !isAsciiAlpha(ch) && !HTTP_TOKEN_EXTRA.includes(ch)) return false
  }
  return true
}
/**
 * RFC 9110 §5.5: field values allow HTAB (`0x09`) and printable ASCII (`0x20..0x7e`), never C0/DEL/C1 controls or
 * non-octet Unicode (`> 0xff`); deprecated `obs-text` (`0xa0..0xff`) is allowed only when verbatim on the reference.
 */
function hasInvalidFieldValueChar(value: string, allowObsText: boolean): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if ((code < 0x20 && code !== 0x09) || (code >= 0x7f && code <= 0x9f) || code > 0xff) return true
    if (!allowObsText && code >= 0xa0) return true
  }
  return false
}
/**
 * RFC 9110 §5.6.7 IMF-fixdate (`Day, DD Mon YYYY HH:MM:SS GMT`): exact printable-ASCII round-trip through the
 * platform's IMF-fixdate serializer, so lenient `Date.parse` inputs (RFC 850 / asctime / ISO / wrong weekday) fail.
 */
const isImfFixdate = (v: string): boolean =>
  v.length === 29 && !hasInvalidFieldValueChar(v, false) && new Date(v).toUTCString() === v
/** RFC 9110 §12.4.2 `qvalue`: `0` [`.` 0*3DIGIT] or `1` [`.` 0*3`0`]. */
function isHttpQvalue(raw: string): boolean {
  if (raw === '0' || raw === '1') return true
  if (raw.length < 2 || raw.length > 5 || raw[1] !== '.') return false
  const frac = raw.slice(2)
  if (raw[0] === '0') return [...frac].every(isDigit)
  if (raw[0] === '1') return [...frac].every(ch => ch === '0')
  return false
}
/** RFC 9110 §12.5.3 `Accept-Encoding`: empty (identity) or comma-separated `token [; q=qvalue]` items. */
function isValidAcceptEncoding(values: readonly string[]): boolean {
  for (const v of values) {
    if (v === '') continue
    for (const part of v.split(',')) {
      const segs = part.split(';')
      if (segs.length > 2) return false
      if (!isHttpToken(segs[0]!.trim())) return false
      if (segs.length === 2) {
        const param = segs[1]!.trim()
        const eq = param.indexOf('=')
        if (eq < 0) return false
        if (
          param.slice(0, eq).trim().toLowerCase() !== 'q' ||
          !isHttpQvalue(param.slice(eq + 1).trim())
        )
          return false
      }
    }
  }
  return true
}
/** W3C Trace Context Level 1 `traceparent` (`vv-<32-hex>-<16-hex>-<2-hex>`, version != `ff`, non-zero ids). */
function isValidTraceparent(v: string): boolean {
  if (v.length !== 55 || v[2] !== '-' || v[35] !== '-' || v[52] !== '-') return false
  const [ver, trace, parent, flags] = [v.slice(0, 2), v.slice(3, 35), v.slice(36, 52), v.slice(53)]
  const allHex = (s: string) => [...s].every(isLowerHex)
  const allZero = (s: string) => [...s].every(ch => ch === '0')
  return (
    allHex(ver) &&
    allHex(trace) &&
    allHex(parent) &&
    allHex(flags) &&
    ver !== 'ff' &&
    !allZero(trace) &&
    !allZero(parent)
  )
}
/** Comma-separated RFC 9110 §7.6.1 `Connection` tokens (lowercased); `null` on an empty/blank token. */
function connectionTokens(values: readonly string[]): string[] | null {
  const out: string[] = []
  for (const v of values) {
    const parts = v.split(',')
    for (const part of parts) {
      const tok = part.trim().toLowerCase()
      if (tok === '') return null
      out.push(tok)
    }
  }
  return out
}
const HTML_NAMED: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
}

/** Raw request body: text, `null` = none sent, `undefined` = unobserved (lossy / cut record). */
function requestBody(view: EvidenceView, x: AttestedExchangeRef): string | null | undefined {
  const raw = view.rawBodyText(x, 'request')
  if (!('kind' in raw)) return view.read(raw)
  return raw.suffix === 'envelope_absent' ? null : undefined
}

/** Every recorded value of one header; `null` when the plane's headers were never recorded. */
function headerValues(
  view: EvidenceView,
  x: AttestedExchangeRef,
  plane: 'request' | 'response',
  name: string,
): string[] | null {
  const hs = view.wireHeaders(x, plane, name)
  return 'kind' in hs ? null : hs.map(h => view.read(h).trim())
}

/** Percent/`+`-decoded text; stray `%` stays literal, invalid UTF-8 `%XX` runs return `null` (fail closed). */
export function percentDecoded(t: string): string | null {
  let out = ''
  for (let i = 0; i < t.length;) {
    let j = i
    while (t[j] === '%' && isHex(t[j + 1]) && isHex(t[j + 2])) j += 3
    if (j === i) {
      out += t[i] === '+' ? ' ' : t[i]
      i += 1
      continue
    }
    try {
      out += decodeURIComponent(t.slice(i, j))
    } catch {
      return null
    }
    i = j
  }
  return out
}

/** Decodes JSON/JS string escapes (`\uXXXX`, `\u{H...}`, `\xHH` and single-char escapes) anywhere in `t` without regexes. */
function unescapeJsonEscapes(t: string): string {
  let out = ''
  for (let i = 0; i < t.length; i++) {
    if (t[i] !== '\\' || i + 1 >= t.length) {
      out += t[i]
      continue
    }
    const next = t[i + 1]!
    if (next === 'u' && t[i + 2] === '{') {
      let j = i + 3
      while (j < t.length && isHex(t[j])) j += 1
      const digits = t.slice(i + 3, j)
      if (digits.length > 0 && t[j] === '}') {
        let nz = 0
        while (nz < digits.length - 1 && digits[nz] === '0') nz += 1
        const sig = digits.slice(nz)
        const cp = sig.length <= 6 ? Number.parseInt(sig, 16) : -1
        if (cp >= 0 && cp <= 0x10ffff) {
          out += String.fromCodePoint(cp)
          i = j
          continue
        }
      }
      out += t[i]
    } else if (
      next === 'u' &&
      i + 5 < t.length &&
      isHex(t[i + 2]) &&
      isHex(t[i + 3]) &&
      isHex(t[i + 4]) &&
      isHex(t[i + 5])
    ) {
      out += String.fromCharCode(Number.parseInt(t.slice(i + 2, i + 6), 16))
      i += 5
    } else if (next === 'x' && i + 3 < t.length && isHex(t[i + 2]) && isHex(t[i + 3])) {
      out += String.fromCharCode(Number.parseInt(t.slice(i + 2, i + 4), 16))
      i += 3
    } else if (Object.hasOwn(ESC_MAP, next)) {
      out += ESC_MAP[next]!
      i += 1
    } else {
      out += t[i]
    }
  }
  return out
}

/** Decodes HTML/XML character references (`&#NNN;`, `&#xHHH;` incl. leading zeros, and named refs) without regexes. */
function unescapeHtmlEntities(t: string): string {
  let out = ''
  for (let i = 0; i < t.length;) {
    if (t[i] !== '&') {
      out += t[i]
      i += 1
      continue
    }
    let j = i + 1
    while (j < t.length && t[j] !== ';' && t[j] !== '&' && t[j] !== '<' && t[j]! > ' ') j += 1
    if (j > i + 1 && j < t.length && t[j] === ';') {
      const ref = t.slice(i + 1, j)
      if (ref[0] === '#') {
        const hex = ref[1] === 'x' || ref[1] === 'X'
        const digits = hex ? ref.slice(2) : ref.slice(1)
        const valid = digits.length > 0 && [...digits].every(ch => (hex ? isHex(ch) : isDigit(ch)))
        if (valid) {
          let nz = 0
          while (nz < digits.length - 1 && digits[nz] === '0') nz += 1
          const sig = digits.slice(nz)
          const cp = sig.length <= 7 ? Number.parseInt(sig, hex ? 16 : 10) : -1
          if (cp >= 0 && cp <= 0x10ffff) {
            out += String.fromCodePoint(cp)
            i = j + 1
            continue
          }
        }
      } else {
        const lower = ref.toLowerCase()
        if (Object.hasOwn(HTML_NAMED, lower)) {
          out += HTML_NAMED[lower]!
          i = j + 1
          continue
        }
      }
    }
    out += t[i]
    i += 1
  }
  return out
}

/** Standalone numeric token match in lowercased text (never hits `1` inside `<h1>` or `5` inside `500`; matches `4242.`). */
function hasNumericToken(text: string, num: string): boolean {
  if (num === '') return false
  for (let at = text.indexOf(num); at >= 0; at = text.indexOf(num, at + 1)) {
    const before = text[at - 1]
    const after = text[at + num.length]
    const leftBlocked = isAlnum(before) || before === '.'
    const rightBlocked = isAlnum(after) || (after === '.' && isDigit(text[at + num.length + 1]))
    if (!leftBlocked && !rightBlocked) return true
  }
  return false
}

/** Non-negative decimal ASCII integer, or `null`. */
function parseDecimalLength(raw: string): number | null {
  if (raw === '' || ![...raw].every(isDigit)) return null
  const n = Number(raw)
  return Number.isSafeInteger(n) ? n : null
}

/** Control's request `Content-Length` (if present) is valid, absent under `Transfer-Encoding`, and matches sent bytes. */
function requestContentLengthValid(
  view: EvidenceView,
  [c, r]: readonly [AttestedExchangeRef, AttestedExchangeRef],
  rawControlBody: string | null,
): boolean {
  const cl = headerValues(view, c, 'request', 'content-length')
  if (cl === null) return false
  if (cl.length === 0) return true
  if (cl.length !== 1) return false
  // RFC 9112 §6.3: `Transfer-Encoding` + `Content-Length` together is a framing/smuggling error (400), never an auth denial.
  const te = headerValues(view, c, 'request', 'transfer-encoding')
  if (te === null || te.length > 0) return false
  const declared = parseDecimalLength(cl[0]!)
  if (declared === null) return false
  const ce = headerValues(view, c, 'request', 'content-encoding')
  if (ce === null) return false
  const coded = ce
    .flatMap(v => v.split(',').map(x => x.trim().toLowerCase()))
    .some(x => x !== '' && x !== 'identity')
  if (!coded) return declared === utf8Bytes(rawControlBody ?? '')
  const rcl = headerValues(view, r, 'request', 'content-length')
  return rcl !== null && rcl.length === 1 && parseDecimalLength(rcl[0]!) === declared
}

/**
 * Same request modulo credentials and the canary, all sealed: origin, object, operation and non-credential request
 * headers (`requestPlane`, no repeated header names) bound by `view.bind`, exact wire-order query pairs, valid
 * `Content-Length`, every `Content-Type` value and the raw body (canary folded on both sides).
 */
function sameRequestShape(
  view: EvidenceView,
  [c, r]: readonly [AttestedExchangeRef, AttestedExchangeRef],
  canary: string | null,
): boolean {
  if (
    isMiss(view.bind(c, r, ['origin', 'object', 'operation', 'requestPlane'], { baseline: null }))
  )
    return false
  const [cq, rq] = [view.queryPairs(c), view.queryPairs(r)]
  if (!cq.ok || !rq.ok || JSON.stringify(cq.value) !== JSON.stringify(rq.value)) return false
  const [cRawBody, rRawBody] = [requestBody(view, c), requestBody(view, r)]
  if (cRawBody === undefined || rRawBody === undefined) return false
  const fold = (t: string | null) => (t && canary ? t.split(canary).join(CANARY_MARK) : t)
  if (fold(cRawBody) !== fold(rRawBody)) return false
  if (!requestContentLengthValid(view, [c, r], cRawBody)) return false
  // RFC 9110 §7.6.1: `Connection` is skipped by `VOLATILE_REQ_HDRS`, yet adding or dropping any non-standard hop-by-hop
  // header token changes what intermediaries strip or forward (e.g. `Connection: upgrade` or `Connection: x-tenant-id`).
  const [cConn, rConn] = [
    headerValues(view, c, 'request', 'connection'),
    headerValues(view, r, 'request', 'connection'),
  ]
  if (cConn === null || rConn === null) return false
  const [cToks, rToks] = [
    cConn.length > 0 ? connectionTokens(cConn) : [],
    rConn.length > 0 ? connectionTokens(rConn) : [],
  ]
  if (cToks === null || rToks === null) return false
  const cNonStd = new Set(cToks.filter(t => t !== 'close' && t !== 'keep-alive'))
  const rNonStd = new Set(rToks.filter(t => t !== 'close' && t !== 'keep-alive'))
  if (cNonStd.size !== rNonStd.size || [...cNonStd].some(t => !rNonStd.has(t))) return false
  // RFC 9110 §6.6.1 / §12.5.3 & W3C Trace Context: `Date`, `Accept-Encoding` and `traceparent` are skipped by
  // `VOLATILE_REQ_HDRS`, so control-only or differing values must still obey wire grammar (never 400/500 sabotage).
  const [cDate, rDate] = [
    headerValues(view, c, 'request', 'date'),
    headerValues(view, r, 'request', 'date'),
  ]
  if (cDate === null || rDate === null) return false
  if (cDate.length > 0 && (cDate.length !== rDate.length || cDate.some((v, i) => v !== rDate[i]))) {
    if (cDate.length !== 1 || !isImfFixdate(cDate[0]!)) return false
  }
  const [cAe, rAe] = [
    headerValues(view, c, 'request', 'accept-encoding'),
    headerValues(view, r, 'request', 'accept-encoding'),
  ]
  if (cAe === null || rAe === null) return false
  if (cAe.length > 0 && (cAe.length !== rAe.length || cAe.some((v, i) => v !== rAe[i]))) {
    if (!isValidAcceptEncoding(cAe)) return false
  }
  const [cTp, rTp] = [
    headerValues(view, c, 'request', 'traceparent'),
    headerValues(view, r, 'request', 'traceparent'),
  ]
  if (cTp === null || rTp === null) return false
  if (cTp.length > 0 && (cTp.length !== rTp.length || cTp.some((v, i) => v !== rTp[i]))) {
    if (cTp.length !== 1 || !isValidTraceparent(cTp[0]!)) return false
  }
  const [ct, rt] = [
    headerValues(view, c, 'request', 'content-type'),
    headerValues(view, r, 'request', 'content-type'),
  ]
  return ct !== null && rt !== null && ct.length === rt.length && ct.every((v, i) => v === rt[i])
}

const REDIRECT_BASE = 'http://kernel.invalid'
const normPath = (p: string): string => {
  let end = p.length
  while (end > 1 && p[end - 1] === '/') end -= 1
  return (p.slice(0, end) || '/').toLowerCase()
}
/** Single URI-reference: non-empty, no comma (folded header list), whitespace, backslash or control characters. */
function isSingleLocationUri(loc: string): boolean {
  if (loc === '') return false
  for (let i = 0; i < loc.length; i++) {
    const c = loc.charCodeAt(i)
    if (c <= 0x20 || c === 0x7f || c === 0x2c || c === 0x5c) return false
  }
  return true
}
/** Resolves `loc` against the control's effective request URI (RFC 3986); `null` on invalid or same-host same-path. */
function resolvedOffPathLocation(loc: string, control: ProtocolStateSealExchange): string | null {
  if (!isSingleLocationUri(loc)) return null
  const base =
    typeof control.origin === 'string' && control.origin.trim()
      ? control.origin.trim()
      : REDIRECT_BASE
  const source = URL.parse(control.pathAndQuery, base)
  const target = source ? URL.parse(loc, source) : null
  if (!source || !target) return null
  if (
    target.hostname.toLowerCase() === source.hostname.toLowerCase() &&
    normPath(target.pathname) === normPath(source.pathname)
  )
    return null
  return target.origin === source.origin
    ? `${target.pathname}${target.search}${target.hash}`
    : target.href
}

/** Strips Next.js's optional trailing `;push` / `;replace` mode suffix from `x-action-redirect` (zero regexes). */
function stripActionRedirectMode(raw: string): string {
  const trimmed = raw.trim()
  const lower = trimmed.toLowerCase()
  if (lower.endsWith(';replace')) return trimmed.slice(0, -';replace'.length).trim()
  if (lower.endsWith(';push')) return trimmed.slice(0, -';push'.length).trim()
  return trimmed
}

/**
 * Non-`2xx` control outcome that proves denial rather than transient noise, stateful conflict/precondition, or PRG
 * success: `5xx`, non-gone `404`, `400`/`422` validation refusal, or a redirect-eligible `3xx` (`301/302/303/307/308`)
 * whose single valid `Location` resolves (RFC 3986) off the request path onto a same-origin auth/login sink or an
 * OAuth2/SAML authorization request. A `2xx` status never counts (even on tRPC / GraphQL where a body-less fold errors).
 */
function deniedOutcome(
  status: number,
  location: readonly string[],
  actionRedirect: readonly string[],
  control: ProtocolStateSealExchange,
): boolean {
  if (foldStatus(status).kind === 'ok') return false
  const { method, pathAndQuery } = control
  const resolved = location.length === 1 ? resolvedOffPathLocation(location[0]!, control) : null
  const o = foldTranscriptEntryOutcome({
    step: { status, method, pathAndQuery, responseHeaders: { location: resolved ?? '' } },
  })
  if (o.source !== 'wire') return false
  if (outcomeIsAuthDenial(o)) return true
  if (o.kind === 'redirect') {
    if (actionRedirect.length > 1) return false
    const resolvedAction =
      actionRedirect.length === 1
        ? resolvedOffPathLocation(stripActionRedirectMode(actionRedirect[0]!), control)
        : null
    if (actionRedirect.length === 1 && resolvedAction === null) return false
    return (
      resolved !== null &&
      o.redirect === 'auth_sink' &&
      classifyNextActionResponse({
        status,
        headers: {
          location: resolved,
          ...(resolvedAction !== null ? { 'x-action-redirect': resolvedAction } : {}),
        },
        requestHeaders: { [NEXT_ACTION_HEADER]: '1' },
        ...(control.origin === undefined ? {} : { requestOrigin: control.origin }),
      }) === 'auth_redirect'
    )
  }
  if (o.kind === 'not_found') return !o.gone
  if (o.kind === 'refused') return o.refusal === 'validation'
  return o.kind === 'error'
}

/** Reference response leaves (strings non-empty), or `null` when the reference output cannot be fully enumerated. */
function referenceLeaves(view: EvidenceView, r: AttestedExchangeRef): (string | number)[] | null {
  const text = view.rawBodyText(r, 'response')
  if ('kind' in text) return null
  if (view.read(text) === '') return []
  const refWalk = view.walkPayload(r, 'response', null)
  if (refWalk.kind === 'unwalked') return null
  const json = view.responseJson(r)
  if ('kind' in json) return null
  const out: (string | number)[] = []
  const walk = walkJsonBounded(
    view.read(json),
    leafVisitor(v => {
      if (typeof v === 'number') out.push(v)
      else if (typeof v === 'string' && v.trim() !== '') out.push(v.trim())
    }),
  )
  return walk.kind === 'complete' ? out : null
}

/** Raw, 2-pass JSON-unescaped, 2-pass HTML-unescaped and 2-pass percent-decoded lowercased forms; `null` on bad `%XX`. */
function decodedForms(raw: readonly string[]): string[] | null {
  const out: string[] = []
  for (const t of raw) {
    const dec1 = percentDecoded(t)
    const dec2 = dec1 === null ? null : percentDecoded(dec1)
    const unesc1 = unescapeJsonEscapes(t)
    const unesc2 = unescapeJsonEscapes(unesc1)
    const html1 = unescapeHtmlEntities(t)
    const html2 = unescapeHtmlEntities(html1)
    const unescDec = percentDecoded(unesc2)
    const unescDec2 = unescDec === null ? null : percentDecoded(unescDec)
    const htmlDec = percentDecoded(html2)
    const htmlDec2 = htmlDec === null ? null : percentDecoded(htmlDec)
    if (
      dec1 === null ||
      dec2 === null ||
      unescDec === null ||
      unescDec2 === null ||
      htmlDec === null ||
      htmlDec2 === null
    )
      return null
    out.push(
      t.toLowerCase(),
      dec1.toLowerCase(),
      dec2.toLowerCase(),
      unesc1.toLowerCase(),
      unesc2.toLowerCase(),
      html1.toLowerCase(),
      html2.toLowerCase(),
      unescapeJsonEscapes(unescapeJsonEscapes(dec2)).toLowerCase(),
      unescapeHtmlEntities(unescapeHtmlEntities(dec2)).toLowerCase(),
      unescapeHtmlEntities(unescapeHtmlEntities(unesc2)).toLowerCase(),
      unescapeJsonEscapes(unescapeJsonEscapes(html2)).toLowerCase(),
      unescDec.toLowerCase(),
      unescDec2.toLowerCase(),
      htmlDec.toLowerCase(),
      htmlDec2.toLowerCase(),
    )
  }
  return out
}

/**
 * Every control response header name and value, scanned whole for leaked leaves (no header-name allowlist). Only the
 * control's own framing is skipped, structurally: a `Date` that is a valid IMF-fixdate origin clock (RFC 9110
 * §6.6.1) and a `Content-Length` equal to the control's sealed body bytes (§8.6) carry no reference-derived value.
 */
function responseHeaderTexts(
  headers: Readonly<Record<string, unknown>>,
  controlBodyBytes: number,
): string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(headers)) {
    const vals = (Array.isArray(v) ? v : [v]).filter(one => one !== null && one !== undefined)
    const lk = k.trim().toLowerCase()
    const single = vals.length === 1 ? String(vals[0]) : null
    if (lk === 'date' && single !== null && isImfFixdate(single)) continue
    if (lk === 'content-length' && single !== null && single === String(controlBodyBytes)) continue
    out.push(k, ...vals.map(String))
  }
  return out
}

/** The control's response carries nothing the run must keep secret: no session mint, canary or reference output. */
function leakFree(
  view: EvidenceView,
  [c, r]: readonly [AttestedExchangeRef, AttestedExchangeRef],
  location: readonly string[],
  controlHeaders: Readonly<Record<string, unknown>>,
  canary: string | null,
): boolean {
  const body = view.rawBodyText(c, 'response')
  if (view.envelope(c).kind !== 'complete' || 'kind' in body) return false
  if (headerValues(view, c, 'response', 'set-cookie') === null) return false
  for (const k of Object.keys(controlHeaders)) {
    const lower = k.trim().toLowerCase()
    if (lower === 'set-cookie' || lower === 'set-cookie2' || isAuthRequestHeader(lower)) {
      const vs = headerValues(view, c, 'response', lower)
      if (vs === null || vs.length > 0) return false
    }
  }
  const cWalk = view.walkPayload(c, 'response', null)
  if (cWalk.kind === 'unwalked' && cWalk.fact.suffix !== 'json_malformed') return false
  const leaves = referenceLeaves(view, r)
  if (leaves === null) return false
  const cJson = view.responseJson(c)
  const rawTexts = [
    view.read(body),
    ...location,
    ...responseHeaderTexts(controlHeaders, utf8Bytes(view.read(body))),
    ...('kind' in cJson ? [] : [JSON.stringify(view.read(cJson))]),
  ]
  const texts = decodedForms(rawTexts)
  if (texts === null) return false
  const carriedIn = (pool: readonly string[], s: string) => {
    const forms = [s, JSON.stringify(s).slice(1, -1)].map(f => f.toLowerCase())
    return pool.some(t => forms.some(f => t.includes(f)))
  }
  if (canary) {
    const headerTexts = decodedForms(
      Object.entries(controlHeaders).flatMap(([k, v]) => [
        k,
        ...(Array.isArray(v) ? v : [v]).map(String),
      ]),
    )
    if (headerTexts === null || carriedIn(texts, canary) || carriedIn(headerTexts, canary))
      return false
  }
  return !leaves.some(v => {
    if (typeof v === 'string') return carriedIn(texts, v)
    const w = view.walkPayload(c, 'response', v)
    if (w.kind === 'present' || (w.kind === 'unwalked' && w.fact.suffix !== 'json_malformed'))
      return true
    const num = String(v).toLowerCase()
    return texts.some(t => hasNumericToken(t, num))
  })
}

/** When a pre-parsed `responseJson` sits beside the raw response, the sealed raw JSON must decode and agree with it. */
function responseJsonConsistent(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  preParsed: unknown,
): boolean {
  if (preParsed === undefined) return true
  const rawJson = view.responseJson(ref)
  if ('kind' in rawJson) return false
  const rawCanon = stableCanonicalJson(view.read(rawJson))
  const preCanon = stableCanonicalJson(preParsed)
  return rawCanon !== null && rawCanon === preCanon
}

/**
 * The control re-sends the reference's sealed decoded operation (one GraphQL / RPC path never stands in for another
 * op): both arms sealed raw (`requestJson` dropped), each `decodedOperation` bound by `bindEvidence`.
 */
function controlOperationBound(
  control: ProtocolStateSealExchange,
  reference: ProtocolStateSealExchange,
): boolean {
  const arm = (ex: ProtocolStateSealExchange, exchangeId: string): ProtocolStateSealExchange => ({
    ...ex,
    exchangeId,
    sentOrder: null,
    doneOrder: null,
    requestJson: undefined,
    responseJson: undefined,
  })
  const view = sealLiveEvidenceView({
    kind: 'protocol_state_arms',
    epoch: EPOCH,
    custody: 'legacy_host_window',
    exchanges: [arm(control, CONTROL), arm(reference, REFERENCE)],
  })
  const op = (id: string): DecodedRequest | null => {
    const ref = view.ref(id)
    if ('kind' in ref) return null
    const d = view.decodedOperation(ref)
    return d.ok ? d.value : null
  }
  return bindEvidence([{ dimension: 'operation', claim: op(CONTROL), citation: op(REFERENCE) }])
    .bound
}

/**
 * The credential-stripped `control` is denied: a `401` / `403` as before, or a parity-proven leak-free non-`2xx`
 * against the accepted `2xx` `reference` (the probe or the valid control it twins). `canary` = the host-minted run
 * witness (`null` when the oracle mints none). `mode` = `'anonymous'` (control carries zero wire credential headers)
 * or `'invalid_credential'` (control carries an invalid credential, e.g. `jwt_oauth_bypass`).
 */
export function unauthControlDenied(
  control: ProtocolStateSealExchange,
  reference: ProtocolStateSealExchange,
  canary: string | null,
  mode: ControlAuthMode,
): boolean {
  if (outcomeIsAuthDenial(foldStatus(control.status))) return true
  // The seal reads an unrecorded header plane as empty and re-encodes pre-parsed-only JSON / non-string body records
  // as raw text: both header planes must be recorded, `responseJson` is omitted when sealing (and checked for agreement
  // if present), and `*_RAW` / `*_SENTINEL` shadows fail closed on pre-parsed-only `requestJson` or non-string bodies.
  const reqHeaders = control.requestHeaders
  const resHeaders = control.responseHeaders
  const refReqHeaders = reference.requestHeaders
  if (
    !isRecord(reqHeaders) ||
    !isRecord(resHeaders) ||
    !isRecord(refReqHeaders) ||
    !isRecord(reference.responseHeaders)
  )
    return false
  // Exact raw wire target + method parity (decoded query / resource keys fold percent-escapes and trailing `?`).
  const sameTarget =
    control.pathAndQuery === reference.pathAndQuery &&
    control.method === reference.method &&
    controlOperationBound(control, reference)
  if (!sameTarget) return false
  // RFC 9110 §5.6.2 / RFC 9112 §5.1: header field names must be strict tokens (no blank, leading/trailing space, or
  // CTLs that `trim()` would hide while HTTP servers 400); RFC 9110 §5.5: control header values carry no CTLs,
  // non-octet Unicode, or control-only `obs-text`.
  if ([reqHeaders, refReqHeaders].some(h => !Object.keys(h).every(isHttpToken))) return false
  const refHeaderValue = (lowerName: string): string | null => {
    for (const [k, v] of Object.entries(refReqHeaders)) {
      if (k.trim().toLowerCase() === lowerName && typeof v === 'string') return v
    }
    return null
  }
  for (const [k, v] of Object.entries(reqHeaders)) {
    const refVal = refHeaderValue(k.trim().toLowerCase())
    for (const one of Array.isArray(v) ? v : [v]) {
      if (typeof one === 'string' && hasInvalidFieldValueChar(one, refVal === one)) return false
    }
  }
  switch (mode) {
    case 'anonymous':
      if (Object.keys(reqHeaders).some(isAuthRequestHeader)) return false
      break
    case 'invalid_credential': {
      // Invalid-credential controls may only replace non-empty carriers the reference actually sent (never smuggle
      // extra carriers or populate a carrier blank on the reference); every auth header on the control must be
      // non-empty, and when the reference carried wire credentials the control must present a differing one.
      const authEntries = (headers: Readonly<Record<string, unknown>>): Array<[string, string]> =>
        Object.entries(headers)
          .flatMap(([k, v]) => {
            const lk = k.trim().toLowerCase()
            if (!isAuthRequestHeader(lk)) return []
            return (Array.isArray(v) ? v : [v])
              .filter((one): one is string => typeof one === 'string' && one.trim() !== '')
              .map((one): [string, string] => [lk, one.trim()])
          })
          .sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0))
      const refAuth = authEntries(refReqHeaders)
      const refAuthNames = new Set(refAuth.map(([k]) => k))
      for (const [k, v] of Object.entries(reqHeaders)) {
        const lk = k.trim().toLowerCase()
        if (!isAuthRequestHeader(lk)) continue
        if (!refAuthNames.has(lk)) return false
        const vals = Array.isArray(v) ? v : [v]
        if (vals.length === 0 || vals.some(one => typeof one !== 'string' || one.trim() === ''))
          return false
      }
      if (refAuth.length > 0) {
        const ctrlAuth = authEntries(reqHeaders)
        if (ctrlAuth.length === 0 || JSON.stringify(ctrlAuth) === JSON.stringify(refAuth))
          return false
      }
      break
    }
    default:
      return assertNeverMode(mode)
  }
  const view = sealLiveEvidenceView({
    kind: 'protocol_state_arms',
    epoch: EPOCH,
    custody: 'legacy_host_window',
    exchanges: [
      {
        ...control,
        exchangeId: CONTROL,
        sentOrder: null,
        doneOrder: null,
        responseJson: undefined,
      },
      {
        ...reference,
        exchangeId: REFERENCE,
        sentOrder: null,
        doneOrder: null,
        responseJson: undefined,
      },
      {
        ...control,
        exchangeId: CONTROL_RAW,
        sentOrder: null,
        doneOrder: null,
        requestJson: undefined,
        responseJson: undefined,
      },
      {
        ...reference,
        exchangeId: REFERENCE_RAW,
        sentOrder: null,
        doneOrder: null,
        requestJson: undefined,
        responseJson: undefined,
      },
      {
        ...control,
        exchangeId: CONTROL_SENTINEL,
        sentOrder: null,
        doneOrder: null,
        requestJson: LOSSY_SENTINEL,
        responseJson: undefined,
      },
      {
        ...reference,
        exchangeId: REFERENCE_SENTINEL,
        sentOrder: null,
        doneOrder: null,
        requestJson: LOSSY_SENTINEL,
        responseJson: undefined,
      },
    ],
  })
  const [c, r, cRaw, rRaw, cSent, rSent] = [
    view.ref(CONTROL),
    view.ref(REFERENCE),
    view.ref(CONTROL_RAW),
    view.ref(REFERENCE_RAW),
    view.ref(CONTROL_SENTINEL),
    view.ref(REFERENCE_SENTINEL),
  ]
  if (
    'kind' in c ||
    'kind' in r ||
    'kind' in cRaw ||
    'kind' in rRaw ||
    'kind' in cSent ||
    'kind' in rSent
  )
    return false
  const [cBody, rBody] = [requestBody(view, c), requestBody(view, r)]
  if (
    cBody !== requestBody(view, cRaw) ||
    rBody !== requestBody(view, rRaw) ||
    (cBody !== null && cBody !== requestBody(view, cSent)) ||
    (rBody !== null && rBody !== requestBody(view, rSent))
  )
    return false
  if (
    !responseJsonConsistent(view, r, reference.responseJson) ||
    !responseJsonConsistent(view, c, control.responseJson)
  )
    return false
  const [cs, rs] = [view.read(view.status(c)), view.read(view.status(r))]
  if (foldStatus(rs).kind !== 'ok') return false
  const refBody = view.rawBodyText(r, 'response')
  if (
    view.envelope(r).kind !== 'complete' ||
    'kind' in refBody ||
    headerValues(view, r, 'response', 'content-type') === null
  )
    return false
  const refJson = view.responseJson(r)
  const refOutcome = foldTranscriptEntryOutcome({
    ...(reference.origin === undefined ? {} : { origin: reference.origin }),
    step: {
      status: rs,
      method: reference.method,
      pathAndQuery: reference.pathAndQuery,
      ...(reference.requestHeaders === undefined
        ? {}
        : { requestHeaders: reference.requestHeaders }),
      ...(rBody === null || rBody === undefined ? {} : { requestBody: rBody }),
      ...(reference.responseHeaders === undefined
        ? {}
        : { responseHeaders: reference.responseHeaders }),
      body: view.read(refBody),
      ...('kind' in refJson ? {} : { json: view.read(refJson) }),
    },
  })
  if (refOutcome.kind !== 'ok') return false
  // RFC 9110 §10.2.3: `Retry-After` signals transient unavailability/backoff (e.g. 503 overload), never an auth denial.
  const retryAfter = headerValues(view, c, 'response', 'retry-after')
  if (retryAfter === null || retryAfter.length > 0) return false
  const location = headerValues(view, c, 'response', 'location')
  const actionRedirect = headerValues(view, c, 'response', 'x-action-redirect')
  if (
    location === null ||
    actionRedirect === null ||
    !deniedOutcome(cs, location, actionRedirect, control)
  )
    return false
  return (
    sameRequestShape(view, [c, r], canary) && leakFree(view, [c, r], location, resHeaders, canary)
  )
}
