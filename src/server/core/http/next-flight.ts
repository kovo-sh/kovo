/**
 * Pure, bounded Next.js Flight / Server Action wire classifier (no IO) for kernel (K1/K2/K3) and transport consumers.
 * Fail-closed: non-Flight HTML/JSON is `not_next_action`; a 500 needs `Next-Action` + a structured auth digest to be
 * `rsc_auth_denial`; conflicting headers, cross-origin redirects, in-band error rows, and cut, cyclic, over-deep,
 * ref-amplified, or dangling-ref streams never read as `success` data.
 */
import { authWireGrammarSink } from './auth-sink-custody.ts'
import {
  bareNavigationDirective,
  navigationMembers,
  type RowDenialKind,
  rowDenialKind,
} from './flight-row-classify.ts'
import { resolveFlightRefs, readFlightRows } from './flight-framing.ts'
import {
  type HeaderBag,
  hasMediaType,
  headerCI,
  isContentNegotiationHeader,
  isVolatileTransportHeader,
} from './header-read.ts'
import {
  AUTH_DENIAL_CODE_KINDS,
  type AuthDenialKind,
  authDenialCodeKindOf,
  wireCodeOf,
} from './auth-denial-codes.ts'
import { isGenericFailureToken } from './wire-failure-token.ts'

export { AUTH_DENIAL_CODE_KINDS, type AuthDenialKind }

export const NEXT_ACTION_HEADER = 'next-action'

export type NextActionResponseClass =
  | 'auth_redirect'
  | 'rsc_error'
  | 'rsc_auth_denial'
  | 'success'
  | 'not_next_action'

export interface NextActionResponseInput {
  status: number | null | undefined
  headers?: Readonly<Record<string, string>> | null
  body?: string | null
  json?: unknown
  requestHeaders?: Readonly<Record<string, string>> | null
  /** Request origin; rejects cross-origin `x-action-redirect` URLs. */
  requestOrigin?: string | null
}

interface NextActionHeaderState {
  readonly present: boolean
  readonly value: string | null
  readonly invalid: boolean
}

const MAX_REQ_BODY_CHARS = 65_536
const MAX_CANON_JSON_DEPTH = 16
const MAX_CANON_JSON_TOKENS = 2048

const CONTROL_CHAR_RE = /[\r\n\0]/
const ACTION_REDIRECT_MODE_SUFFIX_RE = /;(?:replace|push)\s*$/i
const LOCALE_SEG_RE = /^[a-z]{2}(?:-[a-z]{2})?$/
const REDIRECT_ELIGIBLE_STATUSES: ReadonlySet<number> = new Set([200, 301, 302, 303, 307, 308])
const AUTH_DENIAL_ELIGIBLE_STATUSES: ReadonlySet<number> = new Set([
  200, 201, 202, 203, 204, 206, 401, 403,
])
const HTTP_UNAUTHORIZED = 401
const HTTP_FORBIDDEN = 403
export const httpAuthDenialKind = (status: number | null): AuthDenialKind | null =>
  status === HTTP_UNAUTHORIZED ? 'unauthenticated' : status === HTTP_FORBIDDEN ? 'forbidden' : null
export const isHttpAuthDeniedStatus = (status: number | null): boolean =>
  httpAuthDenialKind(status) !== null
const HTTP_OK = 200
const HTTP_MULTIPLE_CHOICES = 300
/** RFC 9110 §15.3 successful class: an integer `2xx` status (absent / fractional statuses are never a success). */
export const isHttp2xxStatus = (status: number | null): boolean =>
  status !== null && Number.isInteger(status) && status >= HTTP_OK && status < HTTP_MULTIPLE_CHOICES
const FLIGHT_AUTH_FALLBACK_DIGEST_RE = /^NEXT_HTTP_ERROR_FALLBACK;(401|403)(?:;|$)/
const FLIGHT_NOT_FOUND_DIGEST_RE = /^(?:NEXT_NOT_FOUND|NEXT_HTTP_ERROR_FALLBACK;404)(?:;|$)/
// Positional auth-page segments: group 1 = login challenge; ungrouped = denial / step-up / non-challenge auth sink.
const AUTH_LOGIN_SEG_RE =
  /^(?:(login|log-in|log_in|signin|sign-in|sign_in|sso|oauth|oauth2|oidc|saml|unauthorized|unauthenticated|session-expired|authenticate|authentication)|forbidden|reauth|reauthenticate)$/
const AUTH_SUB_SEG_RE =
  /^(?:(login|log-in|log_in|signin|sign-in|sign_in|sso|oauth|oauth2|oidc|saml|authorize|unauthorized|unauthenticated)|callback|error|session|forbidden)$/
const AUTH_PREFIX_SEG_RE = /^(?:users?|accounts?|sessions?)$/
const NUMERIC_ERROR_STATUS_STR_RE = /^[45]\d{2}$/
const GENERIC_ERROR_STATUS_VAL_RE =
  /^(?:error|err|fail|failed|failure|denied|rejected|refused|blocked|disallowed|invalid|not[_-]?found|timeout|aborted|cancelled|canceled)$/i
/** Path-segment file extension (`login.php`), stripped before the positional auth-page check. */
const SEGMENT_FILE_EXT_RE = /\.[a-z0-9]{1,5}$/
/** Placeholder same origin for resolving origin-less relative `Location` / redirect references (never dereferenced). */
export const RELATIVE_REF_ORIGIN = 'http://relative-reference.invalid'

function inspectNextActionHeader(
  headers: Readonly<Record<string, string>> | null | undefined,
): NextActionHeaderState {
  if (!headers) return { present: false, value: null, invalid: false }
  let present = false
  let value: string | null = null
  for (const [k, raw] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== NEXT_ACTION_HEADER) continue
    present = true
    if (typeof raw !== 'string' || CONTROL_CHAR_RE.test(raw)) {
      return { present: true, value: null, invalid: true }
    }
    const trimmed = raw.trim()
    if (!trimmed) {
      return { present: true, value: null, invalid: true }
    }
    if (value !== null && value !== trimmed) {
      return { present: true, value: null, invalid: true }
    }
    value = trimmed
  }
  return { present, value, invalid: false }
}

/** Canonical Next.js Server Action id: a 40-hex digest, optionally with a 2-hex build tag (the one id grammar). */
export const NEXT_ACTION_ID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{2})?$/i

/** Unambiguous trimmed `Next-Action` value; `null` if absent, empty, control-char, or conflicting. */
export function extractNextActionHeader(
  headers: Readonly<Record<string, string>> | null | undefined,
): string | null {
  const st = inspectNextActionHeader(headers)
  return st.invalid ? null : st.value
}

/** K2: strict `Next-Action` equality (neither -> `true`; invalid or one-sided -> `false`; else trimmed equality). */
export function nextActionHeadersAgree(
  aHeaders: Readonly<Record<string, string>> | null | undefined,
  bHeaders: Readonly<Record<string, string>> | null | undefined,
): boolean {
  const a = inspectNextActionHeader(aHeaders)
  const b = inspectNextActionHeader(bHeaders)
  if (a.invalid || b.invalid) return false
  if (!a.present && !b.present) return true
  if (!a.present || !b.present) return false
  return a.value !== null && a.value === b.value
}

export const isFlightMediaType = (headers: HeaderBag): boolean =>
  hasMediaType(headers, 'text/x-component')

/** A Flight row string that is, as a whole wire code, a generic failure token ({@link isGenericFailureToken}); never prose. */
function isGenericErrorText(raw: unknown): boolean {
  return typeof raw === 'string' && isGenericFailureToken(wireCodeOf(raw))
}

function normalizeOriginStrict(rawOrigin: string | null | undefined): string | null {
  if (typeof rawOrigin !== 'string' || !rawOrigin.trim()) return null
  try {
    const u = new URL(rawOrigin.trim())
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
    return u.origin.toLowerCase()
  } catch {
    return null
  }
}

/** A whole-string {@link AUTH_DENIAL_CODE_KINDS} key (code slot, status, or message): never a phrase inside prose. */
const isAuthDenialCode = (raw: unknown): boolean => authDenialCodeKindOf(raw) !== null

function authPathSegment(raw: string): string {
  let s = raw
  try {
    s = decodeURIComponent(raw)
  } catch {
    s = raw // malformed escape: read the raw segment
  }
  return (s.split(';', 1)[0] ?? '').trim().toLowerCase().replace(SEGMENT_FILE_EXT_RE, '')
}

/** Auth-sink path kind: a login challenge, or any other (denial / step-up / non-challenge) auth sink. */
export type AuthSinkPathKind = 'login_challenge' | 'non_challenge'
const isChallengeSeg = (s: string): boolean =>
  AUTH_LOGIN_SEG_RE.exec(s)?.[1] !== undefined || AUTH_SUB_SEG_RE.exec(s)?.[1] !== undefined
/**
 * Positional auth-page path kind (`null` = not an auth page): a leading (locale-prefixed) login / auth route, never a
 * deep `/docs/auth/...` page. `login_challenge` only when every segment after the `auth` / `api/auth` / account prefix
 * is a challenge segment, so a denial, step-up, logout or unknown sub-route (`/login/forbidden`) never reads as one.
 */
export function authSinkPathKind(pathname: string): AuthSinkPathKind | null {
  const segs = pathname.split('/').filter(Boolean).map(authPathSegment)
  const rest = segs.length >= 2 && LOCALE_SEG_RE.test(segs[0]!) ? segs.slice(1) : segs
  const [s0, s1] = rest
  const after = (n: number): AuthSinkPathKind =>
    rest.slice(n).every(isChallengeSeg) ? 'login_challenge' : 'non_challenge'
  if (!s0) return null
  if (AUTH_LOGIN_SEG_RE.test(s0)) return after(0)
  const skip = s0 === 'auth' ? 1 : s0 === 'api' && s1 === 'auth' ? 2 : 0
  const sub = rest[skip]
  if (skip > 0) return sub === undefined || AUTH_SUB_SEG_RE.test(sub) ? after(skip) : null
  return AUTH_PREFIX_SEG_RE.test(s0) && s1 !== undefined && AUTH_LOGIN_SEG_RE.test(s1)
    ? after(1)
    : null
}

/**
 * Canonical auth-redirect target (Next `x-action-redirect` / `Location`, REST / WS 3xx `Location`): an OAuth 2.0
 * authorization request or SAML message by grammar (any origin), else a same-origin positional auth page (path or SPA
 * `#/login` fragment). Absolute URLs need `requestOrigin`; without it only path-absolute and relative references are
 * read (resolved from the root). Fail-closed.
 */
export function isAuthRedirectTarget(
  rawTarget: string | null | undefined,
  requestOrigin?: string | null,
): boolean {
  if (typeof rawTarget !== 'string') return false
  const stripped = rawTarget.trim().replace(ACTION_REDIRECT_MODE_SUFFIX_RE, '').trim()
  if (!stripped || CONTROL_CHAR_RE.test(stripped)) return false
  const expectedOrigin = normalizeOriginStrict(requestOrigin)
  if (authWireGrammarSink(stripped, `${expectedOrigin ?? RELATIVE_REF_ORIGIN}/`)) return true
  if (stripped.startsWith('//')) return false
  // One WHATWG resolution for every path-absolute / RFC 9110 relative reference (`login`, `../login`, `/x/%2e%2e/login`,
  // `#/login`): same-origin by construction, read from the root (the request path is unknown) so dot segments, `\`
  // and tabs can neither hide a login hop nor forge one (`/login/../home`). Absolute URLs stay on `requestOrigin`.
  const baseOrigin = expectedOrigin ?? RELATIVE_REF_ORIGIN
  const parsed = URL.parse(stripped, `${baseOrigin}/`)
  if (!parsed || parsed.origin.toLowerCase() !== baseOrigin) return false
  const frag = parsed.hash.slice(1).replace(/^!/, '')
  return (
    authSinkPathKind(parsed.pathname) !== null ||
    (frag.startsWith('/') && authSinkPathKind(frag.split('?', 1)[0] ?? '') !== null)
  )
}

function isFlightRootEnvelope(rowId: string, parsed: unknown): boolean {
  if (rowId !== '0') return false
  if (Array.isArray(parsed) && typeof parsed[0] === 'string' && parsed[0].startsWith('$@'))
    return true
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>
    if (typeof obj.a === 'string' && obj.a.startsWith('$@')) {
      const keys = Object.keys(obj)
      if (keys.length <= 4 && keys.every(k => k === 'a' || k === 'f' || k === 'b' || k === 's'))
        return true
    }
  }
  return false
}

function hasNonEmptyDataPayload(obj: Record<string, unknown>): boolean {
  if (obj.data === undefined || obj.data === null || obj.data === '') return false
  if (Array.isArray(obj.data)) return obj.data.length > 0
  if (typeof obj.data === 'object')
    return Object.keys(obj.data as Record<string, unknown>).length > 0
  return true
}

function parseHttpErrorStatusValue(raw: unknown): number | null {
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 400 && raw <= 599) return raw
  if (typeof raw === 'string' && NUMERIC_ERROR_STATUS_STR_RE.test(raw.trim()))
    return Number(raw.trim())
  return null
}

const httpErrorStatusKind = (raw: unknown): AuthDenialKind | null =>
  httpAuthDenialKind(parseHttpErrorStatusValue(raw))

/** The request origin a Flight stream's redirect targets are read against (`null` = relative references only). */
type FlightRequestOrigin = string | null | undefined

function classifyFlightObjectRow(
  obj: Record<string, unknown>,
  requestOrigin: FlightRequestOrigin,
): 'auth_redirect' | 'auth_denial' | 'error' | 'data' {
  // Structural bare navigation directive (`{"to":"/login"}`): never a redirect-key vocabulary, never a bare word.
  const directive = bareNavigationDirective(obj)
  if (directive !== null && isAuthRedirectTarget(directive, requestOrigin)) return 'auth_redirect'

  const explicitlySucceeded = obj.ok === true || obj.success === true
  const explicitlyFailed =
    obj.ok === false ||
    obj.success === false ||
    obj.authenticated === false ||
    obj.authorized === false
  const hasExplicitAuthFlag =
    obj.unauthorized === true || obj.unauthenticated === true || obj.forbidden === true
  const rawStatus = obj.status ?? obj.statusCode ?? obj.httpStatus
  const httpErrStatus = parseHttpErrorStatusValue(rawStatus)
  const isHttpAuthStatus = isHttpAuthDeniedStatus(httpErrStatus)
  const statusStr = typeof rawStatus === 'string' ? rawStatus.trim() : ''
  const isAuthStatusText = statusStr.length > 0 && isAuthDenialCode(statusStr)
  const isGenericStatusErr =
    (statusStr.length > 0 && GENERIC_ERROR_STATUS_VAL_RE.test(statusStr)) ||
    [obj.state, obj.result, obj.outcome].some(
      v =>
        typeof v === 'string' &&
        (GENERIC_ERROR_STATUS_VAL_RE.test(v.trim()) || isAuthDenialCode(v)),
    )

  let hasAnyError =
    explicitlyFailed ||
    hasExplicitAuthFlag ||
    httpErrStatus !== null ||
    isAuthStatusText ||
    isGenericStatusErr
  let hasExplicitAuthSignal =
    hasExplicitAuthFlag ||
    isHttpAuthStatus ||
    isAuthStatusText ||
    obj.authenticated === false ||
    obj.authorized === false ||
    [obj.state, obj.result, obj.outcome].some(v => isAuthDenialCode(v))

  for (const codeVal of [obj.code, obj.errorCode, obj.error_code]) {
    if (isAuthDenialCode(codeVal)) {
      hasAnyError = true
      hasExplicitAuthSignal = true
    } else if (typeof codeVal === 'string' && GENERIC_ERROR_STATUS_VAL_RE.test(codeVal.trim())) {
      hasAnyError = true
    }
  }

  for (const errVal of [obj.error, obj.err, obj.errorMessage, obj.error_message]) {
    if (typeof errVal === 'string' && errVal.trim().length > 0) {
      hasAnyError = true
      if (isAuthDenialCode(errVal)) hasExplicitAuthSignal = true
    } else if (errVal === true) {
      hasAnyError = true
    } else if (errVal && typeof errVal === 'object' && !Array.isArray(errVal)) {
      hasAnyError = true
      const errObj = errVal as Record<string, unknown>
      const errSt = parseHttpErrorStatusValue(errObj.status ?? errObj.statusCode)
      if (
        isHttpAuthDeniedStatus(errSt) ||
        isAuthDenialCode(errObj.code) ||
        isAuthDenialCode(errObj.message) ||
        isAuthDenialCode(errObj.error)
      ) {
        hasExplicitAuthSignal = true
      }
    }
  }

  // C20-M1: next-safe-action envelopes (HTTP 200) carry `serverError` / validation error maps in-band.
  const se = obj.serverError
  if (
    (typeof se === 'string' && se.trim().length > 0) ||
    se === true ||
    (se && typeof se === 'object')
  ) {
    hasAnyError = true
    const seMsg = se && typeof se === 'object' ? (se as Record<string, unknown>).message : se
    if (isAuthDenialCode(seMsg)) hasExplicitAuthSignal = true
  }
  for (const ve of [obj.validationErrors, obj.fieldErrors, obj.formErrors]) {
    if (
      Array.isArray(ve)
        ? ve.length > 0
        : Boolean(ve && typeof ve === 'object' && Object.keys(ve).length > 0)
    )
      hasAnyError = true
  }

  if (Array.isArray(obj.errors) && obj.errors.length > 0) {
    hasAnyError = true
    const allAuth = obj.errors.every(item => {
      if (typeof item === 'string') return isAuthDenialCode(item)
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const eo = item as Record<string, unknown>
        const eoSt = parseHttpErrorStatusValue(eo.status ?? eo.statusCode)
        return (
          isHttpAuthDeniedStatus(eoSt) || isAuthDenialCode(eo.message) || isAuthDenialCode(eo.code)
        )
      }
      return false
    })
    if (allAuth) hasExplicitAuthSignal = true
  }

  for (const msgVal of [obj.message, obj.detail, obj.reason, obj.msg]) {
    if (isAuthDenialCode(msgVal)) {
      hasAnyError = true
      hasExplicitAuthSignal = true
    } else if (!explicitlySucceeded && !hasNonEmptyDataPayload(obj) && isGenericErrorText(msgVal)) {
      hasAnyError = true
    }
  }

  // A mixed row carrying an auth-sink navigation member is ambiguous (denial or data): fail closed, never served data.
  if (!hasAnyError)
    return navigationMembers(obj).some(t => isAuthRedirectTarget(t, requestOrigin))
      ? 'error'
      : 'data'
  if (explicitlySucceeded || hasNonEmptyDataPayload(obj)) return 'error'
  return hasExplicitAuthSignal ? 'auth_denial' : 'error'
}

interface FlightScanResult {
  /** Stream cut mid length-prefixed chunk, over the byte ceiling, or cyclic / over-deep / amplified refs. */
  failClosed: boolean
  flightRowCount: number
  sawAuthRedirect: boolean
  sawRscAuthDenial: boolean
  sawUnauthenticatedDenial: boolean // some auth denial names a dead / absent session (401)
  sawRefusedOrDeadDenial: boolean // some 403 row says "Unauthorized": the reply alone names neither kind
  sawStructuredAuthErrorFrame: boolean
  sawRscError: boolean
  sawDataRow: boolean
  sawExplicitSuccessRow: boolean
  firstDataValue: unknown
}

function noteAuthDenial(res: FlightScanResult, kind: RowDenialKind | null): void {
  res.sawRscAuthDenial = true
  res.sawUnauthenticatedDenial ||= kind === 'unauthenticated'
  res.sawRefusedOrDeadDenial ||= kind === 'refused_or_dead'
}

function scanFlightErrorFrame(
  payload: string,
  res: FlightScanResult,
  requestOrigin: FlightRequestOrigin,
): void {
  if (payload === 'E') {
    res.sawRscError = true
    return
  }
  try {
    const errParsed = JSON.parse(payload.slice(1)) as unknown
    if (errParsed && typeof errParsed === 'object' && !Array.isArray(errParsed)) {
      const eo = errParsed as Record<string, unknown>
      const digest = typeof eo.digest === 'string' ? eo.digest.trim() : ''
      const fallbackStatus = FLIGHT_AUTH_FALLBACK_DIGEST_RE.exec(digest)?.[1]
      if (digest.startsWith('NEXT_REDIRECT;')) {
        const target = digest.split(';')[2] ?? ''
        if (isAuthRedirectTarget(target, requestOrigin)) res.sawAuthRedirect = true
        else res.sawRscError = true
      } else if (fallbackStatus !== undefined) {
        noteAuthDenial(res, httpAuthDenialKind(Number(fallbackStatus)))
        res.sawStructuredAuthErrorFrame = true
      } else if (FLIGHT_NOT_FOUND_DIGEST_RE.test(digest)) {
        res.sawRscError = true
      } else if (isAuthDenialCode(eo.message)) {
        // A message names no HTTP status: it never unlocks an HTTP 500 denial (only a fallback digest does).
        noteAuthDenial(res, authDenialCodeKindOf(eo.message))
      } else {
        res.sawRscError = true
      }
    } else {
      res.sawRscError = true
    }
  } catch {
    res.sawRscError = true
  }
}

function classifyFlightJsonRow(
  rowId: string,
  parsed: unknown,
  res: FlightScanResult,
  requestOrigin: FlightRequestOrigin,
): void {
  if (isFlightRootEnvelope(rowId, parsed)) return
  const isObj = Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed))
  const rowCls =
    typeof parsed === 'string'
      ? isAuthDenialCode(parsed)
        ? 'auth_denial'
        : isGenericErrorText(parsed)
          ? 'error'
          : 'data'
      : isObj
        ? classifyFlightObjectRow(parsed as Record<string, unknown>, requestOrigin)
        : 'data'
  const obj = parsed as Record<string, unknown>
  // An explicit-success row vetoes a sibling denial even when it classifies `error` (e.g. a mixed auth-link row).
  if (isObj && (obj.ok === true || obj.success === true)) res.sawExplicitSuccessRow = true
  if (rowCls === 'auth_redirect') res.sawAuthRedirect = true
  else if (rowCls === 'auth_denial')
    noteAuthDenial(
      res,
      isObj ? rowDenialKind(obj, httpErrorStatusKind) : authDenialCodeKindOf(parsed),
    )
  else if (rowCls === 'error') res.sawRscError = true
  else {
    res.sawDataRow = true
    if (res.firstDataValue === undefined) res.firstDataValue = parsed
  }
}

function scanFlightBody(
  rawBody: string | null | undefined,
  requestOrigin: FlightRequestOrigin,
  strict = false,
): FlightScanResult {
  const res: FlightScanResult = {
    failClosed: false,
    flightRowCount: 0,
    sawAuthRedirect: false,
    sawRscAuthDenial: false,
    sawUnauthenticatedDenial: false,
    sawRefusedOrDeadDenial: false,
    sawStructuredAuthErrorFrame: false,
    sawRscError: false,
    sawDataRow: false,
    sawExplicitSuccessRow: false,
    firstDataValue: undefined,
  }
  if (typeof rawBody !== 'string' || rawBody.trim().length === 0) return res
  const { rows, truncated } = readFlightRows(rawBody) // over-cap -> truncated: a clipped prefix is never the whole stream
  res.failClosed = truncated
  const values = new Map<string, unknown>()
  let dup = false

  for (const { id: rowId, payload, text } of rows) {
    res.flightRowCount += 1
    if (text !== undefined) {
      dup = values.has(rowId) || dup
      values.set(rowId, text)
      res.sawDataRow = true // `T` chunk: a string value row
    }
    if (!payload || text !== undefined) continue

    // Debug / hint / module / console / timing / binary rows never carry the action result (NF-08/09/10).
    if (
      payload.startsWith('I[') ||
      payload.startsWith('HL[') ||
      payload.startsWith('HS[') ||
      payload.startsWith('HI[') ||
      payload.startsWith('H[') ||
      payload.startsWith('D{') ||
      payload.startsWith('W{') ||
      payload.startsWith('T') ||
      payload.startsWith(':N')
    ) {
      continue
    }

    if (payload === 'E' || payload.startsWith('E{')) {
      scanFlightErrorFrame(payload, res, requestOrigin)
      continue
    }

    const firstCh = payload[0]
    if (
      firstCh === '{' ||
      firstCh === '[' ||
      firstCh === '"' ||
      firstCh === '-' ||
      (firstCh! >= '0' && firstCh! <= '9') ||
      payload === 'true' ||
      payload === 'false' ||
      payload === 'null'
    ) {
      try {
        const parsed = JSON.parse(payload) as unknown
        dup = values.has(rowId) || dup
        values.set(rowId, parsed)
        classifyFlightJsonRow(rowId, parsed, res, requestOrigin)
      } catch {
        // Unparseable auxiliary framing line.
      }
    }
  }
  // Result = the envelope-named row (else first data row); duplicate value-row ids are ambiguous.
  const env = values.get('0'),
    ref = isFlightRootEnvelope('0', env)
      ? String(Array.isArray(env) ? env[0] : (env as { a: string }).a)
      : ''
  if (dup) res.firstDataValue = undefined
  else if (ref) res.firstDataValue = values.get(ref.slice(2).toLowerCase())
  if (res.firstDataValue !== undefined) {
    const st = resolveFlightRefs(res.firstDataValue, values, strict)
    if (st.bad) Object.assign(res, { failClosed: true, firstDataValue: undefined })
    else res.firstDataValue = st.dangling ? undefined : st.value
  }
  return res
}

/**
 * Clean Flight stream (`0:{"a":"$@1",..}\n1:{..}`) -> the envelope-named (else first) data row, refs resolved; `undefined` for
 * non-Flight `contentType`, duplicate row ids, or a truncated / error / denial / redirect stream. Raw bytes never rewritten.
 */
export function decodeNextFlightPayload(
  rawBody: string,
  contentType?: string,
  requestOrigin?: string | null,
  strict = false,
): unknown {
  if (contentType !== undefined && !isFlightMediaType({ 'content-type': contentType }))
    return undefined
  const scan = scanFlightBody(rawBody, requestOrigin, strict)
  return scan.failClosed || scan.sawAuthRedirect || scan.sawRscAuthDenial || scan.sawRscError
    ? undefined
    : scan.firstDataValue
}

/** {@link decodeNextFlightPayload} gated on a `text/x-component` response. */
export function extractNextActionFlightData(
  headers: Readonly<Record<string, string>> | null | undefined,
  body: string | null | undefined,
  requestOrigin?: string | null,
): unknown {
  return isFlightMediaType(headers)
    ? decodeNextFlightPayload(body ?? '', undefined, requestOrigin)
    : undefined
}

/** Canonical `requestJson` serialization (sorted keys; null on depth/size overflow). */
function canonicalizeNextActionJson(
  node: unknown,
  depth = 0,
  state: { count: number } = { count: 0 },
): string | null {
  if (node === undefined) return ''
  if (node === null || typeof node !== 'object') return JSON.stringify(node)
  if (depth > MAX_CANON_JSON_DEPTH || state.count >= MAX_CANON_JSON_TOKENS) return null
  if (Array.isArray(node)) {
    if (node.length > MAX_CANON_JSON_TOKENS) return null
    const items: string[] = []
    for (const x of node) {
      state.count += 1
      const c = canonicalizeNextActionJson(x, depth + 1, state)
      if (c === null) return null
      items.push(c)
    }
    return `[${items.join(',')}]`
  }
  const keys = Object.keys(node as Record<string, unknown>).sort()
  if (keys.length > MAX_CANON_JSON_TOKENS) return null
  const pairs: string[] = []
  for (const k of keys) {
    state.count += 1
    const v = (node as Record<string, unknown>)[k]
    if (v === undefined) continue
    const c = canonicalizeNextActionJson(v, depth + 1, state)
    if (c === null) return null
    pairs.push(`${JSON.stringify(k)}:${c}`)
  }
  return `{${pairs.join(',')}}`
}

/** Control body unparseable, or non-array vs a Flight-array probe: a decode-error 500 never spoofs a clean denial. */
function hasMalformedNextActionRequestBody(
  ctrlRequestJson: unknown,
  ctrlRequestBody: string | null | undefined,
  termRequestJson?: unknown,
  termRequestBody?: string | null,
): boolean {
  const parseIfJsonLike = (
    raw: string | null | undefined,
  ): { valid: boolean; parsed?: unknown } => {
    if (typeof raw !== 'string' || raw.trim().length === 0) return { valid: true }
    if (raw.length > MAX_REQ_BODY_CHARS) return { valid: false }
    const trimmed = raw.trim()
    if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
      try {
        return { valid: true, parsed: JSON.parse(trimmed) }
      } catch {
        return { valid: false }
      }
    }
    return { valid: true }
  }
  const ctrlParsed = parseIfJsonLike(ctrlRequestBody)
  if (!ctrlParsed.valid) return true
  const termParsed = parseIfJsonLike(termRequestBody)
  const termVal = termRequestJson !== undefined ? termRequestJson : termParsed.parsed
  const ctrlVal = ctrlRequestJson !== undefined ? ctrlRequestJson : ctrlParsed.parsed
  if (Array.isArray(termVal) && ctrlVal !== undefined && !Array.isArray(ctrlVal)) return true
  return false
}

/** Strict canonical control-vs-terminal Server Action body equality; malformed / overflow / divergent -> `false`. */
export function nextActionRequestBodiesAgree(
  ctrlRequestJson: unknown,
  ctrlRequestBody: string | null | undefined,
  termRequestJson: unknown,
  termRequestBody: string | null | undefined,
): boolean {
  if (
    hasMalformedNextActionRequestBody(
      ctrlRequestJson,
      ctrlRequestBody,
      termRequestJson,
      termRequestBody,
    )
  ) {
    return false
  }
  const cJson = canonicalizeNextActionJson(ctrlRequestJson)
  const tJson = canonicalizeNextActionJson(termRequestJson)
  if (cJson === null || tJson === null || cJson !== tJson) return false
  return (ctrlRequestBody ?? '') === (termRequestBody ?? '')
}

function comparableRequestHeadersMap(
  headers: Readonly<Record<string, string>> | null | undefined,
): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!lk || isVolatileTransportHeader(lk) || isContentNegotiationHeader(lk)) continue
    const val = lk === 'host' ? v.trim().toLowerCase() : v.trim()
    out.set(lk, out.has(lk) ? `${out.get(lk)}\0${val}` : val)
  }
  return out
}

/** Real control-vs-terminal wire differential (path or non-hop-by-hop header); identical requests never confirm. */
export function hasNextActionRequestDifferential(
  ctrlRawPath: string | null | undefined,
  ctrlHeaders: Readonly<Record<string, string>> | null | undefined,
  termRawPath: string | null | undefined,
  termHeaders: Readonly<Record<string, string>> | null | undefined,
): boolean {
  const cp = (ctrlRawPath ?? '').split('#', 1)[0] ?? ''
  const tp = (termRawPath ?? '').split('#', 1)[0] ?? ''
  if (cp !== tp) return true
  const ch = comparableRequestHeadersMap(ctrlHeaders)
  const th = comparableRequestHeadersMap(termHeaders)
  if (ch.size !== th.size) return true
  for (const [k, v] of ch.entries()) {
    if (th.get(k) !== v) return true
  }
  return false
}

/**
 * {@link classifyNextActionResponse} plus, for its two denial classes only, the denial kind the label cannot name: an
 * `auth_redirect` and any dead-session (401) Flight signal are `unauthenticated`, a 403 row that only says
 * "Unauthorized" is `refused_or_dead`, every other denial is `forbidden`.
 */
export function readNextActionResponse(input: NextActionResponseInput): {
  readonly cls: NextActionResponseClass
  readonly denialKind: RowDenialKind | null
} {
  const flightCt = isFlightMediaType(input.headers)
  const scan = flightCt ? scanFlightBody(input.body, input.requestOrigin) : null
  const cls = classifyScannedResponse(input, scan)
  if (cls === 'auth_redirect') return { cls, denialKind: 'unauthenticated' }
  if (cls !== 'rsc_auth_denial') return { cls, denialKind: null }
  const dead =
    scan?.sawUnauthenticatedDenial === true ||
    httpAuthDenialKind(input.status ?? null) === 'unauthenticated'
  if (dead) return { cls, denialKind: 'unauthenticated' }
  return { cls, denialKind: scan?.sawRefusedOrDeadDenial ? 'refused_or_dead' : 'forbidden' }
}

/** Strict, fail-closed Next.js Server Action response classifier. */
export const classifyNextActionResponse = (
  input: NextActionResponseInput,
): NextActionResponseClass => readNextActionResponse(input).cls

/** `scan` is the response's one Flight body scan (`null` off a `text/x-component` response). */
function classifyScannedResponse(
  input: NextActionResponseInput,
  scan: FlightScanResult | null,
): NextActionResponseClass {
  const status = typeof input.status === 'number' ? input.status : null
  const reqAction = extractNextActionHeader(input.requestHeaders)
  const hasReqAction = reqAction !== null
  const actionRedirect = headerCI(input.headers, 'x-action-redirect')
  const hasActionRedirect = actionRedirect.length > 0
  const hasActionNotFound = headerCI(input.headers, 'x-nextjs-action-not-found').length > 0

  if (!hasReqAction && scan === null && !hasActionRedirect && !hasActionNotFound) {
    return 'not_next_action'
  }
  if (hasActionNotFound) return 'rsc_error'

  if (hasActionRedirect) {
    if (
      status !== null &&
      REDIRECT_ELIGIBLE_STATUSES.has(status) &&
      isAuthRedirectTarget(actionRedirect, input.requestOrigin)
    ) {
      return 'auth_redirect'
    }
    return 'rsc_error'
  }

  if (scan !== null) {
    // Truncated / malformed: never a denial (FP-unsafe for controls) nor success.
    if (scan.failClosed) return 'rsc_error'
    if (scan.sawAuthRedirect) {
      return status !== null && REDIRECT_ELIGIBLE_STATUSES.has(status)
        ? 'auth_redirect'
        : 'rsc_error'
    }
    if (scan.sawRscAuthDenial) {
      if (scan.sawExplicitSuccessRow) return 'rsc_error'
      if (status !== null && AUTH_DENIAL_ELIGIBLE_STATUSES.has(status)) return 'rsc_auth_denial'
      if (status === 500 && hasReqAction && scan.sawStructuredAuthErrorFrame)
        return 'rsc_auth_denial'
      return 'rsc_error'
    }
    if (scan.sawRscError) return 'rsc_error'
    if (status !== null && status >= 200 && status < 300) {
      return scan.flightRowCount > 0 && scan.sawDataRow ? 'success' : 'rsc_error'
    }
    return 'rsc_error'
  }

  // NF-04: a no-JS Server Action POST answered by a 3xx `Location` to a same-origin auth page is an auth redirect.
  if (hasReqAction && status !== null && status >= 300 && status < 400) {
    const location = headerCI(input.headers, 'location')
    return REDIRECT_ELIGIBLE_STATUSES.has(status) &&
      isAuthRedirectTarget(location, input.requestOrigin)
      ? 'auth_redirect'
      : 'rsc_error'
  }
  if (hasReqAction && status !== null && status >= 500) return 'rsc_error'
  return 'not_next_action'
}
