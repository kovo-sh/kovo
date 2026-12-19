/**
 * V10-P1 REST codec (fallback transport) + the shared, pure classification primitives every other
 * protocol codec builds on: case-insensitive header reads, bounded JSON parsing, error-code / error-text
 * semantic mapping, substantive-data detection, and worst-outcome batch aggregation.
 *
 * Defensive QA framing: a decoded outcome is an investigator-facing triage label for a control vs.
 * variant differential, never a verdict. Fail-closed: a 2xx denial-shaped JSON envelope is `denied`
 * (or `invalid` / `not_found` / `error`), never `ok`. Pure, synchronous, zero I/O, zero dependencies,
 * static regex literals only (WS-20).
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import {
  AUTH_DENIAL_CODE_KINDS,
  type AuthDenialKind,
  classifyNextActionResponse,
  decodeNextFlightPayload,
  httpAuthDenialKind,
  isFlightMediaType,
  isAuthRedirectTarget,
  isHttpAuthDeniedStatus,
  RELATIVE_REF_ORIGIN,
} from '../../core/http/next-flight.ts'
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  ProtocolRequestView,
  ProtocolResponseView,
  SemanticOutcome,
} from '../operation-types.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  decodeEnvelopeOutcome,
  ENVELOPE_SLOT_FOLD,
  type EnvelopeClassifiers,
  type EnvelopeHit,
  envelopeHitOf,
  type EnvelopeOutcome,
  type EnvelopeOutcomeBasis,
  type EnvelopeOutcomeSource,
  envelopeFailureOf,
} from './rest-envelope.ts'

// kovo-cap: physical:JSON_PARSE_DOS_GUARD (per-body parse ceiling; oversized JSON fails closed, never truncated)
/** Body chars parsed as JSON / multipart per wire body (registered in `run-safety-budgets-transport.ts`). */
export const MAX_JSON_PARSE_CHARS = 262_144
const MAX_ARG_SLOTS = 64
const MAX_SUBSTANTIVE_DEPTH = 8
const MAX_ERROR_JSON_DEPTH = 4

export const DENIAL_CODES: ReadonlySet<string> = new Set(Object.keys(AUTH_DENIAL_CODE_KINDS))
const NOT_FOUND_CODES: ReadonlySet<string> = new Set([
  'NOT_FOUND',
  'RESOURCE_NOT_FOUND',
  'NOTFOUND',
])
const INVALID_CODES: ReadonlySet<string> = new Set([
  'BAD_USER_INPUT',
  'GRAPHQL_VALIDATION_FAILED',
  'GRAPHQL_PARSE_FAILED',
  'BAD_REQUEST',
  'PARSE_ERROR',
  'VALIDATION_ERROR',
  'VALIDATION_FAILED',
  'INVALID_ARGUMENT',
  'INVALID_INPUT',
  'UNPROCESSABLE_CONTENT',
  'UNPROCESSABLE_ENTITY',
  'PERSISTED_QUERY_NOT_FOUND',
])
const DENIAL_TEXT_RE =
  /\b(?:unauthori[sz]ed|forbidden|unauthenticated|not\s+(?:authori[sz]ed|authenticated|allowed|permitted)|access\s+denied|permission\s+denied|insufficient\s+(?:permissions?|privileges?|scopes?)|(?:authentication|login|sign[\s-]?in)\s+required|must\s+be\s+(?:logged|signed)\s+in|session\s+(?:expired|invalid))\b/i
/**
 * Generic (non-auth) failure token, whole or as the trailing `._:-` segment (`error`, `subscribe_failed`, `req:denied`):
 * the one failure-word grammar the REST envelope `status` and WS frame `type` share; auth denials read the code table.
 */
export const GENERIC_FAILURE_TOKEN_RE =
  /(?:^|[._:-])(?:error|err|fail(?:ed|ure)?|denied|reject(?:ed)?)$/i
const isGenericFailureToken = (s: string): boolean => GENERIC_FAILURE_TOKEN_RE.test(s)
const NOT_FOUND_TEXT_RE =
  /\b(?:not\s+found|does\s+not\s+exist|no\s+such\s+(?:record|resource|user|item))\b/i
const INVALID_TEXT_RE =
  /\b(?:validation|invalid\s+(?:input|argument|request|params?|payload)|bad\s+request|required\s+field|malformed|cannot\s+parse|syntax\s+error)\b/i
export { hasMediaType, headerCI }

/** Bounded JSON parse (scalars too): `undefined` for blank, oversized, or malformed text (never throws). */
export function parseJsonLoose(text: string | undefined): unknown {
  if (typeof text !== 'string') return undefined
  const t = text.trim()
  if (t.length === 0 || t.length > MAX_JSON_PARSE_CHARS) return undefined
  try {
    return JSON.parse(t) as unknown
  } catch {
    return undefined
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** True for a JSON-looking body text too large for {@link parseJsonLoose} (callers fail closed instead of degrading). */
export function isOversizedJsonText(text: string | undefined): boolean {
  if (typeof text !== 'string' || text.length <= MAX_JSON_PARSE_CHARS) return false
  const t = text.trim()
  return t.length > MAX_JSON_PARSE_CHARS && (t.startsWith('{') || t.startsWith('['))
}

/** Own-data-property write: a `__proto__` / `constructor` key never mutates the target's prototype. */
export function setArg(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  })
}

export function assignArgs(
  target: Record<string, unknown>,
  src: Readonly<Record<string, unknown>>,
): void {
  for (const [k, v] of Object.entries(src)) setArg(target, k, v)
}

function substantiveAt(value: unknown, depth: number): boolean {
  if (value === null || value === undefined) return false
  if (typeof value === 'string') return value.trim().length > 0
  // A bare top-level `false` / `0` body is no payload; nested scalars are real field values.
  if (typeof value !== 'object') return depth > 0 || (value !== false && value !== 0)
  const vals = Array.isArray(value) ? value : Object.values(value)
  if (depth >= MAX_SUBSTANTIVE_DEPTH) return vals.length > 0
  return vals.some(v => substantiveAt(v, depth + 1))
}

/** True when `value` carries real payload, recursively (`{ users: { edges: [], pageInfo: {} } }` is empty; depth-bounded). */
export function isSubstantive(value: unknown): boolean {
  return substantiveAt(value, 0)
}

/** Map an HTTP status alone onto a semantic outcome (2xx/3xx -> `ok`). */
export function outcomeFromHttpStatus(status: number): SemanticOutcome {
  if (isHttpAuthDeniedStatus(status)) return 'denied'
  if (status === 404 || status === 410) return 'not_found'
  if (status === 400 || status === 422) return 'invalid'
  if (status >= 400 || status < 100) return 'error'
  return 'ok'
}

/** Map a structured error code (string like `FORBIDDEN`, or numeric 401/403/404/400/422) onto an outcome; `null` if unknown. */
export function classifyErrorCode(code: unknown): SemanticOutcome | null {
  if (typeof code === 'number' && Number.isFinite(code)) {
    if (isHttpAuthDeniedStatus(code)) return 'denied'
    if (code === 404 || code === 410) return 'not_found'
    if (code === 400 || code === 422) return 'invalid'
    return null
  }
  if (typeof code !== 'string') return null
  const norm = normalizeErrorCode(code)
  if (DENIAL_CODES.has(norm)) return 'denied'
  if (NOT_FOUND_CODES.has(norm)) return 'not_found'
  if (INVALID_CODES.has(norm)) return 'invalid'
  return null
}

/** Canonical code spelling: camelCase split, upper-cased, whitespace / `.` / `-` runs read as `_`. */
function normalizeErrorCode(code: string): string {
  return code
    .trim()
    .replace(/([a-z\d])([A-Z])/g, '$1_$2')
    .toUpperCase()
    .replace(/[\s.-]+/g, '_')
}

/** Codec denial reasons carrying an HTTP status (`http_401`, `status_403`, `code_401`). */
const STATUS_DENIAL_REASON_RE = /^(?:http|status|code)_(\d{3})$/
const AUTH_REDIRECT_DENIAL_REASON = 'auth_redirect'
/** RSC digest / login-row denial label: 401 vs. 403 is not recoverable from it (read `forbidden`, as before C51). */
const RSC_AUTH_DENIAL_REASON = 'rsc_auth_denial'
/** Message-phrased denial reason; `message:<AUTH_DENIAL_CODE_KINDS key>` when its words spell a table key. */
const MESSAGE_REASON = 'message'
const MESSAGE_CODE_REASON_PREFIX = 'message:'
const CODE_SEGMENT_SPLIT_RE = /[^A-Z0-9]+/
/** Widest {@link AUTH_DENIAL_CODE_KINDS} key in `_` segments (derived from the table, not a tuned cap). */
const DENIAL_CODE_SEGMENT_SPAN = Math.max(
  ...Object.keys(AUTH_DENIAL_CODE_KINDS).map(k => k.split('_').length),
)
const segmentsOfKind = (kind: AuthDenialKind): string[] =>
  Object.keys(AUTH_DENIAL_CODE_KINDS).flatMap(k =>
    AUTH_DENIAL_CODE_KINDS[k] === kind ? k.split('_') : [],
  )
/**
 * Segments spelled only by `unauthenticated` keys (`LOGIN`, `SESSION`, `EXPIRED`, `AUTHENTICATED`, ...), derived from
 * the table: a compound reason carrying one (`LOGIN_FORBIDDEN`) never reads as an authorization refusal (fail closed).
 */
const UNAUTH_ONLY_SEGMENTS: ReadonlySet<string> = new Set(
  segmentsOfKind('unauthenticated').filter(s => !segmentsOfKind('forbidden').includes(s)),
)

/** First {@link AUTH_DENIAL_CODE_KINDS} key spelled by whole, adjacent segments; an `unauthenticated` key wins. */
function denialKeyOfSegments(segs: readonly string[]): string | null {
  let forbidden: string | null = null
  for (let i = 0; i < segs.length; i += 1)
    for (let n = 1; n <= DENIAL_CODE_SEGMENT_SPAN && i + n <= segs.length; n += 1) {
      const key = segs.slice(i, i + n).join('_')
      const kind = Object.hasOwn(AUTH_DENIAL_CODE_KINDS, key) ? AUTH_DENIAL_CODE_KINDS[key] : null
      if (kind === 'unauthenticated') return key
      if (kind === 'forbidden') forbidden ??= key
    }
  return forbidden
}

const codeSegments = (code: string): string[] =>
  code.split(CODE_SEGMENT_SPLIT_RE).filter(s => s.length > 0)

/**
 * The {@link AUTH_DENIAL_CODE_KINDS} key whose segments a code or message spells as whole, adjacent words (camelCase-split
 * or raw, so a split never hides a whole raw token): `"Session expired"` -> `SESSION_EXPIRED`, WS frame type
 * `error:unauthorized` -> `UNAUTHORIZED`; an `unauthenticated` key wins over a `forbidden` one; `null` when none.
 * Callers pass bounded text (a sliced message, a length-checked frame type).
 */
export function denialCodeOfSegments(text: string): string | null {
  const keys = [normalizeErrorCode(text), text.toUpperCase()].map(t =>
    denialKeyOfSegments(codeSegments(t)),
  )
  return (
    keys.find(k => k !== null && AUTH_DENIAL_CODE_KINDS[k] === 'unauthenticated') ??
    keys.find(k => k !== null) ??
    null
  )
}

/** Widest not-found / invalid code in `_` segments (derived from the tables). */
const OUTCOME_CODE_SEGMENT_SPAN = Math.max(
  ...[...NOT_FOUND_CODES, ...INVALID_CODES].map(k => k.split('_').length),
)

/**
 * Outcome of a code a frame type spells as whole, adjacent segments: an auth-denial key reads `denied`, else a
 * not-found / invalid table code (`item:not_found`, `bad_request_error`); `null` when none (no prose rewrite).
 */
export function codeOutcomeOfSegments(text: string): SemanticOutcome | null {
  if (denialCodeOfSegments(text) !== null) return 'denied'
  const outcomes = [normalizeErrorCode(text), text.toUpperCase()].flatMap(t => {
    const segs = codeSegments(t)
    return segs.flatMap((_, i) =>
      Array.from({ length: Math.min(OUTCOME_CODE_SEGMENT_SPAN, segs.length - i) }, (_, n) =>
        classifyErrorCode(segs.slice(i, i + n + 1).join('_')),
      ),
    )
  })
  const hits = outcomes.filter((o): o is SemanticOutcome => o !== null)
  return hits.length > 0 ? worstOutcome(hits) : null
}

/**
 * True when whole, adjacent segments of a code (`TRPC_UNAUTHORIZED`, a WS frame type `ERROR:UNAUTHORIZED` /
 * `SESSION_EXPIRED_ERROR`) spell an `unauthenticated` table key, carry an unauthenticated-only key segment, or carry a
 * 401 status segment: `unauthenticated` wins (a dead-session reply never reads as an authorization refusal control).
 */
function spellsUnauthenticated(code: string): boolean {
  const segs = codeSegments(code)
  if (
    segs.some(
      s => UNAUTH_ONLY_SEGMENTS.has(s) || httpAuthDenialKind(Number(s)) === 'unauthenticated',
    )
  )
    return true
  const key = denialKeyOfSegments(segs)
  return key !== null && AUTH_DENIAL_CODE_KINDS[key] === 'unauthenticated'
}

/**
 * Structured kind of a codec `denialReason`, read off the reason grammar the codecs mint: an auth-redirect is
 * `unauthenticated`; a status reason partitions on its HTTP status; an error code (tRPC-named, or a WS frame `type`
 * carried verbatim) is `unauthenticated` when its segments spell an unauthenticated key (camelCase-split or raw, so a
 * split never hides a whole raw token). The ambiguous RSC digest label, `message`, envelope labels, and unknown codes
 * are `forbidden`.
 */
export function denialKindOfReason(reason: string | null | undefined): AuthDenialKind {
  if (typeof reason !== 'string') return 'forbidden'
  if (reason === AUTH_REDIRECT_DENIAL_REASON) return 'unauthenticated'
  if (reason === RSC_AUTH_DENIAL_REASON) return 'forbidden'
  const status = STATUS_DENIAL_REASON_RE.exec(reason)
  if (status) return httpAuthDenialKind(Number(status[1])) ?? 'forbidden'
  return [normalizeErrorCode(reason), reason.toUpperCase()].some(spellsUnauthenticated)
    ? 'unauthenticated'
    : 'forbidden'
}

/** Map an error message onto an outcome by explicit denial / not-found / validation phrasing; `null` if unknown. */
export function classifyErrorText(text: unknown): SemanticOutcome | null {
  if (typeof text !== 'string' || text.length === 0) return null
  const t = text.slice(0, 512)
  if (DENIAL_TEXT_RE.test(t)) return 'denied'
  if (NOT_FOUND_TEXT_RE.test(t)) return 'not_found'
  if (INVALID_TEXT_RE.test(t)) return 'invalid'
  return null
}

/** C70-W1A: outcome basis ({@link EnvelopeOutcomeBasis}): a structured code / status slot or message phrasing. */
type ErrorHit = { outcome: SemanticOutcome; reason: string; basis: EnvelopeOutcomeBasis }

/** Message-phrased hit: a denial whose words spell a table key carries `message:<KEY>` (structural 401 vs. 403 kind). */
function messageHit(text: unknown): ErrorHit | null {
  const outcome = classifyErrorText(text)
  if (outcome === null || typeof text !== 'string') return null
  const key = outcome === 'denied' ? denialCodeOfSegments(text.slice(0, 512)) : null
  const reason = key !== null ? `${MESSAGE_CODE_REASON_PREFIX}${key}` : MESSAGE_REASON
  return { outcome, reason, basis: 'text' }
}

/** True for a message-phrased reason (`message` / `message:<KEY>`), never a structured code or status reason. */
export function isMessageReason(reason: string): boolean {
  return reason === MESSAGE_REASON || reason.startsWith(MESSAGE_CODE_REASON_PREFIX)
}

const OUTCOME_PRIORITY: readonly SemanticOutcome[] = ['denied', 'not_found', 'invalid', 'error']

/** Fail-closed batch aggregation: the worst sub-outcome wins (`denied` > `not_found` > `invalid` > `error` > `ok`). */
export function worstOutcome(outcomes: readonly SemanticOutcome[]): SemanticOutcome {
  if (outcomes.length === 0) return 'error'
  for (const o of OUTCOME_PRIORITY) if (outcomes.includes(o)) return o
  return 'ok'
}

/** Short human-readable value type for an argument slot. */
export function valueTypeOf(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  return typeof value
}

/** Top-level record keys as typed argument slots (bounded). */
export function slotsFromRecord(
  rec: Readonly<Record<string, unknown>>,
  location: ArgSlot['location'],
  prefix = '',
): ArgSlot[] {
  return Object.entries(rec)
    .slice(0, MAX_ARG_SLOTS)
    .map(([name, v]) => ({ name: `${prefix}${name}`, location, valueType: valueTypeOf(v) }))
}

/**
 * Classify one structured error object (`{ code, message, extensions: { code }, data: { code, httpStatus } }`):
 * structured codes win over status hints, which win over message phrasing; `null` when nothing is recognized.
 */
export function classifyErrorObject(input: unknown): ErrorHit | null {
  if (typeof input === 'string') return messageHit(input)
  let err = input
  // tRPC-style `{ json: ... }` wrappers unwrap at most MAX_ERROR_JSON_DEPTH levels (never a stack-overflow RangeError).
  for (let d = 0; isRecord(err) && isRecord(err.json); d += 1) {
    if (d >= MAX_ERROR_JSON_DEPTH) return null
    err = err.json
  }
  if (!isRecord(err)) return null
  const ext = isRecord(err.extensions) ? err.extensions : undefined
  const data = isRecord(err.data) ? err.data : undefined
  for (const code of [ext?.code, ext?.classification, data?.code, err.code, err.type, err.error]) {
    const o = classifyErrorCode(code)
    if (o)
      return {
        outcome: o,
        reason: typeof code === 'string' ? normalizeErrorCode(code) : `code_${String(code)}`,
        basis: 'code',
      }
  }
  for (const st of [
    data?.httpStatus,
    ext?.status,
    isRecord(ext?.http) ? (ext!.http as Record<string, unknown>).status : undefined,
    err.status,
    err.statusCode,
  ]) {
    const o = classifyErrorCode(typeof st === 'string' && /^\d{3}$/.test(st) ? Number(st) : st)
    if (o) return { outcome: o, reason: `status_${String(st)}`, basis: 'code' }
  }
  return (
    messageHit(err.message) ??
    messageHit(err.error) ??
    messageHit(err.detail) ??
    messageHit(err.reason)
  )
}

/** One RFC 2046 body part: raw framing (byte-exact re-encode) plus its RFC 7578 `Content-Disposition` / `Content-Type`. */
export interface MultipartPart {
  readonly rawHeaders: string
  readonly headerSeparator: string
  readonly rawBody: string
  /** `null` when the part declares no `name` (never a form field). */
  readonly name: string | null
  readonly filename?: string
  readonly partContentType?: string
}

/** Decoded `multipart/*` envelope; `boundarySource` is wire provenance (`body` = inferred from a header-less capture). */
export interface MultipartEnvelope {
  readonly boundary: string
  readonly boundarySource: 'header' | 'body'
  readonly eol: '\r\n' | '\n'
  readonly preamble: string
  readonly epilogue: string
  readonly parts: readonly MultipartPart[]
}

/** Declared `boundary=` parameter, else the first `--<token>` line of a header-less body. */
export function multipartBoundaryOf(
  contentType: string | undefined,
  body: string | undefined,
): string | null {
  return resolveBoundary(contentType, body)?.boundary ?? null
}

/**
 * RFC 2045 `;` parameters after a header's first value (keys lower-cased, quoted-string aware). `null` when ambiguous across
 * server parsers: an unterminated quote, junk after a quoted value, whitespace / `"` in a token, or a repeated key.
 */
function headerParams(v: string): Map<string, string> | null {
  const out = new Map<string, string>()
  for (let i = v.indexOf(';'); i >= 0 && i < v.length;) {
    let j = i + 1,
      val = ''
    while (j < v.length && v[j] !== '=' && v[j] !== ';') j += 1
    const key = v
      .slice(i + 1, j)
      .trim()
      .toLowerCase()
    if (v[j] === '=') {
      j += 1
      while (v[j] === ' ' || v[j] === '\t') j += 1
      if (v[j] === '"') {
        for (j += 1; v[j] !== '"'; j += 1) {
          if (v[j] === '\\') j += 1
          if (j >= v.length) return null
          val += v[j]
        }
        j += 1
        while (v[j] === ' ' || v[j] === '\t') j += 1
        if (j < v.length && v[j] !== ';') return null
      } else {
        const end = v.indexOf(';', j) < 0 ? v.length : v.indexOf(';', j)
        val = v.slice(j, end).trim()
        if ([' ', '\t', '"'].some(c => val.includes(c))) return null
        j = end
      }
    }
    if (key && out.has(key)) return null
    if (key) out.set(key, val)
    i = j
  }
  return out
}

function resolveBoundary(
  contentType: string | undefined,
  body: string | undefined,
): Pick<MultipartEnvelope, 'boundary' | 'boundarySource'> | null {
  const declared = headerParams(contentType ?? '')?.get('boundary')
  if (declared && declared.length <= 200) return { boundary: declared, boundarySource: 'header' }
  const dash = body ? body.indexOf('--') : -1,
    nl = dash >= 0 ? body!.indexOf('\n', dash) : -1
  const line =
    nl > dash + 2
      ? body!
          .slice(dash + 2, nl)
          .replace(/\r$/, '')
          .trimEnd()
      : ''
  return line && !line.endsWith('--') ? { boundary: line, boundarySource: 'body' } : null
}

/** After a boundary marker: `'close'` (`--`), the part start past RFC 2046 LWSP + EOL, or `-1` (not a delimiter). */
function delimiterTail(raw: string, pos: number, eol: string): number | 'close' {
  if (raw.startsWith('--', pos)) return 'close'
  let p = pos
  while (raw[p] === ' ' || raw[p] === '\t') p += 1
  return raw.startsWith(eol, p) ? p + eol.length : raw.startsWith('\n', p) ? p + 1 : -1
}

function decodePart(chunk: string, eol: string): MultipartPart | null {
  const crlf = chunk.indexOf('\r\n\r\n'),
    lf = chunk.indexOf('\n\n')
  const useLf = lf >= 0 && (crlf < 0 || (eol === '\n' && lf < crlf))
  const at = useLf ? lf : crlf,
    headerSeparator = useLf ? '\n\n' : '\r\n\r\n'
  if (at < 0) return null
  const rawHeaders = chunk.slice(0, at)
  let cd: Map<string, string> | null | undefined, partContentType: string | undefined
  for (const line of rawHeaders.split(/\r?\n/)) {
    const colon = line.indexOf(':'),
      h = line.slice(0, Math.max(colon, 0)).trim().toLowerCase(),
      v = line.slice(colon + 1).trim()
    if (h === 'content-type') partContentType = v
    if (h !== 'content-disposition') continue
    // A repeated disposition (parsers disagree on first- vs last-wins) or an unparseable one makes the part ambiguous.
    if (cd !== undefined || (cd = headerParams(v)) === null) return null
  }
  // RFC 5987 `name*` is decoded by some server parsers and ignored by others: the field name is ambiguous.
  if (cd && [...cd.keys()].some(k => k.startsWith('name*'))) return null
  const name = cd?.get('name') ?? null,
    filename = cd?.get('filename') ?? cd?.get('filename*')
  return {
    rawHeaders,
    headerSeparator,
    rawBody: chunk.slice(at + headerSeparator.length),
    name,
    ...(filename !== undefined ? { filename } : {}),
    ...(partContentType !== undefined ? { partContentType } : {}),
  }
}

/**
 * THE RFC 2046 `multipart/*` envelope decoder shared by the Operation IR and the bidirectional slot codec. Only a marker
 * followed by `--` or LWSP* EOL delimits; a longer `--boundaryX` line is body text, parts after the close delimiter are
 * epilogue, and a missing close delimiter or part header block makes the whole envelope `null` (never a partial field set).
 */
export function decodeMultipartEnvelope(
  contentType: string | undefined,
  body: string | undefined,
): MultipartEnvelope | null {
  const b = typeof body === 'string' ? resolveBoundary(contentType, body) : null
  if (!b || typeof body !== 'string') return null
  const marker = `--${b.boundary}`,
    first = body.indexOf(marker)
  if (first < 0) return null
  let pos = first + marker.length,
    p0 = pos,
    epilogue = ''
  while (body[p0] === ' ' || body[p0] === '\t') p0 += 1
  const eol: MultipartEnvelope['eol'] = body.startsWith('\r\n', p0) ? '\r\n' : '\n',
    next = `${eol}${marker}`
  const parts: MultipartPart[] = []
  for (;;) {
    const tail = delimiterTail(body, pos, eol)
    if (tail === 'close') {
      epilogue = body.slice(pos + 2)
      break
    }
    if (tail < 0) return null
    let at = body.indexOf(next, tail)
    while (at >= 0 && delimiterTail(body, at + next.length, eol) === -1)
      at = body.indexOf(next, at + 1)
    const part = at < 0 ? null : decodePart(body.slice(tail, at), eol)
    if (!part) return null
    parts.push(part)
    pos = at + next.length
  }
  return { ...b, eol, preamble: body.slice(0, first), epilogue, parts }
}

/**
 * Named `multipart/form-data` fields of a header-declared envelope (`null` when not multipart, body-inferred, over the parse
 * bound, or unparseable). No part-count cap (the char bound is the bound): a dropped tail could hide an `$ACTION_ID_` field.
 */
export function parseMultipartFields(
  req: Pick<ProtocolRequestView, 'headers' | 'bodyText'>,
  files?: Set<string>,
): Array<[string, string]> | null {
  const body = req.bodyText
  if (
    !hasMediaType(req.headers, 'multipart/form-data') ||
    typeof body !== 'string' ||
    body.length > MAX_JSON_PARSE_CHARS
  )
    return null
  const env = decodeMultipartEnvelope(headerCI(req.headers, 'content-type'), body)
  if (env?.boundarySource !== 'header') return null
  const out: Array<[string, string]> = []
  for (const part of env.parts) {
    if (part.name === null) continue
    out.push([part.name, part.rawBody])
    if (part.filename !== undefined) files?.add(part.name)
  }
  return out
}

/** The sole multipart field `name` parsed as JSON (`undefined` when absent, repeated, or malformed). */
export function multipartJsonField(
  req: Pick<ProtocolRequestView, 'headers' | 'bodyText'>,
  name: string,
): unknown {
  const hits = parseMultipartFields(req)?.filter(([k]) => k === name)
  return hits?.length === 1 ? parseJsonLoose(hits[0]![1]) : undefined
}

/** URL-encoded form fields; a key repeated in the form (or shadowing a query arg) is kept as a value list, never overwritten. */
export function decodeFormFields(
  text: string | string[][],
  query: Readonly<Record<string, string>>,
): { fields: Record<string, unknown>; dup: boolean } {
  const fields: Record<string, unknown> = {}
  let dup = false
  for (const [k, v] of new URLSearchParams(text)) {
    const prev = Object.hasOwn(fields, k)
      ? fields[k]
      : Object.hasOwn(query, k)
        ? query[k]
        : undefined
    if (prev !== undefined) dup = true
    setArg(fields, k, prev === undefined ? v : [...(Array.isArray(prev) ? prev : [prev]), v])
  }
  return { fields, dup }
}

/** REST request: `METHOD /normalized/path`; args from query, path `:id` slots, and a JSON / form body. */
export function decodeRestRequest(req: ProtocolRequestView): CodecRequestMatch {
  const argSlots: ArgSlot[] = []
  const args: Record<string, unknown> = {}
  req.pathTemplate
    .split('/')
    .filter(Boolean)
    .forEach((seg, i) => {
      if (seg === ':id')
        argSlots.push({ name: `path[${i}]`, location: 'path', valueType: 'string' })
    })
  assignArgs(args, req.query)
  argSlots.push(...slotsFromRecord(req.query, 'query'))
  if (isRecord(req.bodyJson)) {
    assignArgs(args, req.bodyJson)
    argSlots.push(...slotsFromRecord(req.bodyJson, 'body'))
  } else if (
    typeof req.bodyText === 'string' &&
    hasMediaType(req.headers, 'application/x-www-form-urlencoded')
  ) {
    const { fields } = decodeFormFields(req.bodyText, req.query)
    assignArgs(args, fields)
    argSlots.push(...slotsFromRecord(fields, 'body'))
  } else {
    // Multipart parts are body leaves (as form fields); `filename=` parts are typed `file`.
    const files = new Set<string>(),
      parts = parseMultipartFields(req, files)
    const { fields } = decodeFormFields(parts ?? [], req.query)
    assignArgs(args, fields)
    argSlots.push(
      ...slotsFromRecord(fields, 'body').map(s =>
        files.has(s.name) ? { ...s, valueType: 'file' } : s,
      ),
    )
  }
  const isReadOperation = isReplaySafeReadMethod(req.method)
  return {
    opId: `${req.method} ${req.pathTemplate}`,
    isReadOperation,
    args,
    argSlots: argSlots.slice(0, MAX_ARG_SLOTS),
  }
}

/**
 * Login / SSO / IdP redirect target: the one canonical {@link isAuthRedirectTarget}. Origin-less callers read an absolute
 * or network-path (`//`, `\\`) hop on its OWN origin and a relative reference from the root (positional grammar still
 * applies): a non-auth 3xx folds `ok` / `redirect: other` here (PRG, redeem success), so a `Location` to a login page
 * must never escape as non-auth in any RFC 9110 reference form (R3-05).
 */
export function isAuthRedirect(location: string): boolean {
  const loc = location.trim()
  const abs = loc.startsWith('//') ? `http:${loc}` : loc
  const own = URL.parse(abs, `${RELATIVE_REF_ORIGIN}/`)
  return isAuthRedirectTarget(
    abs,
    own && (own.protocol === 'http:' || own.protocol === 'https:') ? own.origin : null,
  )
}

/** Worst classification over error objects (`error` when none is recognized), basis of the reported hit (REST + WS). */
export function worstErrorHit(errs: readonly unknown[]): EnvelopeHit {
  const hits = errs.map(e => classifyErrorObject(e)).filter((h): h is ErrorHit => h !== null)
  if (hits.length === 0) return { outcome: 'error', basis: 'text' }
  const outcome = worstOutcome(hits.map(h => h.outcome))
  const hit = hits.find(h => h.outcome === outcome)!
  return { outcome, reason: hit.reason, basis: hit.basis }
}

/** REST-owned classifiers the structured envelope grammar ({@link decodeEnvelopeOutcome}) reads members through. */
const REST_ENVELOPE_CLASSIFIERS: EnvelopeClassifiers = Object.freeze({
  code: classifyErrorCode,
  text: classifyErrorText,
  recognizedError: (err: unknown) => classifyErrorObject(err) !== null,
  worstErrorHit,
  substantive: isSubstantive,
  failureToken: isGenericFailureToken,
})

/** C107-W0: decode a JSON value as a structured error envelope read at `source` (HTTP body or WS frame member). */
export function decodeErrorEnvelope<S extends EnvelopeOutcomeSource>(
  json: unknown,
  source: S,
): EnvelopeOutcome<S> {
  return decodeEnvelopeOutcome(json, source, REST_ENVELOPE_CLASSIFIERS)
}

/** Classify a 2xx JSON error envelope (`null` when `json` is not one), each outcome tagged with its `basis`. */
export function classifyErrorEnvelope(json: unknown): EnvelopeHit | null {
  return envelopeHitOf(decodeErrorEnvelope(json, 'envelope'))
}

/** 2xx RSC Flight body via the Flight classifier: auth digests / login redirects deny, error rows never `ok`. */
function decodeFlightOverRest(res: ProtocolResponseView): CodecResponseDecode {
  const cls = classifyNextActionResponse({
    status: res.status,
    headers: res.headers,
    body: res.bodyText ?? null,
  })
  if (cls === 'auth_redirect' || cls === 'rsc_auth_denial')
    return { outcome: 'denied', denialReason: cls, hasSubstantiveData: false }
  if (cls !== 'success') return { outcome: 'error', hasSubstantiveData: false }
  const data = decodeNextFlightPayload(res.bodyText ?? '') // non-strict: `$L` refs stay raw
  return {
    outcome: 'ok',
    hasSubstantiveData: isSubstantive(data),
    ...(data !== undefined ? { dataPayload: data } : {}),
  }
}

// @syntactic-regex: JSON error-envelope wire slot names (subset of ENVELOPE_KEYS), not a semantic wordlist
const DIRECT_REST_CODE_KEYS: ReadonlySet<string> = new Set(['code', 'type', 'error'])

/**
 * 4xx body denial: exact denial code(s) in the root / sole `error` object's direct code slots (`code` / `type` /
 * string `error`) on a bare error envelope, never prose, status hints, numeric/object/array codes, non-empty
 * `errors`, or nested `data`/`json`/`extensions` payloads. Contradictory codes, `status`/`statusCode`, `ok`/`success:
 * true`, `error: false`, case-variant `data` / `error` collisions, or non-envelope substantive keys fail closed; among
 * mixed denial codes `unauthenticated` wins (a dead-session reply never reads as an authorization refusal).
 */
function structuredDenialCode(json: unknown): string | null {
  if (!isRecord(json)) return null
  const rootErrorEntries = Object.entries(json).filter(([k]) => k.toLowerCase() === 'error')
  const errorObjs = rootErrorEntries
    .filter(([, v]) => isRecord(v))
    .map(([, v]) => v as Record<string, unknown>)
  if (errorObjs.length > 1 || (errorObjs.length === 1 && rootErrorEntries.length > 1)) return null
  const errObj = errorObjs[0]
  const objs: readonly Record<string, unknown>[] = errObj ? [json, errObj] : [json]
  const denials: string[] = []
  let statusKind: AuthDenialKind | null = null
  for (const obj of objs) {
    for (const [k, raw] of Object.entries(obj)) {
      const low = k.toLowerCase()
      if (!ENVELOPE_SLOT_FOLD.has(low) && isSubstantive(raw)) return null
      if (
        ((low === 'ok' || low === 'success') && raw === true) ||
        (low === 'error' && raw === false) ||
        ((low === 'data' || low === 'errors') && isSubstantive(raw))
      )
        return null
      if (low === 'status' || low === 'statuscode') {
        if (raw === undefined || raw === null || raw === '') continue
        const trimmed = typeof raw === 'string' ? raw.trim() : ''
        const num =
          typeof raw === 'number' && Number.isFinite(raw)
            ? raw
            : trimmed.length === 3 && [...trimmed].every(c => c >= '0' && c <= '9')
              ? Number(trimmed)
              : null
        if (num !== null) {
          const authKind = httpAuthDenialKind(num)
          if (authKind !== null) {
            if (statusKind !== null && statusKind !== authKind) return null
            statusKind = authKind
          } else if (outcomeFromHttpStatus(num) !== 'invalid') return null
        } else if (typeof raw === 'string') {
          const norm = normalizeErrorCode(trimmed)
          if (DENIAL_CODES.has(norm)) {
            const authKind = AUTH_DENIAL_CODE_KINDS[norm]!
            if (statusKind !== null && statusKind !== authKind) return null
            statusKind = authKind
          } else if (
            classifyErrorCode(trimmed) !== null ||
            ![...trimmed].every(c => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) ||
            !isGenericFailureToken(trimmed)
          )
            return null
        } else return null
        continue
      }
      if (!DIRECT_REST_CODE_KEYS.has(low)) continue
      if (raw === undefined || raw === null || raw === '') continue
      if (
        low === 'error' &&
        obj === json &&
        (raw === errObj || (errObj === undefined && raw === true))
      )
        continue
      if (typeof raw === 'string') {
        const norm = normalizeErrorCode(raw)
        if (DENIAL_CODES.has(norm)) denials.push(norm)
        else return null
      } else return null
    }
  }
  if (denials.length === 0) return null
  const picked = denials.find(c => AUTH_DENIAL_CODE_KINDS[c] === 'unauthenticated') ?? denials[0]!
  if (statusKind !== null && AUTH_DENIAL_CODE_KINDS[picked] !== statusKind) return null
  return picked
}

/** REST response: status mapping, auth-redirect 3xx / 2xx denial envelopes / 400-422 {@link structuredDenialCode} -> `denied`. */
export function decodeRestResponse(res: ProtocolResponseView): CodecResponseDecode {
  const status = res.status
  if (status >= 300 && status < 400) {
    const loc = headerCI(res.headers, 'location')
    return loc && isAuthRedirect(loc)
      ? { outcome: 'denied', denialReason: 'auth_redirect', hasSubstantiveData: false }
      : { outcome: 'ok', hasSubstantiveData: false }
  }
  const json = res.json
  if (status < 200 || status >= 300) {
    const base = outcomeFromHttpStatus(status)
    const code = base === 'invalid' ? structuredDenialCode(json) : null
    if (code) return { outcome: 'denied', denialReason: code, hasSubstantiveData: false }
    return {
      outcome: base,
      ...(base === 'denied' ? { denialReason: `http_${status}` } : {}),
      hasSubstantiveData: false,
    }
  }
  if (isFlightMediaType(res.headers) && json === undefined) return decodeFlightOverRest(res) // JSON keeps REST envelope rules
  if (json === undefined && isOversizedJsonText(res.bodyText))
    return { outcome: 'error', hasSubstantiveData: false }
  const env = envelopeFailureOf(decodeErrorEnvelope(json, 'envelope'))
  if (env) return { ...env, hasSubstantiveData: false }
  const hasSubstantiveData =
    json !== undefined ? isSubstantive(json) : (res.bodyText ?? '').trim().length > 0
  return { outcome: 'ok', hasSubstantiveData, ...(json !== undefined ? { dataPayload: json } : {}) }
}
