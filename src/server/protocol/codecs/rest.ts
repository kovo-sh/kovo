/**
 * V10-P1 REST codec (fallback transport) + the shared, pure classification primitives every other
 * protocol codec builds on: case-insensitive header reads, bounded JSON parsing, structured error-code
 * mapping, substantive-data detection, and worst-outcome batch aggregation.
 *
 * Defensive QA framing: a decoded outcome is an investigator-facing triage label for a control vs.
 * variant differential, never a verdict. Fail-closed: a 2xx denial-shaped JSON envelope is `denied`
 * (or `invalid` / `not_found` / `error`), never `ok`. Message text classifies only when the whole
 * message is a table code: prose is never searched for denial words. Pure, synchronous, zero I/O.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import {
  AUTH_DENIAL_CODE_KINDS,
  type AuthDenialKind,
  wireCodeOf,
} from '../../core/http/auth-denial-codes.ts'
import { isGenericFailureToken } from '../../core/http/wire-failure-token.ts'
import { decodeMultipartEnvelope } from '../multipart-envelope.ts'
import type { FlightCeilingReason } from '../../core/http/flight-framing.ts'
import { type FlightPayloadRead, readFlightPayload } from '../../core/http/flight-payload-read.ts'
import { httpAuthDenialKind, isFlightMediaType } from '../../core/http/next-flight.ts'
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  DecodedOperation,
  ProtocolRequestView,
  ProtocolResponseView,
  RestBodyRead,
} from '../operation-types.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  bodyJsonOf,
  bodyTextOf,
  jsonValueOf,
  lastQueryCopies,
  MAX_JSON_PARSE_CHARS,
  PROTOCOL_DECODE_BUDGETS,
  type QueryPlane,
} from '../wire-payload.ts'
import {
  authRedirectDecode,
  classifyErrorCode,
  classifyErrorObject,
  classifyErrorText,
  DENIAL_CODES,
  codeFacts,
  type EnvelopeHit,
  flightDenialDecode,
  hostCeilingDecode,
  isRecord,
  outcomeFromHttpStatus,
  statusFacts,
  statusFailureDecode,
  worstErrorHit,
} from '../wire-error.ts'
import {
  decodeEnvelopeOutcome,
  ENVELOPE_SLOT_FOLD,
  type EnvelopeClassifiers,
  envelopeHitOf,
  type EnvelopeOutcome,
  type EnvelopeOutcomeSource,
  envelopeFailureOf,
  envelopeServesRecord,
  servesRecordBesideFailure,
} from './rest-envelope.ts'

const { maxArgSlots } = PROTOCOL_DECODE_BUDGETS
const MAX_SUBSTANTIVE_DEPTH = 8

export { hasMediaType, headerCI }
export {
  decodeMultipartEnvelope,
  multipartBoundaryOf,
  type MultipartEnvelope,
  type MultipartPart,
} from '../multipart-envelope.ts'
/** The error classifiers live in `protocol/wire-error.ts`; the sibling codecs keep reading them beside the REST helpers. */
export {
  classifyErrorCode,
  classifyErrorObject,
  classifyErrorText,
  DENIAL_CODES,
  isAuthRedirect,
  isRecord,
  outcomeFromHttpStatus,
  worstOutcome,
} from '../wire-error.ts'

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
    .slice(0, maxArgSlots)
    .map(([name, v]) => ({ name: `${prefix}${name}`, location, valueType: valueTypeOf(v) }))
}

/**
 * Named `multipart/form-data` fields of a header-declared envelope (`null` when not multipart, body-inferred, over the parse
 * bound, or unparseable). No part-count cap (the char bound is the bound): a dropped tail could hide an `$ACTION_ID_` field.
 */
export function parseMultipartFields(
  req: Pick<ProtocolRequestView, 'headers' | 'body'>,
  files?: Set<string>,
): Array<[string, string]> | null {
  return (bodyTextOf(req.body)?.length ?? 0) > MAX_JSON_PARSE_CHARS
    ? null
    : multipartFieldsOf(req, files)
}

/**
 * c60-2046d38526: the fields of a multipart body past the parse bound (`null` within it). They name the operation the
 * upload carries, and nothing else reads them: its args stay unread and its decode stays unsuccessful.
 */
export function oversizedMultipartFields(
  req: Pick<ProtocolRequestView, 'headers' | 'body'>,
): Array<[string, string]> | null {
  return (bodyTextOf(req.body)?.length ?? 0) > MAX_JSON_PARSE_CHARS ? multipartFieldsOf(req) : null
}

function multipartFieldsOf(
  req: Pick<ProtocolRequestView, 'headers' | 'body'>,
  files?: Set<string>,
): Array<[string, string]> | null {
  const body = bodyTextOf(req.body)
  if (!hasMediaType(req.headers, 'multipart/form-data') || body === undefined) return null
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
  req: Pick<ProtocolRequestView, 'headers' | 'body'>,
  name: string,
): unknown {
  const hits = parseMultipartFields(req)?.filter(([k]) => k === name)
  return hits?.length === 1 ? jsonValueOf(hits[0]![1]) : undefined
}

/** URL-encoded form fields; a key repeated in the form (or shadowing a query arg) is kept as a value list, never overwritten. */
export function decodeFormFields(
  text: string | string[][],
  query: QueryPlane | null,
): { fields: Record<string, unknown>; dup: boolean } {
  // A Map accumulator: a form key named `__proto__` / `constructor` stays an own key (Object.fromEntries).
  const fields = new Map<string, unknown>()
  const shadowed = query === null ? null : lastQueryCopies(query)
  let dup = false
  for (const [k, v] of new URLSearchParams(text)) {
    const prev = fields.has(k) ? fields.get(k) : shadowed?.get(k)
    if (prev !== undefined) dup = true
    fields.set(k, prev === undefined ? v : [...(Array.isArray(prev) ? prev : [prev]), v])
  }
  return { fields: Object.fromEntries(fields), dup }
}

/** JSON body args; a key shadowing a query arg keeps both readings as `[query, body]`, never overwriting the query value. */
function jsonBodyArgs(
  body: Readonly<Record<string, unknown>>,
  query: ReadonlyMap<string, string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(body)) setArg(out, k, query.has(k) ? [query.get(k), v] : v)
  return out
}

/** The text opens as a JSON container, or its media type is JSON (`application/json`, any `+json` suffix). */
function claimsJson(req: Pick<ProtocolRequestView, 'headers'>, text: string): boolean {
  const media = (headerCI(req.headers, 'content-type').split(';')[0] ?? '').trim().toLowerCase()
  const head = text.trimStart()[0]
  return media === 'application/json' || media.endsWith('+json') || head === '{' || head === '['
}

/** A multipart body is read only when its envelope decodes and every part is a named field. */
function multipartBodyRead(req: ProtocolRequestView, text: string): RestBodyRead {
  if (text.length > MAX_JSON_PARSE_CHARS) return { kind: 'unread', reason: 'oversized' }
  const env = decodeMultipartEnvelope(headerCI(req.headers, 'content-type'), text)
  return env?.boundarySource === 'header' &&
    env.parts.length > 0 &&
    env.parts.every(part => part.name !== null)
    ? { kind: 'fields' }
    : { kind: 'unread', reason: 'multipart_undecodable' }
}

/** How {@link decodeRestRequest} read the body, by the same precedence: JSON object, form, multipart, then the rest. */
function restBodyReadOf(req: ProtocolRequestView): RestBodyRead {
  const { body } = req
  if (body.kind === 'absent') return { kind: 'none' }
  const json = bodyJsonOf(body)
  if (isRecord(json)) return { kind: 'fields' }
  if (body.kind === 'pre_parsed_lossy') return { kind: 'document', value: body.value }
  const text = body.rawText
  if (text.trim() === '') return { kind: 'none' }
  if (hasMediaType(req.headers, 'application/x-www-form-urlencoded')) return { kind: 'fields' }
  if (hasMediaType(req.headers, 'multipart/form-data')) return multipartBodyRead(req, text)
  switch (body.kind) {
    case 'json_unique':
      return { kind: 'document', value: json }
    case 'json_duplicate_key':
      return { kind: 'unread', reason: 'json_duplicate_key' }
    case 'json_oversized':
      return { kind: 'unread', reason: 'oversized' }
    case 'text':
      return {
        kind: 'unread',
        reason: claimsJson(req, text) ? 'malformed_json' : 'other_media_type',
      }
    default:
      return assertNever(body)
  }
}

/** REST request: `METHOD /normalized/path`; args from query, path `:id` slots, and a JSON / form body. */
export function decodeRestRequest(req: ProtocolRequestView): CodecRequestMatch<'rest'> {
  const argSlots: ArgSlot[] = []
  const args: Record<string, unknown> = {}
  req.pathTemplate
    .split('/')
    .filter(Boolean)
    .forEach((seg, i) => {
      if (seg === ':id')
        argSlots.push({ name: `path[${i}]`, location: 'path', valueType: 'string' })
    })
  const query = lastQueryCopies(req.query),
    queryArgs = Object.fromEntries(query)
  assignArgs(args, queryArgs)
  argSlots.push(...slotsFromRecord(queryArgs, 'query'))
  const bodyJson = bodyJsonOf(req.body),
    bodyText = bodyTextOf(req.body)
  if (isRecord(bodyJson)) {
    assignArgs(args, jsonBodyArgs(bodyJson, query))
    argSlots.push(...slotsFromRecord(bodyJson, 'body'))
  } else if (
    bodyText !== undefined &&
    hasMediaType(req.headers, 'application/x-www-form-urlencoded')
  ) {
    const { fields } = decodeFormFields(bodyText, req.query)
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
    transport: 'rest',
    bodyRead: restBodyReadOf(req),
    fidelity: { kind: 'exact' },
    opId: `${req.method} ${req.pathTemplate}`,
    isReadOperation,
    args,
    argSlots: argSlots.slice(0, maxArgSlots),
  }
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

/**
 * QA-5A51-A: a 2xx REST JSON body whose refusal error member (`denied` / `not_found` hit) sits beside a served record.
 * The protocol decode keeps the refusal (veto); the kernel's typed fold never credits it as a refusal.
 */
export function restEnvelopeServesRecord(json: unknown): boolean {
  return envelopeServesRecord(decodeErrorEnvelope(json, 'envelope'))
}

/**
 * What the JSON body of a 2xx REST reply served beside the failure it decoded to (`null`: nothing it shows, which is also
 * the reading of a failed Flight stream: its rows are no JSON body).
 */
export function restDataBesideFailure(
  json: unknown,
  outcome: CodecResponseDecode['outcome'],
): 'served_beside_refusal' | 'partial_beside_error' | null {
  if (restEnvelopeServesRecord(json)) return 'served_beside_refusal'
  if (outcome !== 'error' && outcome !== 'invalid' && outcome !== 'not_found') return null
  return servesRecordBesideFailure(json, REST_ENVELOPE_CLASSIFIERS) ? 'partial_beside_error' : null
}

/** Classify a 2xx JSON error envelope (`null` when `json` is not one), each outcome tagged with its `basis`. */
export function classifyErrorEnvelope(json: unknown): EnvelopeHit | null {
  return envelopeHitOf(decodeErrorEnvelope(json, 'envelope'))
}

/**
 * One Flight reading as a decode. The host's own ceiling is no answer of the target (`host_ceiling`); a cut or cyclic
 * stream stays an untyped `error`; a success whose value cannot be named stays an `ok` with no data.
 */
export function flightReadDecode(read: FlightPayloadRead, status: number): CodecResponseDecode {
  switch (read.kind) {
    case 'refused':
      return flightDenialDecode(read.cls, read.denialKind)
    case 'data':
      return {
        outcome: 'ok',
        hasSubstantiveData: isSubstantive(read.value),
        dataPayload: read.value,
      }
    case 'no_data':
      return { outcome: 'ok', hasSubstantiveData: false }
    case 'target_error':
      return { outcome: 'error', hasSubstantiveData: false }
    case 'not_flight':
      return statusFailureDecode(status)
    case 'unread':
      return unreadFlightDecode(read.reason)
    default:
      return assertNever(read)
  }
}

function unreadFlightDecode(reason: FlightCeilingReason): CodecResponseDecode {
  switch (reason) {
    case 'host_ceiling':
      return { outcome: 'host_ceiling', ceiling: 'flight_oversized', hasSubstantiveData: false }
    case 'cut_mid_chunk':
    case 'ref_overflow_or_cycle':
      return { outcome: 'error', hasSubstantiveData: false }
    case 'dangling_ref':
    case 'ambiguous_row_id':
      return { outcome: 'ok', hasSubstantiveData: false }
    default:
      return assertNever(reason)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`unhandled REST codec reading ${JSON.stringify(value)}`)
}

/** 2xx RSC Flight body: auth digests / login redirects deny, error rows never `ok`; `$L` refs stay raw (non-strict). */
const decodeFlightOverRest = (res: ProtocolResponseView): CodecResponseDecode =>
  flightReadDecode(
    readFlightPayload(
      { status: res.status, headers: res.headers, body: res.bodyText ?? null },
      false,
    ),
    res.status,
  )

// @syntactic-regex: wire-grammar `ENVELOPE_KEYS` — JSON error-envelope slot names (a subset), not a semantic wordlist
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
          const norm = wireCodeOf(trimmed)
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
        const norm = wireCodeOf(raw)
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

/** Request facts the REST response decode reads: a read's 2xx answer is the resource itself. */
type RestRequestFacts = Pick<DecodedOperation, 'isReadOperation'>

/**
 * REST response: status mapping, auth-redirect 3xx / 2xx denial envelopes / 400-422 {@link structuredDenialCode} -> `denied`.
 * R3-05 veto monotonicity: a 2xx read answered by a `prose_only` envelope (bare, payload-free, unclassified message
 * prose) is an untyped `error`, never a clean `ok` (a prose refusal is never searched for denial words, so it must not
 * read as served data); a write's prose acknowledgement stays `ok` (a write's effect is proven by its readback).
 */
export function decodeRestResponse(
  res: ProtocolResponseView,
  req: RestRequestFacts,
): CodecResponseDecode {
  const status = res.status
  if (status >= 300 && status < 400)
    return authRedirectDecode(res) ?? { outcome: 'ok', hasSubstantiveData: false }
  const json = res.json
  if (status < 200 || status >= 300) {
    const base = statusFacts(status)
    const code = base.outcome === 'invalid' ? structuredDenialCode(json) : null
    return { ...(code === null ? base : codeFacts('denied', code)), hasSubstantiveData: false }
  }
  if (isFlightMediaType(res.headers) && json === undefined) return decodeFlightOverRest(res) // JSON keeps REST envelope rules
  const ceiling = hostCeilingDecode(res)
  if (ceiling) return ceiling
  const envelope = decodeErrorEnvelope(json, 'envelope')
  if (envelope.kind === 'prose_only' && req.isReadOperation)
    return { outcome: 'error', hasSubstantiveData: false }
  const env = envelopeFailureOf(envelope)
  if (env) return { ...env, hasSubstantiveData: false }
  const hasSubstantiveData =
    json !== undefined ? isSubstantive(json) : (res.bodyText ?? '').trim().length > 0
  return { outcome: 'ok', hasSubstantiveData, ...(json !== undefined ? { dataPayload: json } : {}) }
}
