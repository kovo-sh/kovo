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
import {
  decodeNextFlightPayload,
  httpAuthDenialKind,
  isFlightMediaType,
  readNextActionResponse,
} from '../../core/http/next-flight.ts'
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  DecodedRequest,
  ProtocolRequestView,
  ProtocolResponseView,
} from '../operation-types.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  authRedirectDecode,
  classifyErrorCode,
  classifyErrorObject,
  classifyErrorText,
  DENIAL_CODES,
  type EnvelopeHit,
  isRecord,
  outcomeFromHttpStatus,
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
} from './rest-envelope.ts'

// kovo-cap: physical:JSON_PARSE_DOS_GUARD (per-body parse ceiling; oversized JSON fails closed, never truncated)
/** Body chars parsed as JSON / multipart per wire body (registered in `run-safety-budgets-transport.ts`). */
export const MAX_JSON_PARSE_CHARS = 262_144
const MAX_ARG_SLOTS = 64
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
  denialKindOfReason,
  isAuthRedirect,
  isMessageReason,
  isRecord,
  outcomeFromHttpStatus,
  worstOutcome,
} from '../wire-error.ts'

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
  // A Map accumulator: a form key named `__proto__` / `constructor` stays an own key (Object.fromEntries).
  const fields = new Map<string, unknown>()
  let dup = false
  for (const [k, v] of new URLSearchParams(text)) {
    const prev = fields.has(k) ? fields.get(k) : Object.hasOwn(query, k) ? query[k] : undefined
    if (prev !== undefined) dup = true
    fields.set(k, prev === undefined ? v : [...(Array.isArray(prev) ? prev : [prev]), v])
  }
  return { fields: Object.fromEntries(fields), dup }
}

/** JSON body args; a key shadowing a query arg keeps both readings as `[query, body]`, never overwriting the query value. */
function jsonBodyArgs(
  body: Readonly<Record<string, unknown>>,
  query: Readonly<Record<string, string>>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(body))
    setArg(out, k, Object.hasOwn(query, k) ? [query[k], v] : v)
  return out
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
    assignArgs(args, jsonBodyArgs(req.bodyJson, req.query))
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

/** Classify a 2xx JSON error envelope (`null` when `json` is not one), each outcome tagged with its `basis`. */
export function classifyErrorEnvelope(json: unknown): EnvelopeHit | null {
  return envelopeHitOf(decodeErrorEnvelope(json, 'envelope'))
}

/** 2xx RSC Flight body via the Flight classifier: auth digests / login redirects deny, error rows never `ok`. */
function decodeFlightOverRest(res: ProtocolResponseView): CodecResponseDecode {
  const { cls, denialKind } = readNextActionResponse({
    status: res.status,
    headers: res.headers,
    body: res.bodyText ?? null,
  })
  if (denialKind !== null)
    return { outcome: 'denied', denialReason: cls, denialKind, hasSubstantiveData: false }
  if (cls !== 'success') return { outcome: 'error', hasSubstantiveData: false }
  const data = decodeNextFlightPayload(res.bodyText ?? '') // non-strict: `$L` refs stay raw
  return {
    outcome: 'ok',
    hasSubstantiveData: isSubstantive(data),
    ...(data !== undefined ? { dataPayload: data } : {}),
  }
}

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
type RestRequestFacts = Pick<DecodedRequest, 'isReadOperation'>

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
  const envelope = decodeErrorEnvelope(json, 'envelope')
  if (envelope.kind === 'prose_only' && req.isReadOperation)
    return { outcome: 'error', hasSubstantiveData: false }
  const env = envelopeFailureOf(envelope)
  if (env) return { ...env, hasSubstantiveData: false }
  const hasSubstantiveData =
    json !== undefined ? isSubstantive(json) : (res.bodyText ?? '').trim().length > 0
  return { outcome: 'ok', hasSubstantiveData, ...(json !== undefined ? { dataPayload: json } : {}) }
}
