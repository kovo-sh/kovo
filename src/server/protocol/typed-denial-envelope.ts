/**
 * THE clean typed authorization-denial envelope reading (R3-05 confirmation kernel): whether ONE decoded `2xx` reply (or
 * one WebSocket record frame) is a typed refusal and nothing else. Evidence polarity: every doubt reads `untyped`.
 *
 * Two grammars mint a `clean_denial`:
 *   - `protocol`: the protocol itself defines the error envelope, so nothing outside it may appear.
 *       GraphQL: only `data` / `errors` / `extensions`, a non-empty `errors`, and `data` `null` or absent (never `{}` or
 *       `{ field: null }`: partial surviving data reads `partial_data`).
 *       tRPC: the single-procedure body is exactly `{ error }` (any `result` beside it reads `partial_data`).
 *       JSON-RPC: exactly `{ jsonrpc: "2.0", id?, error }`, or the 1.0 reply `{ result: null, error, id }`. A `null`
 *       `result` is the 1.0 spelling of "no result"; any other `result` reads `partial_data`. A bare
 *       implementation-defined server code (`-32003` alone) stays `untyped`.
 *     EVERY error object folds `denied` on a structured code or status slot ({@link classifyErrorObject}).
 *   - `envelope`: bare REST JSON and single WebSocket record frames, where no protocol fixes the members. The body must
 *     name its own failure, spell an exact `AUTH_DENIAL_CODE_KINDS` code, contradict neither, and hold no member the
 *     envelope grammar does not name ({@link readEnvelope}). Only a `raw_reply` can show that: a decoded value has lost
 *     its repeated keys and its media type, so on these two transports it reads `untyped`.
 * In both, `unauthenticated` wins over `forbidden` (a dead session never refuses). Batches, tuple frames and every other
 * transport are `untyped`. Pure, synchronous, zero I/O.
 */
import { type AuthDenialKind, authDenialCodeKindOf } from '../core/http/auth-denial-codes.ts'
import { hasMediaType } from '../core/http/header-read.ts'
import { httpAuthDenialKind } from '../core/http/next-flight.ts'
import { isEmptyMember, isGenericFailureToken } from '../core/http/wire-failure-token.ts'
import { parseWireJsonText } from '../core/json/wire-json.ts'
import { ENVELOPE_SLOT_FOLD, foldMemberSeparators } from './codecs/rest-envelope.ts'
import { classifyErrorCode, classifyErrorObject, isRecord } from './error-object.ts'
import type { ProtocolTransport } from './operation-types.ts'

/**
 * `codeBasis`: every refusing error spells an exact code-table key (`table_code`), or at least one only carries an HTTP
 * status (`transport_status_hint`: `{ code: 403 }`), which names a kind but is no code-table entry.
 */
export type TypedDenialEnvelope =
  | {
      readonly kind: 'clean_denial'
      readonly denial: AuthDenialKind
      readonly grammar: 'protocol' | 'envelope'
      readonly codeBasis: 'table_code' | 'transport_status_hint'
    }
  | { readonly kind: 'partial_data' }
  | { readonly kind: 'untyped' }

/**
 * What the caller holds of the reply. `decoded_value`: one JSON reading whose repeated keys the caller already settled
 * (`operation-ir.ts` never credits a repeated-key reply): enough for a `protocol` grammar only. `raw_reply`: the
 * raw text decides, so a repeated key at any depth reads `untyped`, and its declared media type is read.
 */
export type TypedDenialSource =
  | { readonly kind: 'decoded_value' }
  | { readonly kind: 'raw_reply'; readonly bodyText: string; readonly contentType: string }

const DECODED_VALUE: TypedDenialSource = Object.freeze({ kind: 'decoded_value' })
const UNTYPED: TypedDenialEnvelope = Object.freeze({ kind: 'untyped' })
const PARTIAL: TypedDenialEnvelope = Object.freeze({ kind: 'partial_data' })
/** RFC 9457 §3: the media type that makes `title` / `instance` members of the error, not of a record. */
const PROBLEM_JSON = 'application/problem+json'

// @syntactic-regex: wire-grammar GraphQL spec §7.1 — GraphQL-over-HTTP response member names, not a semantic wordlist
const GRAPHQL_MEMBERS: ReadonlySet<string> = new Set(['data', 'errors', 'extensions'])
// @syntactic-regex: wire-grammar JSON-RPC 2.0 §5 / 1.0 §1.2 — response object member names, not a semantic wordlist
const JSONRPC_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'id', 'error', 'result'])
// @syntactic-regex: wire-grammar JSON envelope members that carry the served value, not a semantic wordlist
const CARRIER_MEMBERS: ReadonlySet<string> = new Set(['data', 'result', 'value', 'payload'])
// @syntactic-regex: wire-grammar RFC 9457 §3 members (+ common serializers) that bare JSON records share, not a wordlist
const PROBLEM_ONLY_MEMBERS: ReadonlySet<string> = new Set([
  'title',
  'path',
  'instance',
  'timestamp',
])
/**
 * Separator-folded envelope member names. Residual Heuristic (Debt): a closed table of bare-envelope member names;
 * retire it when HTTP statuses or RFC 9457 replace ad-hoc `200` JSON error bags.
 */
const ENVELOPE_MEMBERS: ReadonlySet<string> = new Set(
  [...ENVELOPE_SLOT_FOLD.keys()].map(foldMemberSeparators),
)

/** The value is absent: only `undefined` / `null` (an empty list, `{}`, `''`, `0` or `false` is a served value). */
const isAbsent = (v: unknown): v is null | undefined => v === undefined || v === null

/** Every error is a structured-code denial; `unauthenticated` wins over `forbidden` (a dead session never refuses). */
function protocolDenial(errors: readonly unknown[]): TypedDenialEnvelope {
  if (errors.length === 0) return UNTYPED
  let denial: AuthDenialKind = 'forbidden'
  let everyTableCode = true
  for (const err of errors) {
    const hit = classifyErrorObject(err)
    if (!hit || hit.basis !== 'code' || hit.outcome !== 'denied') return UNTYPED
    if (hit.denial.kind === 'unauthenticated') denial = 'unauthenticated'
    everyTableCode &&= hit.denial.basis === 'structured_code' && hit.denial.isTableCode
  }
  const codeBasis = everyTableCode ? 'table_code' : 'transport_status_hint'
  return Object.freeze({ kind: 'clean_denial', denial, grammar: 'protocol', codeBasis })
}

/** What one error record states. `marked`: it names its own failure; `codes`: table codes; `hints`: HTTP auth statuses. */
interface EnvelopeStatement {
  marked: boolean
  readonly codes: AuthDenialKind[]
  readonly hints: AuthDenialKind[]
  /** The `error` / `err` object and each `errors` item: records that must state a denial of their own. */
  readonly errors: Record<string, unknown>[]
}

/** An HTTP status slot value (`403`, `"403"`) as a number; `null` when it is no three-digit status. */
function statusNumberOf(v: unknown): number | null {
  if (typeof v === 'number') return v
  const text = typeof v === 'string' ? v.trim() : ''
  return text.length === 3 && [...text].every(c => c >= '0' && c <= '9') ? Number(text) : null
}

/** Reads one member into `out`; `false` when it contradicts a refusal, or may hold a record. */
function readMember(name: string, v: unknown, problem: boolean, out: EnvelopeStatement): boolean {
  const code = authDenialCodeKindOf(v)
  const token = typeof v === 'string' && isGenericFailureToken(v.trim())
  switch (name) {
    case 'ok':
    case 'success':
      out.marked ||= v === false
      return v === false
    case 'status':
    case 'statuscode':
    case 'httpstatus':
    case 'code':
    case 'errorcode': {
      // A lone code names no failure (`{ code: "FORBIDDEN" }` may be a row of a code catalogue); a failed status does.
      out.marked ||= name !== 'code' && name !== 'errorcode'
      const status = statusNumberOf(v)
      const hint = status === null ? null : httpAuthDenialKind(status)
      if (hint !== null) out.hints.push(hint)
      else if (code !== null) out.codes.push(code)
      else return token && name === 'status'
      return true
    }
    case 'type':
      if (code !== null) out.codes.push(code)
      return code !== null || token || problem
    case 'error':
    case 'err':
      if (isRecord(v)) out.errors.push(v)
      else if (code !== null) out.codes.push(code)
      else if (v !== true && (typeof v !== 'string' || classifyErrorCode(v) !== null)) return false
      out.marked ||= v !== ''
      return true
    case 'errors': {
      if (!Array.isArray(v) || !v.every(isRecord)) return false
      out.errors.push(...v)
      out.marked ||= v.length > 0
      return true
    }
    default:
      // Prose and correlation metadata: a scalar says nothing; a filled object or list may be the record itself.
      return typeof v !== 'object' || isEmptyMember(v)
  }
}

/** Every member of one error record through {@link readMember}; the refusing reading when the record is not bare. */
function statementOf(
  rec: Record<string, unknown>,
  problem: boolean,
): EnvelopeStatement | Exclude<TypedDenialEnvelope, { kind: 'clean_denial' }> {
  const out: EnvelopeStatement = { marked: false, codes: [], hints: [], errors: [] }
  const seen = new Set<string>()
  const entries = Object.entries(rec).map(([k, v]) => [foldMemberSeparators(k), v] as const)
  if (entries.some(([name, v]) => CARRIER_MEMBERS.has(name) && !isAbsent(v)))
    return { kind: 'partial_data' }
  for (const [name, v] of entries) {
    if (seen.has(name)) return { kind: 'untyped' } // `code` beside `Code`: two readings
    seen.add(name)
    if (CARRIER_MEMBERS.has(name)) continue
    if (!ENVELOPE_MEMBERS.has(name)) return { kind: 'untyped' }
    if (!problem && PROBLEM_ONLY_MEMBERS.has(name)) return { kind: 'untyped' }
    if (!isAbsent(v) && !readMember(name, v, problem, out)) return { kind: 'untyped' }
  }
  return out
}

/**
 * The bare JSON envelope grammar. The root names its failure (`ok: false`, a failed `status`, an `error` / `errors`
 * member); the root and its error records together spell at least one table code, each `errors` item its own; no slot
 * names another outcome; and no member is unmodeled, holds a structured value or carries a value. `title`, `path`,
 * `instance` and `timestamp` are also members of ordinary records (a failed job row), so they are admitted only under a
 * declared {@link PROBLEM_JSON} media type.
 */
function readEnvelope(json: Record<string, unknown>, problem: boolean): TypedDenialEnvelope {
  const root = statementOf(json, problem)
  if ('kind' in root) return root
  if (!root.marked) return UNTYPED
  const codes = [...root.codes]
  const hints = [...root.hints]
  for (const err of root.errors) {
    const read = statementOf(err, problem)
    if ('kind' in read) return read
    const silent = read.codes.length === 0 && (root.errors.length > 1 || root.codes.length === 0)
    if (silent || read.errors.length > 0) return UNTYPED
    codes.push(...read.codes)
    hints.push(...read.hints)
  }
  if (codes.length === 0) return UNTYPED
  const denial = [...codes, ...hints].includes('unauthenticated') ? 'unauthenticated' : 'forbidden'
  const codeBasis = codes.includes(denial) ? 'table_code' : 'transport_status_hint'
  return Object.freeze({ kind: 'clean_denial', denial, grammar: 'envelope', codeBasis })
}

function readGraphql(json: Record<string, unknown>): TypedDenialEnvelope {
  if (!Object.keys(json).every(k => GRAPHQL_MEMBERS.has(k)) || !Array.isArray(json.errors))
    return UNTYPED
  return isAbsent(json.data) ? protocolDenial(json.errors) : PARTIAL
}

function readTrpc(json: Record<string, unknown>): TypedDenialEnvelope {
  const keys = Object.keys(json)
  if (!keys.includes('error')) return UNTYPED
  if (keys.includes('result')) return PARTIAL
  return keys.length === 1 && isRecord(json.error) ? protocolDenial([json.error]) : UNTYPED
}

function readJsonRpc(json: Record<string, unknown>): TypedDenialEnvelope {
  if (!isAbsent(json.result)) return PARTIAL
  const has = (k: string): boolean => Object.hasOwn(json, k)
  // JSON-RPC 1.0 §1.2 names no version and always sends all three members, `result` `null` on an error.
  const versioned = has('jsonrpc') ? json.jsonrpc === '2.0' : has('result') && has('id')
  if (!versioned || !Object.keys(json).every(k => JSONRPC_MEMBERS.has(k))) return UNTYPED
  return isRecord(json.error) ? protocolDenial([json.error]) : UNTYPED
}

/** The one JSON reading `source` admits (`undefined`: a raw text with a repeated key, or no complete JSON). */
function readingOf(json: unknown, source: TypedDenialSource): unknown {
  if (source.kind === 'decoded_value') return json
  const wire = parseWireJsonText(source.bodyText)
  return wire.kind === 'unique' ? wire.value : undefined
}

/**
 * Classify one decoded `2xx` response body of a single operation, or one WebSocket record frame. The caller owns the
 * status: a per-item `207` / `208` never credits a whole-request refusal.
 */
export function classifyTypedDenialEnvelope(
  transport: ProtocolTransport,
  json: unknown,
  source: TypedDenialSource = DECODED_VALUE,
): TypedDenialEnvelope {
  const value = readingOf(json, source)
  if (!isRecord(value)) return UNTYPED
  switch (transport) {
    case 'graphql':
      return readGraphql(value)
    case 'trpc':
      return readTrpc(value)
    case 'jsonrpc':
      return readJsonRpc(value)
    case 'rest':
    case 'ws':
      return source.kind === 'raw_reply'
        ? readEnvelope(value, hasMediaType({ 'content-type': source.contentType }, PROBLEM_JSON))
        : UNTYPED
    case 'socketio':
    case 'next-action':
      return UNTYPED
  }
}
