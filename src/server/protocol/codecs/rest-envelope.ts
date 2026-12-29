/**
 * C107-W0 structured error-envelope grammar (R3-05 confirmation kernel): the HTTP-200 JSON envelope outcome decoder
 * shared by the REST codec (`source: 'envelope'`) and WebSocket frame members (`source: 'frame'`).
 *
 * The grammar reads envelope member names through {@link ENVELOPE_SLOT_FOLD} (case-insensitive, an exact-case member
 * wins, a colliding variant keeps the error signal), so PascalCase `{ Success: false, Data: { ... } }` is an error
 * envelope, never `ok`. The decoded {@link EnvelopeOutcome} keeps `opaque_error` (a bare `{ code: 40001, msg }` with no
 * substantive data) apart from a classified hit: the `opaque_error` arm carries no hit, so it can never mint a denial or
 * a denial reason. The transport owns the code / message / error-object classifiers ({@link EnvelopeClassifiers}), so
 * this module stays a leaf. Pure, synchronous, zero I/O.
 */
import { isBareEnvelope, isEmptyMember } from '../../core/http/wire-failure-token.ts'
import type { OutcomeFacts, TargetOutcome } from '../operation-types.ts'
import { type EnvelopeHit, hitFacts } from '../wire-error.ts'

/** Where the envelope was read: an HTTP response body (`envelope`) or a WebSocket frame member (`frame`). */
export type EnvelopeOutcomeSource = 'envelope' | 'frame'

/**
 * Decoded error-envelope outcome; `opaque_error` is structurally hit-less (never a typed authorization code). R3-05
 * `prose_only`: a bare, payload-free envelope whose only content is message prose that no table code classifies
 * (`{ message: "..." }`). Prose is never searched for denial words, so it is neither a hit nor a failure here: the
 * transport that knows the operation decides (a read's answer is the resource, so a prose-only read is no clean `ok`).
 */
export type EnvelopeOutcome<S extends EnvelopeOutcomeSource = EnvelopeOutcomeSource> =
  | { readonly kind: 'none'; readonly source: S }
  | { readonly kind: 'classified'; readonly source: S; readonly hit: EnvelopeHit }
  /**
   * QA-5A51-A (c60-d2fd53434a): an HTTP-body (`envelope`) refusal hit (`denied` / `not_found`) beside a substantive
   * record member (`{ id, error: { code: 'FORBIDDEN' } }`). Veto polarity: the protocol decode keeps the refusal reading
   * ({@link envelopeFailureOf}, so the served record is never read as `ok` or partial data). Credit polarity: the
   * kernel's typed fold reads it through {@link envelopeServesRecord} as a non-refusal `error` (never a refusal credit).
   * A refusal only an alias member states (`errorCode: 'FORBIDDEN'`, {@link aliasOutcome}) reads the same way.
   */
  | { readonly kind: 'mixed'; readonly source: S; readonly hit: EnvelopeHit }
  | { readonly kind: 'opaque_error'; readonly source: S }
  | { readonly kind: 'prose_only'; readonly source: S }

/** Transport-owned classifiers the envelope grammar reads its members through. */
export interface EnvelopeClassifiers {
  readonly code: (code: unknown) => TargetOutcome | null
  readonly text: (text: unknown) => TargetOutcome | null
  /** True when one error object carries a recognized structured code, status, or message. */
  readonly recognizedError: (err: unknown) => boolean
  readonly worstErrorHit: (errs: readonly unknown[]) => EnvelopeHit
  readonly substantive: (value: unknown) => boolean
  readonly failureToken: (token: string) => boolean
}

// @syntactic-regex: wire-grammar RFC 9457 §3 — JSON error-envelope member names (+ common serializers), not a wordlist
const ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'status',
  'statusCode',
  'code',
  'message',
  'msg',
  'error',
  'errors',
  'error_description',
  'detail',
  'details',
  'reason',
  'title',
  'type',
  'instance',
  'success',
  'ok',
  'data',
  'timestamp',
  'path',
  'requestId',
  'traceId',
  'correlationId',
])
const FALSY_ERROR_VALUES: readonly unknown[] = [undefined, null, false, '', 0, '0', 'false']
/** Lower-cased envelope member name -> canonical member (`Success` / `SUCCESS` -> `success`). */
export const ENVELOPE_SLOT_FOLD: ReadonlyMap<string, string> = new Map(
  [...ENVELOPE_KEYS].map(k => [k.toLowerCase(), k]),
)
/** Case- and `_` / `-`-insensitive member name (`correlation_id`, `Trace-Id`, `requestId` -> `correlationid`, ...). */
const foldMemberSeparators = (k: string): string =>
  k.toLowerCase().replaceAll('_', '').replaceAll('-', '')
const ENVELOPE_SEPARATOR_FOLD: ReadonlySet<string> = new Set(
  [...ENVELOPE_KEYS].filter(k => k !== 'data').map(foldMemberSeparators),
)
const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/**
 * K1-REST-HTTP200-ENVELOPE-METADATA: a scalar under a separator spelling of an envelope member (`correlation_id`,
 * `request_id`, `trace_id`) is envelope metadata, never payload; it only keeps bareness (classification still reads
 * the canonical members alone, so a `status_code` scalar never mints an outcome). R3-05: the payload member `data` has
 * no metadata spelling (`data_` / `_data` stay payload), else a 2xx denial is minted over a body carrying the resource.
 */
const isScalarEnvelopeMetadata = (k: string, v: unknown): boolean =>
  (typeof v === 'string' || typeof v === 'number') &&
  ENVELOPE_SEPARATOR_FOLD.has(foldMemberSeparators(k))

/**
 * Integer app code in the HTTP 4xx/5xx family (`403`, `40001`, `50008`: leading three digits are an error status), the
 * structural grammar of `{ code, msg }` envelopes on HTTP 200; `0`, `200`, `20000`, `1001` stay success-shaped.
 */
const isHttpErrorFamilyCode = (code: unknown): boolean =>
  typeof code === 'number' &&
  Number.isSafeInteger(code) &&
  code >= 400 &&
  (String(code)[0] === '4' || String(code)[0] === '5')

type ErrorEnvelopeKind = Exclude<EnvelopeOutcome['kind'], 'mixed'>

/**
 * Kind of a JSON object as an error envelope (`success:false`, `ok:false`, truthy `error` other than `0`/`"0"`, non-empty
 * `errors`). `status` / `code` / `message` markers count only on a bare envelope, so `{ id, owner, status: "denied" }` stays ok;
 * a bare `{ code: 40001, msg }` with no substantive `data` is `opaque_error` ({@link isHttpErrorFamilyCode}): always
 * `error`, never classified, so its `type` / `status` / `detail` / `reason` siblings cannot mint a 2xx denial (R3-05).
 */
function errorEnvelopeKind(
  json: Record<string, unknown>,
  cls: EnvelopeClassifiers,
): ErrorEnvelopeKind {
  const kind = (isError: boolean): ErrorEnvelopeKind => (isError ? 'classified' : 'none')
  if (json.success === false || json.ok === false) return 'classified'
  if (!FALSY_ERROR_VALUES.includes(json.error)) return 'classified'
  // A non-envelope key breaks bareness only when it carries payload (`{ code: 403, message, result: null }` stays bare).
  const bare = Object.entries(json).every(
    ([k, v]) => ENVELOPE_KEYS.has(k) || isScalarEnvelopeMetadata(k, v) || !cls.substantive(v),
  )
  if (Array.isArray(json.errors) && json.errors.length > 0)
    return kind(bare || json.errors.some(e => cls.recognizedError(e)))
  if (!bare) return 'none'
  if (
    (typeof json.status === 'number' && json.status >= 400) ||
    (typeof json.statusCode === 'number' && json.statusCode >= 400)
  )
    return 'classified'
  if (
    typeof json.status === 'string' &&
    (cls.code(json.status) !== null || cls.failureToken(json.status))
  )
    return 'classified'
  if (cls.substantive(json.data)) return 'none'
  if ((cls.code(json.code) ?? cls.text(json.message ?? json.msg)) !== null) return 'classified'
  if (![json.message, json.msg].some(m => typeof m === 'string' && m.trim() !== '')) return 'none'
  return isHttpErrorFamilyCode(json.code) ? 'opaque_error' : 'prose_only'
}

/**
 * pmr-3bbb51bf93ce: the envelope grammar reads member names case-insensitively (`Error`, `Errors`: PascalCase / upper
 * serializers), and it reads a non-empty `errors` field-to-messages map (Rails / ActiveModel) as its error list. An
 * exact-case member wins over a case variant. A variant that collides with another variant fails closed: it keeps the
 * error signal (`false` for `success` / `ok`, otherwise a value that is not falsy).
 */
function envelopeMembers(json: Record<string, unknown>): Record<string, unknown> {
  const view = Object.create(null) as Record<string, unknown> // own `__proto__` stays a member
  for (const [k, v] of Object.entries(json)) {
    const canon = ENVELOPE_SLOT_FOLD.get(k.toLowerCase()) ?? k
    if (canon === k || !Object.hasOwn(json, canon))
      if (!Object.hasOwn(view, canon) || variantSignalsError(canon, view[canon], v)) view[canon] = v
  }
  if (isRecord(view.errors)) view.errors = Object.values(view.errors)
  return view
}

/** R3-05: on a case-variant collision the incoming value replaces the kept one only when it carries the error signal. */
const variantSignalsError = (canon: string, kept: unknown, next: unknown): boolean =>
  canon === 'success' || canon === 'ok' ? next === false : FALSY_ERROR_VALUES.includes(kept)

/** Separator-folded serializer alias -> the envelope member it spells (`errorCode` / `error_code` -> `code`). */
// @syntactic-regex: wire-grammar RFC 9457 §3 — serializer spellings of JSON error-envelope member names, not a wordlist
const ENVELOPE_ALIASES: ReadonlyMap<string, string> = new Map([
  ['errorcode', 'code'],
  ['errormessage', 'message'],
  ['httpstatus', 'statusCode'],
  ['err', 'error'],
])
const aliasOf = (k: string): string | undefined => ENVELOPE_ALIASES.get(foldMemberSeparators(k))
const isRefusalHit = (hit: EnvelopeHit): boolean =>
  hit.outcome === 'denied' || hit.outcome === 'not_found'
const sameRefusal = (a: EnvelopeHit, b: EnvelopeHit): boolean =>
  a.outcome === 'denied' && b.outcome === 'denied'
    ? a.denial.kind === b.denial.kind
    : a.outcome === b.outcome

/** The envelope with each live alias member under the name it spells, and every alias as an error object of its own. */
function readAliases(env: Record<string, unknown>): {
  readonly view: Record<string, unknown>
  readonly aliases: readonly unknown[]
} {
  const aliases: unknown[] = []
  const canonical = (rec: Record<string, unknown>): Record<string, unknown> => {
    const out = Object.assign(Object.create(null), rec) as Record<string, unknown>
    for (const [k, v] of Object.entries(rec)) {
      const canon = aliasOf(k)
      if (canon === undefined || FALSY_ERROR_VALUES.includes(v)) continue
      delete out[k]
      out[canon] = v
      aliases.push(canon === 'error' ? v : { [canon]: v })
    }
    return out
  }
  const view = canonical(env)
  if (isRecord(view.error)) view.error = canonical(view.error)
  if (Array.isArray(view.errors))
    view.errors = view.errors.map(e => (isRecord(e) ? canonical(e) : e))
  return { view, aliases }
}

/** The envelope and every error object it holds. */
const errorsOf = (rec: Record<string, unknown>): readonly unknown[] => [
  rec,
  rec.error,
  ...(Array.isArray(rec.errors) ? rec.errors : []),
]

/**
 * The outcome an envelope states only once its alias members ({@link ENVELOPE_ALIASES}) are read, or `null` when its
 * canonical members decide alone.
 *
 * A refusal is VETO polarity: it stays `mixed`, so `{ status: 'error', errorCode: 'FORBIDDEN' }` is never served data, and
 * the hit names no code (basis `text`), so it is never a refusal credit either. Each alias is also read alone, so a dead
 * session it names wins over a canonical `FORBIDDEN`. Any other failure (`{ httpStatus: 500, errorMessage }`) reads as its
 * canonical spelling does, unless a record is served beside it (`{ id, owner, err: 'disk full' }` stays data).
 */
function aliasOutcome<S extends EnvelopeOutcomeSource>(
  json: Record<string, unknown>,
  env: Record<string, unknown>,
  source: S,
  cls: EnvelopeClassifiers,
): EnvelopeOutcome<S> | null {
  const { view, aliases } = readAliases(env)
  if (aliases.length === 0) return null
  const kind = errorEnvelopeKind(view, cls)
  if (kind === 'none') return null
  const own = errorEnvelopeKind(env, cls)
  const hit = cls.worstErrorHit([...errorsOf(env), ...errorsOf(view), ...aliases])
  if (kind === 'classified' && isRefusalHit(hit)) {
    if (own === 'classified' && sameRefusal(cls.worstErrorHit(errorsOf(env)), hit)) return null
    const refusal: EnvelopeHit =
      hit.outcome === 'denied'
        ? {
            outcome: 'denied',
            denial: { kind: hit.denial.kind, basis: 'transport_envelope' },
            basis: 'text',
          }
        : { outcome: hit.outcome, basis: 'text' }
    return { kind: 'mixed', source, hit: refusal }
  }
  if (own === 'classified' || own === 'opaque_error') return null
  if (carriesRecord(view, cls) || dropsRecord(json, env, cls)) return null
  return kind === 'classified' ? { kind, source, hit } : { kind, source }
}

/** Decode a JSON value as a structured error envelope read at `source` (`none` when it is not one). */
export function decodeEnvelopeOutcome<S extends EnvelopeOutcomeSource>(
  json: unknown,
  source: S,
  cls: EnvelopeClassifiers,
): EnvelopeOutcome<S> {
  if (!isRecord(json)) return { kind: 'none', source }
  const env = envelopeMembers(json)
  const alias = aliasOutcome(json, env, source, cls)
  if (alias !== null) return alias
  const kind = errorEnvelopeKind(env, cls)
  switch (kind) {
    case 'none':
    case 'opaque_error':
    case 'prose_only':
      return { kind, source }
    case 'classified': {
      const hit = cls.worstErrorHit(errorsOf(env))
      // A refusal hit (an `invalid` / `error` hit is never a refusal credit) beside a served record is `mixed`.
      return source === 'envelope' &&
        isRefusalHit(hit) &&
        (carriesRecord(env, cls) || dropsRecord(json, env, cls))
        ? { kind: 'mixed', source, hit }
        : { kind, source, hit }
    }
  }
}

/** The members that carry the refusal hit itself (its error object / error list), never a served record. */
const isFailureCarrier = (k: string): boolean => k === 'error' || k === 'errors'
/**
 * The envelope carries a record: a substantive `data` payload member; a substantive structured (object / array) value
 * under any other envelope-grammar member but the failure carriers (c60-dc4b0b2759: `details` / `detail` / `reason` /
 * ... may hold the served record whatever the envelope declares: the grammar names a member, never makes a structured
 * value metadata); or, unless the envelope declares its own failure (`ok: false` / `success: false`: its other members
 * are that failure's metadata, e.g. a lockout countdown or a challenge nonce), a substantive member outside the
 * envelope grammar (scalar separator metadata such as `request_id` excluded).
 */
const carriesRecord = (env: Record<string, unknown>, cls: EnvelopeClassifiers): boolean => {
  if (cls.substantive(env.data)) return true
  const declared = env.success === false || env.ok === false
  return Object.entries(env).some(([k, v]) => {
    if (isFailureCarrier(k) || !cls.substantive(v)) return false
    if (ENVELOPE_KEYS.has(k)) return typeof v === 'object' && v !== null
    return !declared && !isScalarEnvelopeMetadata(k, v)
  })
}

/**
 * c60-94843e8634: a case-variant member the fold dropped (an exact-case member wins: `{ data: null, Data: { .. } }`)
 * still served what it holds, so a dropped structured substantive value is a record (a dropped failure carrier is a
 * second error object, never a record).
 */
const dropsRecord = (
  json: Record<string, unknown>,
  env: Record<string, unknown>,
  cls: EnvelopeClassifiers,
): boolean =>
  Object.entries(json).some(([k, v]) => {
    const canon = ENVELOPE_SLOT_FOLD.get(k.toLowerCase()) ?? k
    if (isFailureCarrier(canon) || env[canon] === v) return false
    return typeof v === 'object' && v !== null && cls.substantive(v)
  })

/**
 * The JSON body of a failed reply still serves a record beside its error members, in either spelling of them. A record may
 * be spread flat beside `success: false`, so a declared failure hides no member here (unlike {@link carriesRecord}).
 */
export function servesRecordBesideFailure(json: unknown, cls: EnvelopeClassifiers): boolean {
  if (!isRecord(json)) return false
  const env = envelopeMembers(json)
  const undeclared = { ...readAliases(env).view, success: undefined, ok: undefined }
  return carriesRecord(undeclared, cls) || dropsRecord(json, env, cls)
}

const slotOf = (k: string): string | undefined => ENVELOPE_SLOT_FOLD.get(k.toLowerCase())
/** An error / error-list member name in any case (`Error`, `ERRORS`). */
export const isErrorMember = (k: string): boolean => isFailureCarrier(slotOf(k) ?? k)
/** The record carries a live error member (`error` / `Errors`: any case, neither falsy nor empty). */
const declaresError = (rec: Record<string, unknown>): boolean =>
  Object.entries(rec).some(
    ([k, v]) => isErrorMember(k) && !FALSY_ERROR_VALUES.includes(v) && !isEmptyMember(v),
  )
const declaresFailure = (rec: Record<string, unknown>): boolean =>
  Object.entries(rec).some(
    ([k, v]) => v === false && (slotOf(k) === 'ok' || slotOf(k) === 'success'),
  )

/**
 * WCC-05: the data a JSON body serves beside its error members, or `undefined` when no record at any depth carries one.
 * An error record, and any bare envelope ({@link isBareEnvelope}), keeps only its `data` member and the members the
 * envelope grammar does not name, so error objects and `message` / `detail` prose never read as data. A record that also
 * declares its own failure (`ok: false`) keeps no scalar beside `data` either (a retry countdown is failure metadata).
 * Iterative and total. An own `__proto__` member stays a data member.
 */
export function dataBesideError(json: unknown): unknown {
  const memo = new Map<object, object>()
  const work: (readonly [object, object])[] = []
  let beside = false
  const copy = (v: unknown): unknown => {
    if (typeof v !== 'object' || v === null) return v
    const seen = memo.get(v)
    if (seen) return seen
    const out = Array.isArray(v) ? [] : {}
    memo.set(v, out)
    work.push([v, out])
    return out
  }
  const root = copy(json)
  for (let w = work.pop(); w; w = work.pop()) {
    const [src, out] = w
    const errored = isRecord(src) && declaresError(src)
    const enveloped = errored || (isRecord(src) && isBareEnvelope(src))
    const declared = isRecord(src) && declaresFailure(src)
    if (errored) beside = true
    for (const [k, v] of Object.entries(src)) {
      const named = slotOf(k) !== 'data' && isBareEnvelope({ [k]: v })
      const metadata = declared && slotOf(k) !== 'data' && typeof v !== 'object'
      if (enveloped && (named || metadata)) continue
      Object.defineProperty(out, k, {
        value: copy(v),
        enumerable: true,
        writable: true,
        configurable: true,
      })
    }
  }
  return beside ? root : undefined
}

/** Unclassified envelope (`opaque_error`): `error` with no reason (the legacy `worstErrorHit([])` shape). */
const OPAQUE_ERROR_HIT: EnvelopeHit = Object.freeze({ outcome: 'error', basis: 'text' })

/**
 * The envelope's outcome hit (`null` for `none` / `prose_only`); `opaque_error` is `error` and never carries a reason.
 * A `mixed` envelope keeps its hit here (status-free readers); only {@link envelopeFailureOf} decides the served answer.
 */
export function envelopeHitOf(o: EnvelopeOutcome): EnvelopeHit | null {
  switch (o.kind) {
    case 'none':
    case 'prose_only':
      return null
    case 'opaque_error':
      return OPAQUE_ERROR_HIT
    case 'classified':
    case 'mixed':
      return o.hit
  }
}

/**
 * Codec failure of a decoded envelope (`null` for `none` / `prose_only`): a denial rides only on a classified `denied`
 * hit; `opaque_error` is a plain `error` (never a standalone denial). A `mixed` envelope keeps its refusal reading here
 * (veto polarity); only {@link envelopeServesRecord} withholds its refusal credit.
 */
export function envelopeFailureOf(o: EnvelopeOutcome): OutcomeFacts | null {
  const hit = envelopeHitOf(o)
  return hit === null ? null : hitFacts(hit)
}

/** QA-5A51-A: the envelope is a refusal hit beside a served record (`mixed`): a refusal it may veto with, never credit. */
export const envelopeServesRecord = (o: EnvelopeOutcome): boolean => o.kind === 'mixed'
