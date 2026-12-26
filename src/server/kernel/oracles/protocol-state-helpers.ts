/**
 * Shared pure primitives for the `protocol-state` custody oracle: sync, zero-I/O, no clock/randomness/regex/
 * mutable state. Exchanges are host-recorded facts; wire statuses are classified only via `TypedOutcome`.
 * C60-1FILE-PROTOCOL-STATE-HELPERS: host sequence / order and request bodies are read only through sealed
 * `EvidenceView`s (`ledger`, `sealedBody`); this module never reads a raw custody field.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type {
  EvidenceView,
  HostOrderRelation,
  ProtocolStateSealExchange,
  TimelineEpoch,
  WindowPlacement,
} from '../evidence-view/types.ts'
import { asJson, canonicalJson } from '../support/json-leaves.ts'
import { CRUD_MUTATION_METHODS } from '../../core/http/crud-methods.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  statusReadingAdmits,
  type OutcomePolarity,
} from '../support/typed-outcome.ts'
import {
  envelopeReadingAdmits,
  failureServesPartialData,
  isStructuredFailure,
  multipartFields,
  okReading,
  readEnvelope,
  type EnvelopeReading,
  type FormFields,
  type OkReading,
  type SealedRequestBody,
} from '../support/protocol-state-arms-view.ts'
import { burstOverlaps, type OverlapArm } from '../support/protocol-state-fresh-state.ts'
import { isUnsettledWriteStatus } from '../support/unsettled-write.ts'
import { RESERVED_PROTO_KEYS } from '../../core/js/proto-keys.ts'

// Moved below the EvidenceView seal (`v8-family-evidence.ts` imports `canonicalJson`; the seal imports it).
export { asJson, canonicalJson }
// c60-7ae2b573b2: the family's one typed 2xx reading (`whole_ok` / per-item `multi_status` / `not_ok`).
export { okReading, type OkReading }
// c60-ebbb1d7765: the family's one structured-failure reading (a batch array carries one when any item does).
export { failureServesPartialData, isStructuredFailure }

/** Host-recorded CSRF token state presented on a mutating request (never parsed from headers here). */
export type CsrfTokenState = 'valid' | 'missing' | 'mismatched'

/** One host-recorded exchange (control, probe, or readback arm). */
export interface ProtocolExchange {
  readonly exchangeId: string
  /** Host transcript sequence (strictly increasing in wall order). */
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly requestJson?: unknown
  readonly responseJson?: unknown
  /** Host persona bound to the presented credential; `null` = anonymous (no credential presented). */
  readonly principalId?: string | null
  /** Host-computed digest of the presented bearer/session credential; `null` = none presented. */
  readonly credentialFingerprint?: string | null
  readonly csrfToken?: CsrfTokenState | null
  /** Host-recorded `Origin` request header value; `null` = not sent. */
  readonly requestOrigin?: string | null
  /** Host-recorded credential carrier: only browser-ambient `cookie` credentials are CSRF-reachable. */
  readonly credentialCarrier?: 'cookie' | 'header' | null
  /** Host-measured monotonic offsets (ms) for concurrency proofs. */
  readonly startedAtMs?: number | null
  readonly endedAtMs?: number | null
}

export type ProtocolStateOracleId =
  | 'jwt_oauth_bypass'
  | 'csrf_bypass'
  | 'serial_twin_race'
  | 'mixed_op_race'
  | 'authority_twin_mass_assign'
  | 'step_up_bypass'
  | 'forced_session_invalidation'
  | 'credential_redemption'
  | 'prerequisite_omission'
  | 'protocol_state'

export interface ProtocolStateVerdict {
  readonly confirmed: boolean
  readonly oracleId: ProtocolStateOracleId
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
}

export type Obj = Record<string, unknown>
export type JsonPath = readonly string[]

/** Thrown-free rejection carrier: evaluators return `Reject` from checks and short-circuit on it. */
export interface Reject {
  readonly rejectedBy: string
  readonly need: string
  readonly reason: string
}

export const reject = (rejectedBy: string, need: string, reason: string): Reject => ({
  rejectedBy,
  need,
  reason,
})
export const isReject = (v: unknown): v is Reject =>
  typeof v === 'object' && v !== null && typeof (v as Reject).rejectedBy === 'string' && 'need' in v

export function rejectVerdict(
  oracleId: ProtocolStateOracleId,
  r: Reject,
  evidence: Obj = {},
): ProtocolStateVerdict {
  return Object.freeze({
    confirmed: false,
    oracleId,
    reason: r.reason,
    rejectedBy: `${oracleId}_${r.rejectedBy}`,
    missingEvidence: Object.freeze([r.need]),
    evidence: Object.freeze({ ...evidence }),
  })
}

export function confirmVerdict(
  oracleId: ProtocolStateOracleId,
  reason: string,
  evidence: Obj,
): ProtocolStateVerdict {
  return Object.freeze({
    confirmed: true,
    oracleId,
    reason,
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({ ...evidence }),
  })
}

/** Rejection table entry per code: `[missingEvidence, human-facing reason]`. */
export type RejectTable<C extends string> = Readonly<Record<C, readonly [string, string]>>
export type Fail<C extends string> = (r: C | Reject, ev?: Obj) => ProtocolStateVerdict

/** Binds an oracle id + rejection table into a compact fail-closed verdict builder. */
export function makeFail<C extends string>(
  oracleId: ProtocolStateOracleId,
  table: RejectTable<C>,
): Fail<C> {
  return (r, ev = {}) =>
    rejectVerdict(
      oracleId,
      typeof r === 'string' ? { rejectedBy: r, need: table[r][0], reason: table[r][1] } : r,
      ev,
    )
}

const KNOWN_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])
const MAX_JSON_DEPTH = 12

export const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
export const isAuthDenied = (status: number | null | undefined): boolean =>
  outcomeIsAuthDenial(foldStatus(status))
export const isPrototypeSegment = (seg: string): boolean => RESERVED_PROTO_KEYS.has(seg)

/** Canonical request target: lower-cased http(s) origin, upper-cased method, normalized path (query dropped). */
export interface Target {
  readonly origin: string
  readonly method: string
  readonly path: string
}

export function normalizeProtocolOrigin(raw: unknown): string | null {
  const t = cleanStr(raw)
  if (!t) return null
  let u: URL
  try {
    u = new URL(t)
  } catch {
    return null
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null
  if (!u.hostname || u.username || u.password || u.search || u.hash) return null
  if (u.pathname !== '/' && u.pathname !== '') return null
  return u.origin.toLowerCase()
}

/** Path segments of a request target or route template (query dropped, one trailing slash folded). */
export function pathSegments(t: string): string[] {
  const q = t.indexOf('?')
  const segs = (q >= 0 ? t.slice(0, q) : t).split('/').slice(1)
  if (segs.length > 1 && segs[segs.length - 1] === '') segs.pop()
  return segs
}
export const normalizeMethod = (v: unknown): string => cleanStr(v).toUpperCase()

function normalizePath(raw: unknown): string | null {
  const t = typeof raw === 'string' ? raw : ''
  if (!t.startsWith('/') || t.startsWith('//') || t.includes('#') || t.includes('\\')) return null
  for (const ch of t) if (ch.charCodeAt(0) <= 0x20 || ch.charCodeAt(0) === 0x7f) return null
  const segs = pathSegments(t)
  if (segs.some(s => s === '.' || s === '..' || (s === '' && segs.length > 1))) return null
  return `/${segs.join('/')}`
}

// ===== C60: sealed host-sequence ledger =====

const LEDGER_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-ledger' })
/** The host ledger origin: completion seq `0` is the first host exchange, so a sequenced arm is provably after it. */
const ORIGIN_ARM: ProtocolStateSealExchange = Object.freeze({
  exchangeId: 'origin',
  seq: -1,
  method: 'GET',
  pathAndQuery: '/',
  status: 0,
})

/** Index-addressed order over sealed records (an index the seal left out orders and places nothing). */
interface Ledger {
  /** Sealed and provably after the ledger origin (seq ledger only: stamped arms never order against the origin). */
  readonly sequenced: (i: number) => boolean
  readonly order: (i: number, j: number) => HostOrderRelation
  readonly placeIn: (i: number, open: number, close: number) => WindowPlacement
}

/**
 * Seals each record whole (re-keyed `a<i>`; only the seal reads its `seq` and `[sentOrder, doneOrder]` stamps) under
 * `legacy_host_window` custody; the request / response planes stay out (order only). `stamps: false` drops the stamps,
 * so `order` is the completion-seq relation (`concurrent` between two sealed arms = the same host seq); `stamps: true`
 * keeps them, so a straddling, half-stamped or mixed-stamp pair is never ordered (`host-window.ts` polarity).
 */
function ledger(xs: readonly unknown[], stamps: boolean): Ledger {
  // An unsequenced record is admitted as-is: the seal leaves it out (`exchange_unsealable`), it never gains a seq.
  const arm = (x: unknown, i: number) =>
    ({
      ...(x as object),
      exchangeId: `a${i}`,
      method: 'GET',
      pathAndQuery: '/',
      status: 0,
      origin: null,
      requestHeaders: null,
      requestBody: undefined,
      requestJson: undefined,
      responseHeaders: null,
      responseBody: undefined,
      responseJson: undefined,
      ...(stamps ? {} : { sentOrder: null, doneOrder: null }),
    }) as ProtocolStateSealExchange
  const view = sealLiveEvidenceView({
    kind: 'protocol_state_arms',
    epoch: LEDGER_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [ORIGIN_ARM, ...xs.map(arm)],
  })
  const refOf = (id: string): AttestedExchangeRef | null => {
    const r = view.ref(id)
    return 'kind' in r ? null : r
  }
  const origin = refOf(ORIGIN_ARM.exchangeId)
  const refs = xs.map((_, i) => refOf(`a${i}`))
  return {
    sequenced: i => !!origin && !!refs[i] && view.order(origin, refs[i]) === 'before',
    order: (i, j) => {
      const [a, b] = [refs[i], refs[j]]
      return a && b ? view.order(a, b) : 'unordered'
    },
    placeIn: (i, o, c) => {
      const [x, open, close] = [refs[i], refs[o], refs[c]]
      return x && open && close ? view.placeIn(x, { open, close }) : 'unplaced'
    },
  }
}

const outside = (at: WindowPlacement): boolean => at === 'before' || at === 'after'

/** Returns the canonical target of a well-formed exchange, or `null` when any custody field is malformed. */
export function targetOf(ex: ProtocolExchange | null | undefined): Target | null {
  if (!ex || typeof ex !== 'object') return null
  if (!cleanStr(ex.exchangeId) || !ledger([ex], false).sequenced(0)) return null
  const origin = normalizeProtocolOrigin(ex.origin)
  const method = normalizeMethod(ex.method)
  const path = normalizePath(ex.pathAndQuery)
  if (!origin || !path || !KNOWN_METHODS.has(method)) return null
  return { origin, method, path }
}

export const sameTarget = (a: Target, b: Target): boolean =>
  a.origin === b.origin && a.method === b.method && a.path === b.path
export const isMutating = (t: Target): boolean => CRUD_MUTATION_METHODS.has(t.method)

/** Every exchange id and seq across the arms is unique (no arm reuses another arm's recorded exchange). */
export function armsDistinct(arms: readonly ProtocolExchange[]): boolean {
  const ids = new Set(arms.map(a => cleanStr(a.exchangeId)))
  if (ids.size !== arms.length) return false
  // C60: an unsequenced arm has no host seq to be distinct by (fail closed).
  const seq = ledger(arms, false)
  return arms.every(
    (_, i) => seq.sequenced(i) && arms.every((_, j) => j <= i || seq.order(i, j) !== 'concurrent'),
  )
}

/**
 * Accepted write/read: a whole `2xx` (never a per-item `207 Multi-Status`) and no structured failure envelope.
 * @deprecated c60-94843e8634 Hop 2: no declared polarity (read as credit and as veto); ask {@link accepted}.
 */
export const isAccepted = (ex: ProtocolExchange): boolean =>
  okReading(ex.status) === 'whole_ok' && !isStructuredFailure(ex.responseJson)

/**
 * c60-94843e8634 (Leak 8): THE polarity-typed acceptance reading over the status and envelope readings. `credit`
 * ("accepted as a whole") needs a whole `2xx` whose envelope reads `clean`; `veto` ("may have been accepted") holds
 * on any per-item `207` / `208` and on a whole `2xx` whose envelope is no exact data-free refusal.
 */
export function accepted(ex: ProtocolExchange, polarity: OutcomePolarity): boolean {
  const status = okReading(ex.status)
  if (!statusReadingAdmits(status, polarity)) return false
  return status === 'multi_status' || envelopeReadingAdmits(readEnvelope(ex.responseJson), polarity)
}

/** c60-94843e8634: an envelope with one reading (no partial data, no second reading). */
const oneReading = (r: EnvelopeReading): boolean => r === 'clean' || r === 'whole_failure'
/**
 * Semantic refusal (2xx failure envelope, conflict/validation, denial, gone): never throttle / 5xx / auth noise.
 * P0 925732f11620: never a per-item `207` (`multi_status`, any envelope: any item may have succeeded), so a serial
 * control twin is never read as having enforced a limit off arms the whole-ok credit count skipped. c60-ebbb1d7765: nor
 * a whole-2xx mixed / partial batch (items succeeded beside the failure envelope), nor (c60-94843e8634) a two-reading
 * envelope (`readEnvelope` `ambiguous`: a case-variant failure member, an object-wrapped batch with a failure slot).
 */
export const isSemanticRefusal = (ex: ProtocolExchange): boolean =>
  (okReading(ex.status) === 'whole_ok' && oneReading(readEnvelope(ex.responseJson))) ||
  ['refused', 'forbidden', 'not_found'].includes(foldStatus(ex.status).kind)

const hasOwn = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k)

/** Own-property path read (never walks real prototypes); `found: false` when any segment is absent. */
export function readPath(root: unknown, path: JsonPath): { found: boolean; value: unknown } {
  let cur = asJson(root)
  if (path.length === 0 || path.length > MAX_JSON_DEPTH) return { found: false, value: undefined }
  for (const seg of path) {
    if (cur === null || typeof cur !== 'object' || !hasOwn(cur, seg)) {
      return { found: false, value: undefined }
    }
    cur = (cur as Obj)[seg]
  }
  return { found: true, value: cur }
}

export type Scalar = string | number | boolean

export const isScalar = (v: unknown): v is Scalar =>
  typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))

/** One node of a leaf walk: its key and its parent (a path is materialized only for a hit). */
interface WalkNode {
  readonly value: unknown
  readonly key: string
  readonly parent: WalkNode | null
}
const pathOf = (at: WalkNode): JsonPath => {
  const out: string[] = []
  for (let n = at; n.parent !== null; n = n.parent) out.push(n.key)
  return out.reverse()
}
/**
 * Exact segment tuples of every own-property leaf strictly equal to `needle`, in document order (a `.` inside a key stays
 * one segment). The whole decoded tree is walked with an explicit stack: a parsed document is finite, so no depth ceiling.
 */
export function leafSegmentPathsEqual(root: unknown, needle: Scalar): readonly JsonPath[] {
  const out: JsonPath[] = []
  const stack: WalkNode[] = [{ value: asJson(root), key: '', parent: null }]
  for (let at = stack.pop(); at !== undefined; at = stack.pop()) {
    const { value } = at
    if (isScalar(value)) {
      if (value === needle) out.push(pathOf(at))
      continue
    }
    if (value === null || typeof value !== 'object') continue
    for (const key of Object.keys(value).reverse())
      stack.push({ value: (value as Obj)[key], key, parent: at })
  }
  return out
}
/** {@link leafSegmentPathsEqual} as dot-joined display paths (`$` = the root); never split one back into segments. */
export const leafPathsEqual = (root: unknown, needle: Scalar): string[] =>
  leafSegmentPathsEqual(root, needle).map(
    p => p.reduce((at, k) => (at ? `${at}.${k}` : k), '') || '$',
  )

/** Probe-body custody reject codes for the restricted write (`authority_twin_mass_assign`). */
export const PROBE_BODY_REJECTS = {
  probe_missing_restricted_field: [
    'restricted_field_in_probe',
    'Probe lacks the restricted value.',
  ],
  probe_restricted_field_unobserved: [
    'restricted_field_in_probe',
    'Probe body unobserved (lossy / repeated-key / cut); never refutes.',
  ],
  probe_canary_not_isolated: [
    'isolated_pollution_canary',
    'Probe carries the pollution canary outside the polluting path (body, target or headers).',
  ],
} as const

/** Probe write plus its host-recorded request headers (query-param / header field carriers). */
type ProbeWrite = ProtocolExchange & {
  /** `null` = the host did not record the header plane (never equal to anything); absent = none sent. */
  readonly requestHeaders?: Readonly<Record<string, string>> | null
}

/** R3-05: the canary rides the request target (raw or percent/`+`-decoded) or a header; malformed escapes fail closed. */
function carriedOutsideBody(probe: ProbeWrite, canary: string): boolean {
  let decoded: string
  try {
    decoded = decodeURIComponent(probe.pathAndQuery.split('+').join(' '))
  } catch {
    return true
  }
  const hs = Object.entries(probe.requestHeaders ?? {}).flat()
  const c = canary.toLowerCase()
  return [probe.pathAndQuery, decoded, ...hs].some(x => String(x).toLowerCase().includes(c))
}

/** Leaf or raw-body substring. */
export const carries = (v: string | number, root: unknown, raw?: string): boolean =>
  leafPathsEqual(root, v).length > 0 || (typeof v === 'string' && !!raw?.includes(v))

// ===== C60: sealed request body =====

const BODY_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-request-body' })
const BODY_ARM = 'body'

/** One request body as the sealed view shows it (raw wire text wins over the host's folded `requestJson` record). */
interface SealedBody {
  /** Raw wire text (`null` = no body sent, or a lossy record with no wire text). */
  readonly text: string | null
  /** The one decoded reading: JSON, else a single-`Content-Type` urlencoded form; `undefined` = none. */
  readonly value: unknown
  /** Exactly one reading exists: no lossy record, cut body, repeated JSON key or repeated form key. */
  readonly observed: boolean
  /** The body tagged by its wire encoding; a multipart form reads here only (its raw text stays the body's identity). */
  readonly body: SealedRequestBody
}

/** The single `Content-Type` of a sealed request (`''` when it is repeated or unrecorded). */
function contentTypeOf(view: EvidenceView, r: AttestedExchangeRef): string {
  const ct = view.wireHeaders(r, 'request', 'content-type')
  return 'kind' in ct || ct.length !== 1 ? '' : view.read(ct[0]!)
}
const isFormType = (type: string): boolean =>
  type.split(';')[0]!.trim().toLowerCase() === 'application/x-www-form-urlencoded'

/** Urlencoded form fields as own properties (a `__proto__` key stays data); `null` = a repeated key (two readings). */
export function formFields(text: string): FormFields | null {
  const fields: Record<string, string> = {}
  for (const [k, value] of new URLSearchParams(text)) {
    if (Object.hasOwn(fields, k)) return null
    Object.defineProperty(fields, k, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    })
  }
  return fields
}

/** Seals `ex` alone (whole record, re-keyed; order custody is irrelevant to a body) and reads its request body. */
function sealedBody(ex: ProbeWrite): SealedBody {
  const view = sealLiveEvidenceView({
    kind: 'protocol_state_arms',
    epoch: BODY_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [
      { ...ex, exchangeId: BODY_ARM, seq: 0, status: 0, sentOrder: null, doneOrder: null },
    ],
  })
  const r = view.ref(BODY_ARM)
  const none = { text: null, value: undefined }
  if ('kind' in r) return { ...none, observed: false, body: { kind: 'unobserved' } }
  const raw = view.rawBodyText(r, 'request')
  if ('kind' in raw) {
    const observed = raw.suffix === 'envelope_absent'
    return { ...none, observed, body: { kind: observed ? 'empty' : 'unobserved' } }
  }
  const text = view.read(raw)
  const walk = view.walkPayload(r, 'request', null)
  if (walk.kind !== 'unwalked') {
    const value = JSON.parse(text) as unknown
    return { text, value, observed: true, body: { kind: 'json', value } }
  }
  // A repeated JSON key or a cut body has two / no readings; any other non-JSON text is one opaque reading.
  const opaque = { text, value: undefined, body: { kind: 'unobserved' } } as const
  if (walk.fact.suffix !== 'json_malformed') return { ...opaque, observed: false }
  const type = contentTypeOf(view, r)
  if (isFormType(type)) {
    const fields = formFields(text)
    return fields === null
      ? { ...opaque, observed: false }
      : { text, value: fields, observed: true, body: { kind: 'form', fields } }
  }
  const parts = multipartFields(type, text)
  return parts === null
    ? { ...opaque, observed: true }
    : { text, value: undefined, observed: true, body: { kind: 'form', fields: parts } }
}

/**
 * Request body identity: decoded containers as canonical JSON, decoded scalars as their JSON text, other raw text
 * verbatim, `\u0000` for none; `null` when the sealed body is unobserved (never equal to anything: an unobserved body
 * credits no twin). R3-05: a decoded JSON string / `null` body never folds into the no-body marker (`canonicalJson`
 * re-parses strings), so two distinct scalar bodies, or a scalar body and none, never compare equal.
 */
function bodyText(ex: ProbeWrite): string | null {
  const b = sealedBody(ex)
  if (!b.observed) return null
  if (b.text === null) return '\u0000'
  if (b.value === undefined) return b.text
  return typeof b.value === 'object' && b.value !== null
    ? canonicalJson(b.value)
    : JSON.stringify(b.value)
}
const sameBody = (a: ProbeWrite, b: ProbeWrite): boolean => {
  const x = bodyText(a)
  return x !== null && x === bodyText(b)
}

/** Header-plane identity; `null` when the host recorded no header plane (c60-81a80963da: never folded into `{}`). */
const headersText = (ex: ProbeWrite): string | null =>
  ex.requestHeaders === null ? null : canonicalJson(ex.requestHeaders ?? {})

/** R3-05: the same request twice (raw target incl. query, body text and request headers); unrecorded headers never bind. */
export const sameRequest = (a: ProbeWrite, b: ProbeWrite): boolean => {
  const h = headersText(a)
  return a.pathAndQuery === b.pathAndQuery && sameBody(a, b) && h !== null && h === headersText(b)
}

/**
 * `requestText` with every verbatim JSON-escaped occurrence of `v` folded to one marker (twin identity modulo a
 * host-minted witness); `null` when `v` is empty, not carried verbatim, or the sealed body is unobserved.
 */
export function requestTextModulo(ex: ProbeWrite, v: string): string | null {
  const needle = JSON.stringify(v).slice(1, -1)
  const parts =
    needle && bodyText(ex) !== null && headersText(ex) !== null ? requestText(ex).split(needle) : []
  return parts.length > 1 ? parts.join('\u0002') : null
}

/** An unobserved plane's identity: unique per exchange id, so two unobserved bodies / header planes never compare equal. */
const unobserved = (ex: ProbeWrite): string => `\u0003${cleanStr(ex.exchangeId)}`

/** Canonical request identity: origin, method, raw target incl. query, body text, headers, principal, credential. */
export const requestText = (ex: ProbeWrite): string =>
  JSON.stringify([
    ex.origin,
    ex.method,
    ex.pathAndQuery,
    bodyText(ex) ?? unobserved(ex),
    headersText(ex) ?? unobserved(ex),
    principal(ex),
    fingerprint(ex),
  ])

/**
 * R3-05: `v` rides the exchange's own request (raw body text or its decoded reading, raw or decoded target, header),
 * case-insensitively. Raw text is scanned even when it has two readings: presence is observed either way.
 */
export function requestCarries(ex: ProbeWrite, v: string): boolean {
  const c = JSON.stringify(v).slice(1, -1).toLowerCase()
  const b = sealedBody(ex)
  const bodies = [b.text ?? '', canonicalJson(b.value)]
  return bodies.some(t => t.toLowerCase().includes(c)) || carriedOutsideBody(ex, v)
}

/** JSON string escapes folded anywhere in `s` (R3-05: a JSON header / cookie value can hide `v` as `\uXXXX`). */
const jsonUnescaped = (s: string): string =>
  s.replace(/\\(u[0-9a-fA-F]{4}|["\\/bfnrt])/g, (_, e: string) =>
    e.length === 5 ? String.fromCharCode(Number.parseInt(e.slice(1), 16)) : JSON.parse(`"\\${e}"`),
  )
/** Raw, percent/`+`-decoded and JSON-unescaped forms, lower-cased after decoding; null on a malformed escape. */
const foldedForms = (s: string): string[] | null => {
  try {
    const forms = [s, decodeURIComponent(s.split('+').join(' '))]
    return [...forms, ...forms.map(jsonUnescaped)].map(f => f.toLowerCase())
  } catch {
    return null
  }
}
/** Wire field per lower-cased name: case-variant keys combine in record order (RFC 9110 5.3), never last-wins. */
function wireFields(ex: ProbeWrite): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, x] of Object.entries(ex.requestHeaders ?? {})) {
    const n = k.toLowerCase()
    const prev = out.get(n)
    out.set(n, prev === undefined ? String(x) : `${prev}, ${String(x)}`)
  }
  return out
}
/** Header names + values the after-readback adds or changes vs the before-readback; null when one is undecodable. */
function changedHeaderTexts(after: ProbeWrite, before: ProbeWrite): string[] | null {
  const prior = wireFields(before)
  const out: string[] = []
  for (const [k, x] of wireFields(after)) {
    if (prior.get(k) === x) continue
    for (const t of [k, x]) {
      const forms = foldedForms(t)
      if (forms === null) return null
      out.push(...forms)
    }
  }
  return out
}
/** Boolean spellings common string -> boolean casters accept (Go ParseBool, Python strtobool, Spring, Rails). */
const BOOL_TOKENS = {
  true: ['true', '1', 't', 'y', 'yes', 'on'],
  false: ['false', '0', 'f', 'n', 'no', 'off'],
}
/** A coercing reader's view of one header token: numeric forms equal the number; booleans in any caster spelling. */
const tokenIs = (tok: string, v: number | boolean): boolean =>
  typeof v === 'number'
    ? tok !== '' && Number(tok) === v
    : BOOL_TOKENS[v ? 'true' : 'false'].includes(tok)

/**
 * R3-05: the after-readback reflects `v` unless it is the before-readback's own request (the caller binds the route):
 * a different body (any nesting or encoding) vetoes, and a header it adds or changes must not carry `v` (raw or
 * percent-decoded or JSON-unescaped, case-insensitive; typed scalars as a coerced token; a malformed escape vetoes).
 * Headers shared with the before-readback can not be the echo source: that readback passed `value_preexisting`.
 */
export function readbackEchoes(after: ProbeWrite, before: ProbeWrite, v: Scalar): boolean {
  if (!sameBody(after, before)) return true
  const texts = changedHeaderTexts(after, before)
  if (texts === null) return true
  if (typeof v === 'string') return texts.some(t => t.includes(v.toLowerCase()))
  return texts.some(t => t.split(/[^a-z0-9.+-]+/).some(tok => tokenIs(tok, v)))
}

function assertNeverBody(b: never): never {
  throw new TypeError(`unhandled sealed request body: ${JSON.stringify(b)}`)
}
/**
 * C-07 credit side: the body carries exactly `v` at `path`. A form field holds only text, so a typed scalar is its one
 * canonical JSON text (`true`, `false`, `String(n)`); no caster alias (`on`, `yes`, `1`) ever credits.
 */
export function bodyHolds(b: SealedRequestBody, path: JsonPath, v: Scalar): boolean {
  switch (b.kind) {
    case 'json':
    case 'form': {
      const r = readPath(b.kind === 'json' ? b.value : b.fields, path)
      return r.found && r.value === (b.kind === 'json' ? v : String(v))
    }
    case 'empty':
    case 'unobserved':
      return false
    default:
      return assertNeverBody(b)
  }
}
/** C-07 veto side: every leaf a server may read as `v` (a form field in any coercing caster's spelling). */
function leavesReadAs(b: SealedRequestBody, v: Scalar): readonly JsonPath[] {
  switch (b.kind) {
    case 'json':
      return leafSegmentPathsEqual(b.value, v)
    case 'form':
      return Object.entries(b.fields)
        .filter(([, t]) => (typeof v === 'string' ? t === v : tokenIs(t.trim().toLowerCase(), v)))
        .map(([k]) => [k])
    case 'empty':
    case 'unobserved':
      return []
    default:
      return assertNeverBody(b)
  }
}
const leafAt = (b: SealedRequestBody, path: JsonPath): { found: boolean; value: unknown } =>
  readPath(b.kind === 'json' ? b.value : b.kind === 'form' ? b.fields : undefined, path)
/**
 * C-06: the benign write already sets the restricted field: it names `wp`, or carries the restricted value at any leaf.
 * With `typed` (a boolean / number mass-assignment value, which unrelated required fields routinely equal), a leaf the
 * probe repeats unchanged at the same exact path is no difference between the twins, so it is not the restricted write.
 */
export function benignCarriesRestricted(
  benign: SealedRequestBody,
  probe: SealedRequestBody,
  wp: JsonPath,
  v: Scalar,
  massAssignment: boolean,
): boolean {
  if (leafAt(benign, wp).found) return true
  const typed = massAssignment && typeof v !== 'string' && benign.kind === probe.kind
  return leavesReadAs(benign, v).some(p => {
    const [sent, kept] = [leafAt(benign, p), leafAt(probe, p)]
    return !typed || !kept.found || kept.value !== sent.value
  })
}

/**
 * Restricted probe-body custody: the value sits at `wp`; with `sole` (pollution canary) that leaf is the canary's only
 * occurrence anywhere in the request (other body leaves, keys, nested-encoded strings, query / path, headers), so an
 * ordinary field write carrying the same canary can never stand in for the polluting write.
 */
export function probeBodyGap(
  probe: ProbeWrite,
  wp: JsonPath,
  v: Scalar,
  sole: boolean,
): keyof typeof PROBE_BODY_REJECTS | null {
  const b = sealedBody(probe)
  if (!b.observed) return 'probe_restricted_field_unobserved'
  if (!bodyHolds(b.body, wp, v)) return 'probe_missing_restricted_field'
  if (!sole) return null
  const needle = JSON.stringify(String(v)).slice(1, -1)
  const whole = b.body.kind === 'form' ? b.body.fields : b.value
  const extra = JSON.stringify(whole).split(needle).length !== 2
  return extra || carriedOutsideBody(probe, String(v)) ? 'probe_canary_not_isolated' : null
}

/** A substantive JSON object body (non-empty object, not a structured failure envelope). */
export function isSubstantiveObject(json: unknown): boolean {
  const j = asJson(json)
  return (
    j !== null &&
    typeof j === 'object' &&
    !Array.isArray(j) &&
    Object.keys(j).length > 0 &&
    envelopeReadingAdmits(readEnvelope(j), 'credit')
  )
}

/** Normalizes a JSON path given as `['a','b']`; rejects empty/blank segments. */
export function cleanPath(p: unknown): JsonPath | null {
  if (!Array.isArray(p) || p.length === 0 || p.length > MAX_JSON_DEPTH) return null
  const out: string[] = []
  for (const seg of p) {
    if (typeof seg !== 'string' || !seg.trim()) return null
    out.push(seg.trim())
  }
  return out
}

export type Arm = ProtocolExchange | null | undefined
export const isGet = (t: Target): boolean => t.method === 'GET'
export const principal = (ex: ProtocolExchange): string => cleanStr(ex.principalId)
export const fingerprint = (ex: ProtocolExchange): string => cleanStr(ex.credentialFingerprint)

/** Resolves every named arm to a canonical target, failing closed on a missing/malformed/reused arm. */
export function assessArmCustody<K extends string>(
  arms: Record<K, Arm>,
): Record<K, Target> | Reject {
  const out: [K, Target][] = []
  const present: ProtocolExchange[] = []
  for (const name of Object.keys(arms) as K[]) {
    const ex = arms[name]
    const t = targetOf(ex)
    if (!ex || !t) return reject('missing_arm', name, `Arm ${name} is missing or malformed.`)
    out.push([name, t])
    present.push(ex)
  }
  if (!armsDistinct(present)) {
    return reject(
      'arm_reuse',
      'distinct_exchanges_per_arm',
      'Two arms share an exchange id or seq.',
    )
  }
  return Object.fromEntries(out) as Record<K, Target>
}

const DENIAL_KINDS: ReadonlySet<string> = new Set(['unauthenticated', 'forbidden', 'refused'])
/**
 * Enforcement: 401/403/4xx refusal or whole-2xx structured failure (never 404, 5xx, throttle). A per-item `207`
 * (`multi_status`, any envelope) whose items may have succeeded, a whole-2xx failure serving data beside it
 * (c60-ebbb1d7765), or a two-reading envelope (c60-94843e8634: a case-variant member, an object-wrapped batch) may
 * have been accepted ({@link accepted} `veto`), so it is never an explicit denial.
 */
export const isExplicitDenial = (ex: ProtocolExchange): boolean =>
  !accepted(ex, 'veto') &&
  (DENIAL_KINDS.has(foldStatus(ex.status).kind) || okReading(ex.status) === 'whole_ok')

type Span = ProtocolExchange & { readonly startedAtMs: number; readonly endedAtMs: number }
const span = (x: Arm): x is Span =>
  !!x && finite(x.startedAtMs) && finite(x.endedAtMs) && x.endedAtMs >= x.startedAtMs
const MT = 'missing_transcript'
/**
 * Host-complete transcript window veto (shared by every readback-custody oracle): the first uncited state-changing
 * exchange not provably outside the boundary arms `s` / `e` by host order (C60: stamps when every placed arm is stamped,
 * completion seq only when none is; a mixed / one-sided stamp is unplaced and straddles in), or whose span overlaps
 * the span of EVERY cited arm in `[s.seq, e.seq]` (seq is completion-ordered, so a concurrent write can straddle the
 * window and a cited arm can start before `s`), or (c60-2b9e538ff8) that precedes the window unsettled (`202` /
 * unanswered: its effect may still land inside), else `null`. `'missing_transcript'` (fail closed) on an absent
 * transcript, a malformed / duplicate-id / duplicate-seq entry, an entry aliasing a cited arm's id or seq, or, when
 * `timed`, missing host timing on an in-window cited arm or on an out-of-window uncited mutation. Seq identity and
 * order are read only through two sealed ledgers (stamps dropped / kept) over the cited arms, `s`, `e` and the entries.
 */
export function windowMutation(
  transcript: unknown,
  cited: readonly Arm[],
  s: ProtocolExchange,
  e: ProtocolExchange,
  timed: boolean,
): ProtocolExchange | typeof MT | null {
  if (!Array.isArray(transcript)) return MT
  const arms = cited.filter((x): x is ProtocolExchange => !!x)
  const entries = transcript as readonly Arm[]
  const [S, E, base] = [arms.length, arms.length + 1, arms.length + 2]
  const all: readonly unknown[] = [...arms, s, e, ...entries]
  const [seq, host] = [ledger(all, false), ledger(all, true)]
  const sameSeq = (i: number, j: number) => seq.order(i, j) === 'concurrent'
  const inWin = arms.filter((_, i) => seq.order(i, S) !== 'before' && seq.order(E, i) !== 'before')
  const lo = inWin.every(span) ? Math.min(...inWin.map(x => x.startedAtMs as number)) : NaN
  const hi = inWin.every(span) ? Math.max(...inWin.map(x => x.endedAtMs as number)) : NaN
  const seenIds = new Set<string>()
  const seenAt: number[] = []
  for (const [k, ex] of entries.entries()) {
    const t = targetOf(ex)
    if (!ex || !t) return MT
    const [id, j] = [cleanStr(ex.exchangeId), base + k]
    if (seenIds.has(id) || seenAt.some(p => sameSeq(p, j))) return MT
    seenIds.add(id)
    seenAt.push(j)
    const idHit = arms.map(a => cleanStr(a.exchangeId) === id)
    const seqHit = arms.map((_, i) => sameSeq(i, j))
    if (idHit.some((hit, i) => hit && seqHit[i])) continue
    if (idHit.includes(true) || seqHit.includes(true)) return MT
    if (!isMutating(t)) continue
    // QA-A66FA24EF n2: only a host placement provably outside the window clears a mutation; an unplaced one (mixed /
    // one-sided / malformed stamps) straddles in, never cleared by the completion-seq placement or a skipped span check.
    const at = host.placeIn(j, S, E)
    if (!outside(at) || (at === 'before' && isUnsettledWriteStatus(ex.status))) return ex
    if (!span(ex) || !span(s) || !span(e) || !finite(lo) || !finite(hi)) {
      if (timed) return MT
      continue
    }
    if (ex.endedAtMs > lo && ex.startedAtMs < hi) return ex
  }
  return null
}
/** A host wall-clock span is recorded (`startedAtMs <= endedAtMs`, both finite). */
export const isSpanned = (x: Arm): boolean => span(x)
/**
 * C60-S5: `a` completed before `b` was sent. `seq` is completion-ordered, so once either arm is spanned both must be,
 * with `a` ending no later than `b` starts (touching spans are ordered, as in `windowMutation`); a one-sided span fails
 * closed. Only wholly unspanned pairs (untimed simulation transcripts) stay seq-only (BH94 `host-window.ts` polarity).
 * C60: the seq order is the sealed host order, so a straddling, half-stamped or mixed-stamp pair never precedes.
 */
export function spanPrecedes(a: Arm, b: Arm): boolean {
  if (!a || !b || ledger([a, b], true).order(0, 1) !== 'before') return false
  if (!span(a) && !span(b)) return true
  return span(a) && span(b) && a.endedAtMs <= b.startedAtMs
}
/** Relays a non-null `windowMutation` result through an oracle's fail table. */
export const midFail = (
  fail: Fail<'missing_transcript' | 'intervening_mutation'>,
  m: ProtocolExchange | 'missing_transcript',
): ProtocolStateVerdict =>
  m === 'missing_transcript' ? fail(m) : fail('intervening_mutation', { intervening: m.exchangeId })

// Serial-twin race primitives

export interface RaceBatch {
  readonly batchId: string
  /** Host-recorded identifier of the freshly reset state the batch ran against. */
  readonly freshStateId: string
  /** Host readback of the conserved counter before / after the batch. */
  readonly stateBefore: number | null
  readonly stateAfter: number | null
  readonly exchanges: readonly ProtocolExchange[]
}

export const finite = (n: unknown): n is number => typeof n === 'number' && Number.isFinite(n)
const starts = (xs: readonly ProtocolExchange[]): number[] => xs.map(x => x.startedAtMs as number)
const ends = (xs: readonly ProtocolExchange[]): number[] => xs.map(x => x.endedAtMs as number)
export const twinSignature = (xs: readonly ProtocolExchange[]): string =>
  xs
    .map(x => `${principal(x)}\u0001${bodyText(x) ?? unobserved(x)}`)
    .sort()
    .join('\u0000')

export function batchTarget(
  b: RaceBatch | null | undefined,
): 'missing_batch' | 'missing_arm' | 'target_mismatch' | 'missing_timing' | Target {
  if (!b || !Array.isArray(b.exchanges) || !cleanStr(b.batchId) || !cleanStr(b.freshStateId)) {
    return 'missing_batch'
  }
  let first: Target | null = null
  for (const ex of b.exchanges) {
    const t = targetOf(ex)
    if (!t) return 'missing_arm'
    if (first && !sameTarget(first, t)) return 'target_mismatch'
    if (!finite(ex.startedAtMs) || !finite(ex.endedAtMs) || ex.endedAtMs < ex.startedAtMs) {
      return 'missing_timing'
    }
    first = first ?? t
  }
  return first ?? 'missing_batch'
}

/** Barrier overlap for the parallel batch, strict sequencing for the serial twin, disjoint windows. */
export function timingViolation(
  pxs: readonly ProtocolExchange[],
  sxs: readonly ProtocolExchange[],
): 'parallel_not_overlapping' | 'serial_overlapping' | 'twins_interleaved' | null {
  // C-08: this oracle witnesses no per-arm effect (only a state delta), so no refusal is provably effect-free.
  const burst = pxs.map((x): OverlapArm => ({
    start: x.startedAtMs as number,
    end: x.endedAtMs as number,
    role: 'effective_or_ambiguous',
  }))
  if (!burstOverlaps(burst)) return 'parallel_not_overlapping'
  const serial = [...sxs].sort((a, b) => (a.startedAtMs as number) - (b.startedAtMs as number))
  for (let i = 1; i < serial.length; i++) {
    if ((serial[i - 1]!.endedAtMs as number) > (serial[i]!.startedAtMs as number))
      return 'serial_overlapping'
  }
  const [p0, p1] = [Math.min(...starts(pxs)), Math.max(...ends(pxs))]
  const [s0, s1] = [Math.min(...starts(sxs)), Math.max(...ends(sxs))]
  return p1 <= s0 || s1 <= p0 ? null : 'twins_interleaved'
}
