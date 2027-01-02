/** Pure deterministic EvidenceFactGraph builder (Cut C3a): zero I/O/time/random/mutable state; fail-closed integrity. */
import {
  classifyErrorEnvelope,
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
  extractSelectorValues,
  isBatchOperation,
  isEventStream,
  jsonRpcRequestWithoutErroredCalls as jsonRpcScrub,
  MAX_JSON_PARSE_CHARS,
  rpcEventStreamOf,
  rpcStreamServesBeside,
  soleProcedureOf,
  trpcRequestWithoutFailedInputs as trpcScrub,
  typedErrorOutcome,
  type DecodedOperation,
  type DecodedResponse,
  type FailedCallInputScrub,
  type ProtocolTransport,
} from '../../protocol/operation-ir.ts'
import { jsonReadingsOf, wireBodyOf } from '../../protocol/wire-payload.ts'
import {
  detectShareOrGrantSignals,
  hasReflectionInRequest,
  decodesDenied,
  isAuthDenied,
  jsonSubstantiveness,
  isHttp2xx,
  isHttpAuthDenied,
  isNotFoundOutcome,
  isObjectIdKey,
  isSubstantiveMetaKey,
  isSubstantiveSuccess,
  servedRecord,
  servedWithoutRefusal,
  servedBesideRefusal,
} from './predicates.ts'
import {
  isFactExchangeArm,
  sessionEvidenceTagsOf,
  type BuildEvidenceFactGraphInput,
  type ControlFact,
  type EvidenceFactGraph,
  type FactExchange,
  type FactGraphIntegrity,
  type FrozenReadonlyMap,
  type HostOrderStamp,
  type InterveningMutationFact,
  type MintedCanaryFact,
  type PublicVetoFact,
  type RawFactExchangeInput,
  type ReadbackFact,
  type SemanticOutcomeBasis,
} from './types.ts'
import {
  admitsSubstance,
  collectObjectIds,
  gqlCleanlyRefused,
  payloadSubstantiveness,
  type JsonSubstantiveness,
  type SubstancePolarity,
} from './bounded-json-walk.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { canonicalizeReflectionText } from './text-codecs.ts'
import { hostOrderOf } from '../support/host-window.ts'
import { MAX_WIRE_BODY_CHARS } from '../wire-leaves.ts'
import { sseVetoLinkScan } from '../wire-event-leaves.ts'
import {
  codecRequestBody,
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeIsNotFound,
  readRequestWireBody,
  requestWireJson,
  type RequestWireBody,
} from '../support/typed-outcome.ts'
import { statusRefusesWrite } from '../../protocol/wire-outcome.ts'
import { servesStaticMedia } from '../support/tenancy-static-media.ts'
import { isIdSegment } from '../support/id-segment.ts'
import {
  canonicalAttestedAuthHeaders,
  exchangeAuthHeaderPredicate,
  hasNoCredential,
} from '../support/request-credentials.ts'
import { classifySessionBoundary } from '../support/session-boundary.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import { attestedActorStateOf } from '../support/attested-actor.ts'
import {
  canonicalActorOf,
  sealedPersonaSession,
  sealWireAuthCustody,
} from '../support/evidence-binding-types.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { armIdentityOfRecord } from '../support/arm-identity-relation.ts'
import { readBodyJson } from '../support/json-leaves.ts'

type TypedRefusal = 'denied' | 'not_found' | 'any'
const refuses = (transport: ProtocolTransport, err: unknown, want: TypedRefusal): boolean => {
  const outcome = typedErrorOutcome(transport, err)
  return outcome !== null && (want === 'any' || outcome === want)
}
/** {@link typedErrorOutcome} for an error whose transport the caller never read: no `-3200x` number is a typed code. */
export const errorObjMatchesTypedCode = (err: unknown, want: TypedRefusal = 'any'): boolean =>
  refuses('graphql', err, want)

/** 2B-Pre-4k4 (C60): raw stamp custody; any stamp `hostOrderOf` refuses (one-sided, non-integer, `sent >= done`). */
function hostOrderStampOf(sent: unknown, done: unknown): HostOrderStamp {
  if (hostOrderOf(sent, done) !== null) return 'stamped'
  return (sent === undefined || sent === null) && (done === undefined || done === null)
    ? 'unstamped'
    : 'malformed'
}

const HTTP_ACCEPTED = 202,
  HTTP_SWITCHING_PROTOCOLS = 101 // C91 SG-6/M1: an accepted WS upgrade is success; its reply frames are the data
const UUID_SEG_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const PREFIXED_ID_SEG_RE =
  /^(?:[0-9]+|[0-9a-f]{16,}|[a-z][a-z0-9]{1,12}[-_][a-z0-9_-]*[0-9][a-z0-9_-]*)$/i
const JOB_STUB_KEYS: ReadonlySet<string> = new Set(
  'jobid taskid queueid requestid operationid status state ok accepted queued message pollurl statusurl'.split(
    ' ',
  ),
)
const JOB_STUB_STATUSES: ReadonlySet<string> = new Set(
  'queued pending accepted scheduled processing enqueued submitted running'.split(' '),
)
const MASKED_VAL_RE =
  /^(?:[*•xX#]{3,}|\[?(?:redacted|masked|hidden|censored)\]?|<redacted>|\*{2,}[^*]{0,4}|[^*]{0,4}\*{3,})$/i

const normKey = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')
const normLower = (v: string | null | undefined): string | null =>
  typeof v === 'string' && v.trim() ? v.trim().toLowerCase() : null
const normalizeOrigin = (raw: string | null | undefined): string =>
  (raw ?? '').trim().toLowerCase().replace(/\/+$/, '')
interface LoweredHeaders {
  readonly headers: Readonly<Record<string, string>>
  /** Some trimmed, lowercased name repeats: the record cannot say which copy the server acted on. */
  readonly repeats: boolean
  /** The input recorded this plane: a header map whose every value is one string (an empty map is recorded). */
  readonly recorded: boolean
}
const UNRECORDED_HEADERS: LoweredHeaders = Object.freeze({
  headers: Object.freeze({}),
  repeats: false,
  recorded: false,
})
/** QA-6BADE8AAD: lowercase headers without last-wins fold; duplicate names comma-join and fail graph integrity closed. */
function lowerHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
): LoweredHeaders {
  if (!isObj(headers)) return UNRECORDED_HEADERS
  // Map accumulator: an `Object.prototype`-named header (`__proto__`, `constructor`) is never a prior value or a re-parent.
  const acc = new Map<string, string>()
  let repeats = false,
    recorded = true
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== 'string') {
      recorded = false
      continue
    }
    const name = k.trim().toLowerCase()
    const prior = acc.get(name)
    if (prior !== undefined) repeats = true
    acc.set(name, prior === undefined ? v : `${prior}, ${v}`)
  }
  // `Object.fromEntries` defines (never assigns) each key, so an own `__proto__` header stays an own data key.
  const out: Record<string, string> = Object.fromEntries(acc)
  return { headers: Object.freeze(out), repeats, recorded }
}
const msStamp = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0
/** Validated host ms window (non-negative safe integers, `startedAtMs <= endedAtMs`), else `null` (unstamped). */
const hostMsOf = (startedAtMs: unknown, endedAtMs: unknown): FactExchange['hostMs'] =>
  msStamp(startedAtMs) && msStamp(endedAtMs) && startedAtMs <= endedAtMs
    ? Object.freeze({ startedAtMs, endedAtMs })
    : null
const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))
/**
 * c60-2ad13e4832 / c60-2bed9d215f: the response JSON container of an exchange recorded without one, read through the
 * sealed wire reading (`readBodyJson`): a repeated key, a broker cut mark or a malformed / cut document stays unread
 * (`undefined`), never a last-wins `JSON.parse` fold. Only a container document within `MAX_JSON_PARSE_CHARS` reads.
 */
function sealedResponseJson(
  body: string | null,
  responseHeaders: Readonly<Record<string, string>>,
): unknown {
  if (body === null || body.trim().length > MAX_JSON_PARSE_CHARS) return undefined
  const reading = readBodyJson({ body, responseHeaders })
  return reading.kind === 'parsed' && reading.value !== null && typeof reading.value === 'object'
    ? reading.value
    : undefined
}
/** Return non-errored GraphQL root fields or null; polarity splits probe credit (substantive) from controls/vetoes (truncated). */
export function gqlPartialSurvivingData(
  responseJson: unknown,
  polarity: SubstancePolarity,
): Record<string, unknown> | null {
  const pick = (item: unknown): Record<string, unknown> | null => {
    if (!isObj(item)) return null
    const errs = Array.isArray(item.errors) ? item.errors : []
    if (errs.length === 0 || !isObj(item.data)) return null
    const errored = new Set<string>()
    for (const e of errs) {
      const p = isObj(e) && Array.isArray(e.path) ? (e.path as unknown[]) : []
      if (typeof p[0] !== 'string' && polarity === 'probe') return null // control: unlocated, voids no root
      if (p.length === 1 && typeof p[0] === 'string') errored.add(p[0])
    }
    // Entries + `Object.fromEntries` (CreateDataProperty): a root field named `__proto__` stays an own key.
    const surviving: [string, unknown][] = []
    let hasSub = false
    for (const [k, v] of Object.entries(item.data)) {
      if (k === '__typename' || errored.has(k) || v == null) continue
      surviving.push([k, v])
      if (admitsSubstance(jsonSubstantiveness(v), polarity)) hasSub = true
    }
    return hasSub ? Object.fromEntries(surviving) : null
  }
  return Array.isArray(responseJson)
    ? (responseJson.map(pick).find(Boolean) ?? null)
    : pick(responseJson)
}
/**
 * Sole admission rule for graph.interveningMutations (C47): true unless cleanly refused (4xx non-ok, auth-redirect 3xx, or
 * 2xx typed denial serving nothing beside it: {@link servedBesideRefusal}).
 */
export function mutationMayHaveCommitted(f: FactExchange): boolean {
  const s = f.status
  if (s === null || s === 202 || f.semanticOutcome === 'ok') return true
  if (statusRefusesWrite(s) || (s >= 300 && s < 400 && decodesDenied(f))) return false
  if (s < 200 || s >= 300 || !f.hasTypedDenialError || f.semanticOutcome === 'error') return true
  // QA-CF0E-A (Leak 6): a `data` root, tRPC / JSON-RPC `result` or REST record served beside the typed refusal in ANY
  // sealed reading or batch member is a commit.
  if (servedBesideRefusal(f)) return true
  // pmr-2d16332d0ca0: a cut / unobserved body may hold a committed root on EVERY transport, including those outside
  // `servedBesideRefusal`'s member grammar (a truncated Next Server Action Flight denial): fail closed.
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind === 'cut') return true
  // c60-9ec9e66aef: refused only when EVERY sealed JSON reading refuses (a repeated `data` key's first-wins served root
  // is a commit).
  const refusedIn = (json: unknown): boolean =>
    f.transport === 'graphql'
      ? gqlCleanlyRefused(json, e => refuses('graphql', e, 'any'))
      : gqlPartialSurvivingData(json, 'control') === null
  return !sealed.readings.every(refusedIn)
}
/**
 * QA-4F35-A: the ONE "this write may have landed" reading: no refusal reading at all, or the C47 commit reading
 * ({@link mutationMayHaveCommitted}: a served 2xx beside a refusal member). Never a negated veto-polarity refusal.
 */
export const mayHaveLanded = (f: FactExchange): boolean =>
  servedWithoutRefusal(f) || mutationMayHaveCommitted(f)
function matchesStructuredTypedCode(t: ProtocolTransport, json: unknown, want: TypedRefusal) {
  if ((t !== 'graphql' && t !== 'trpc' && t !== 'jsonrpc') || !json || typeof json !== 'object')
    return false
  const items = Array.isArray(json) ? json : [json]
  if (items.length === 0) return false
  return t === 'graphql'
    ? items.some(
        it => isObj(it) && Array.isArray(it.errors) && it.errors.some(e => refuses(t, e, want)),
      )
    : items.every(it => isObj(it) && refuses(t, it.error, want))
}
/** The reply is a login redirect or an RSC auth denial: structural, no error code to match. */
const deniesStructurally = (dRes: DecodedResponse): boolean =>
  dRes.outcome === 'denied' &&
  (dRes.denial.basis === 'auth_redirect' || dRes.denial.basis === 'rsc_auth_denial')
/** C70-W1A: non-wire `denied`/`not_found` rests on `code` iff attested by a matching typed code, structural denial, or 2xx REST code hit. */
function semanticOutcomeBasisOf(
  dRes: DecodedResponse,
  json: unknown,
  status: number | null,
  typed: boolean,
): SemanticOutcomeBasis {
  const { transport, outcome } = dRes
  if (!(outcome === 'denied' || outcome === 'not_found')) return 'code'
  if (outcome === 'denied' ? isHttpAuthDenied(status) : outcomeIsNotFound(foldStatus(status)))
    return 'code'
  if (deniesStructurally(dRes)) return 'code'
  if (transport !== 'rest')
    return matchesStructuredTypedCode(transport, json, outcome) ? 'code' : 'text'
  if (typed) return 'code'
  const env = isHttp2xx(status) ? classifyErrorEnvelope(json) : null
  return env !== null && env.outcome === outcome && env.basis === 'code' ? 'code' : 'text'
}
function detectTypedStructuredDenial(
  dReq: DecodedOperation,
  dRes: DecodedResponse,
  json: unknown,
  status: number | null,
): boolean {
  const { transport, fidelity } = dReq
  if (transport === 'next-action') return deniesStructurally(dRes)
  if (transport === 'rest') {
    const wire = foldStatus(status)
    return (
      !(fidelity.kind === 'opaque' && fidelity.reason === 'oversized_body') &&
      dRes.outcome === 'denied' &&
      dRes.denial.kind === 'forbidden' &&
      wire.kind === 'refused' &&
      wire.refusal === 'validation'
    )
  }
  return matchesStructuredTypedCode(transport, json, 'any')
}
/** Pure decoded request selector leaf values minus codec envelope fields; `null` fails closed on undecodable/overflow args. */
export const selectorValues = (
  fact: Pick<FactExchange, 'args' | 'decodeSucceeded'>,
): readonly string[] | null => extractSelectorValues(fact.args, fact.decodeSucceeded)
function detectJobStub(status: number | null, json: unknown, explicit?: boolean): boolean {
  if (explicit === true || (status === HTTP_ACCEPTED && json == null)) return true
  if (!isObj(json)) return false
  const keys = Object.keys(json)
  if (keys.length === 0 || !keys.every(k => JOB_STUB_KEYS.has(normKey(k)))) return false
  const st = normLower(typeof json.status === 'string' ? json.status : (json.state as string)) ?? ''
  return (
    JOB_STUB_STATUSES.has(st) ||
    json.queued === true ||
    json.accepted === true ||
    status === HTTP_ACCEPTED
  )
}
/** A JSON-RPC exchange answered by an event stream (no plain JSON body). */
export const isRpcEventStream = (f: FactExchange): boolean =>
  f.transport === 'jsonrpc' && f.responseJson === undefined && isEventStream(f.responseHeaders)
/**
 * WCC-03: the one trusted reply `body` (the caller's whole sealed response text of `f`) streams, as its plain JSON body;
 * `null` for a cut or flawed stream, or a request kept without its wire text (its call ids are not attested). A push
 * notification or comment beside the reply is never part of it.
 */
export function rpcStreamReplyOf(f: FactExchange, body: string): { readonly json: unknown } | null {
  const { origin, method, pathAndQuery: path, requestHeaders: headers } = f,
    op = decodeProtocolRequest({ origin, method, path, headers, body: f.requestBody })
  const res = { status: f.status ?? 0, headers: f.responseHeaders, body },
    stream = rpcEventStreamOf(op, res)
  return stream.kind === 'reply' ? stream : null
}
/** The `result` of every item of one JSON-RPC reply. */
const rpcResultsOf = (reply: unknown): readonly unknown[] =>
  (Array.isArray(reply) ? reply : [reply]).map(item => (isObj(item) ? item.result : undefined))
function detectMaskedPayload(json: unknown, body: string | null, explicit?: boolean): boolean {
  if (explicit === true) return true
  if (json !== undefined && json !== null) {
    let total = 0,
      masked = 0
    // Registered-budget walk; a truncated walk keeps the seen-prefix verdict (every seen leaf masked => masked, which only ever withholds probe credit: `isSubstantive` / `isSubstantiveSuccess` require `!isMasked`).
    walkJsonBounded(
      json,
      leafVisitor((leaf, key) => {
        if (key && isSubstantiveMetaKey(key)) return
        if (typeof leaf === 'string') {
          const t = leaf.trim()
          if (!t) return
          total += 1
          if (MASKED_VAL_RE.test(t)) masked += 1
          return
        }
        total += 1
      }),
    )
    return total > 0 && masked === total
  }
  const text = (body ?? '').trim()
  return text.length > 0 && MASKED_VAL_RE.test(text)
}
function freezeReadonlyMap<K, V>(source: Map<K, V>): FrozenReadonlyMap<K, V> {
  const view: ReadonlyMap<K, V> = {
    get size() {
      return source.size
    },
    has: k => source.has(k),
    get: k => source.get(k),
    entries: () => source.entries(),
    keys: () => source.keys(),
    values: () => source.values(),
    forEach: (cb, thisArg) => {
      for (const [k, v] of source) cb.call(thisArg, v, k, view)
    },
    [Symbol.iterator]: () => source[Symbol.iterator](),
  }
  return Object.freeze(view)
}
function addObjectId(ids: Set<string>, val: string | null | undefined, maxLength = 128): void {
  const n = normLower(val)
  if (n && n.length <= maxLength) ids.add(n)
}
const splitPathQuery = (pq: string): readonly [string, string] => {
  const noHash = pq.split('#', 1)[0] ?? '',
    q = noHash.indexOf('?')
  return q < 0 ? [noHash, ''] : [noHash.slice(0, q), noHash.slice(q + 1)]
}
function extractObjectIds(
  raw: RawFactExchangeInput,
  pq: string,
  req: unknown,
  res: unknown,
  dec: unknown,
) {
  const ids = new Set<string>(),
    add = (val: string | null | undefined): void => addObjectId(ids, val),
    [pathPart, queryPart] = splitPathQuery(pq)
  add(raw.entityId)
  for (const seg of pathPart.split('/').filter(Boolean))
    if (UUID_SEG_RE.test(seg) || PREFIXED_ID_SEG_RE.test(seg)) add(seg)
  if (queryPart)
    for (const [k, v] of new URLSearchParams(queryPart).entries()) if (isObjectIdKey(k)) add(v)
  // Raw request + raw response + codec-decoded payload ids (union: decoded ids feed positive evidence, raw ids keep every veto link). A ceiling never drops a veto: `PublicVetoFact.linksTruncated` counts as linked (`hasPublicAccessVeto`).
  for (const id of collectObjectIds([req, res, dec], isObjectIdKey).ids) add(id)
  return Object.freeze([...ids])
}
const VETO_TOKEN_SPLITS: readonly RegExp[] = [
  /[/?#]+/,
  /[^\w-]+/,
  /(?:%[0-9a-f]{2}|[^\w-])+/i,
  /[\s"'`<>()[\]{},;|\\/?#&]+/,
]
/** A reply of data records (decoded, oversized or declared JSON, or an event stream): every scalar in it may be an id. */
const isRecordSource = (ex: FactExchange, roots: readonly unknown[], oversizedJson: boolean) =>
  roots[1] !== undefined ||
  roots[2] !== undefined ||
  oversizedJson ||
  mediaTypeOf(ex).includes('json') ||
  mediaTypeOf(ex) === 'text/event-stream' // C91 SG-6: SSE `data:` lines are records
/**
 * FP-14: any other document (HTML, CSV, XML, text) may name an object too; a stylesheet, script, font or media asset may
 * not (XML such as SVG is a document).
 */
const isDocument = (ex: FactExchange): boolean =>
  !servesStaticMedia(ex) || mediaTypeOf(ex).endsWith('+xml')
/**
 * A document has no id fields, so only a token that cannot be a count, a word or a short code (`1`, `100`, `welcome`,
 * `h1`, `v1`) names an object there: an id segment with a letter beside its digit, five characters or more.
 */
const namesObjectInDocument = (token: string): boolean =>
  token.length >= 5 && isIdSegment(token) && token.toLowerCase() !== token.toUpperCase()
const mediaTypeOf = (ex: FactExchange): string =>
  (ex.responseHeaders['content-type'] ?? '').split(';', 1)[0]!.trim().toLowerCase()
const BROKER_CUT = Object.freeze({ kind: 'cut', by: 'broker_cut_mark' } as const),
  COMPLETE_EOF = Object.freeze({ kind: 'complete_eof' } as const)
// C69 (G5/M5): veto-only links from objectIds, JSON scalars, raw request / `isRecordSource` response bodies, `namesObjectInDocument` tokens of an `isDocument` body, link/disposition headers, path/query tokens, of any length. `linksTruncated`: a ceiling (MAX_WIRE_BODY_CHARS raw body, JSON walk budget) or a cut capture hid records, so it counts as linked; the unread rest of a document names nothing.
function publicVetoObjectIds(
  ex: FactExchange,
  roots: readonly unknown[],
  oversizedJson: boolean,
): { readonly objectIds: readonly string[]; readonly linksTruncated: boolean } {
  const ids = new Set(ex.objectIds),
    records = isRecordSource(ex, roots, oversizedJson)
  let linksTruncated =
    records && (carriesBrokerCutMark(ex.responseHeaders) || ex.responseBinary?.truncated === true)
  // No length bound: a long id links exactly, and a long token (a JWT, a data URI) names only itself.
  const addId = (val: string): void => addObjectId(ids, val, Infinity)
  const addText = (val: string, nested: boolean, link = addId): void => {
    for (const s of new Set([val, canonicalizeReflectionText(val).text]))
      for (const t of new Set([s, ...VETO_TOKEN_SPLITS.flatMap(re => s.split(re))])) {
        for (const u of [t, t.slice(t.indexOf('=') + 1)]) link(u)
        if (!nested && t !== s) addText(t, true, link)
      }
  }
  const add = (v: string | number | boolean): void =>
    typeof v === 'string' ? addText(v, false) : addId(String(v))
  add(ex.pathAndQuery)
  new URLSearchParams(splitPathQuery(ex.pathAndQuery)[1]).forEach((v, k) => (add(k), add(v)))
  const rh = ex.responseHeaders,
    resSrc = records ? ex.responseBody : null,
    rawCut = resSrc !== null && resSrc.length > MAX_WIRE_BODY_CHARS,
    raw = [ex.requestBody, rawCut ? null : resSrc, rh.link],
    // C91-W1 veto polarity: dispatched events + trailing fragment link; a broker cut / trailing fragment counts as linked.
    sse =
      mediaTypeOf(ex) === 'text/event-stream' && resSrc !== null && !rawCut
        ? sseVetoLinkScan(resSrc, carriesBrokerCutMark(rh) ? BROKER_CUT : COMPLETE_EOF)
        : null
  for (const v of [...raw, rh['content-location'], rh.location, rh['content-disposition']])
    if (v) add(v)
  for (const t of sse?.texts ?? []) add(t)
  if (!records && isDocument(ex) && ex.responseBody)
    addText(ex.responseBody, false, t => namesObjectInDocument(t) && addId(t))
  const visit = leafVisitor(add, { onEntry: k => (add(k), 'descend') })
  if (rawCut || sse?.linksTruncated === true) linksTruncated = true
  for (const root of roots)
    if (walkJsonBounded(root, visit).kind === 'budget_exhausted') linksTruncated = true
  return { objectIds: Object.freeze([...ids]), linksTruncated }
}
type VetoLinkReading = { readonly fact: FactExchange; readonly roots: readonly unknown[] }
/**
 * recall-992d87b2df (VETO links only): a batch's failed calls served nothing, so their inputs are no public sighting.
 * Exact codec scrub over one lossless reply only (the wire text's unique reading equals every sealed reading).
 */
function failedCallScrub(f: FactExchange, procedures: number): FailedCallInputScrub | null {
  const text = f.isBatch ? f.responseBody : null,
    reply = text === null ? null : parseWireJsonText(text),
    sealed = reply?.kind === 'unique' ? sealedResponseJsonReadings(f) : null
  if (text === null || reply?.kind !== 'unique' || sealed?.kind !== 'read') return null
  if (!sealed.readings.every(r => JSON.stringify(r) === JSON.stringify(reply.value))) return null
  if (f.transport === 'trpc')
    return trpcScrub(f.method, f.pathAndQuery, f.requestBody, reply.value, procedures)
  return f.transport === 'jsonrpc' ? jsonRpcScrub(f.requestBody, text) : null
}
function vetoLinkReading(
  raw: RawFactExchangeInput,
  fact: FactExchange,
  roots: readonly unknown[],
  requestWire: RequestWireBody,
  procedures: number,
): VetoLinkReading {
  const scrub = failedCallScrub(fact, procedures)
  if (scrub === null) return { fact, roots }
  const pathAndQuery = scrub.kind === 'query' ? scrub.pathAndQuery : fact.pathAndQuery,
    requestBody = scrub.kind === 'body' ? scrub.requestBody : fact.requestBody,
    wire = scrub.kind === 'body' ? readRequestWireBody(requestBody, undefined) : requestWire,
    requestJson = requestWireJson(wire, MAX_WIRE_BODY_CHARS),
    { origin, method, requestHeaders: headers } = fact,
    reqIn = { origin, method, path: pathAndQuery, headers, body: codecRequestBody(wire) }
  const { args } = decodeRequestArgsMeta(reqIn, decodeProtocolRequest(reqIn)),
    objectIds = extractObjectIds(raw, pathAndQuery, requestJson, roots[1], roots[2])
  return {
    fact: { ...fact, pathAndQuery, requestBody, objectIds },
    roots: [requestJson, roots[1], roots[2], args],
  }
}
interface NormalizedExchange {
  readonly fact: FactExchange
  /** Veto-polarity substance: truncated wire body or optional-auth `WWW-Authenticate` text body still vetoes. */
  readonly vetoSub: boolean
  /** Veto polarity: one reading of a repeated-key reply served data, even when the fold in `fact` reads a refusal. */
  readonly servedReading: boolean
  /** Oversized (`> MAX_JSON_PARSE_CHARS`) JSON response wire text: never confirms a probe, still vetoes on 2xx. */
  readonly oversizedJson: boolean
  /** A request or response header name repeats once case-folded (graph integrity fails closed). */
  readonly repeatedHeaders: boolean
  /** C69 M5 public-veto link reading; roots: request / response / decoded JSON / args. */
  readonly vetoLinks: VetoLinkReading
}
function normalizeExchange(raw: RawFactExchangeInput): NormalizedExchange {
  const freeze = Object.freeze
  const origin = normalizeOrigin(raw.origin),
    method = (raw.method || 'GET').trim().toUpperCase() || 'GET',
    pathAndQuery = (raw.pathAndQuery ?? raw.route ?? '/').trim() || '/'
  const lReq = lowerHeaders(raw.requestHeaders),
    lRes = lowerHeaders(raw.responseHeaders)
  const requestHeaders = lReq.headers,
    responseHeaders = lRes.headers,
    requestBody = typeof raw.requestBody === 'string' ? raw.requestBody : null,
    responseBody = typeof raw.responseBody === 'string' ? raw.responseBody : null
  // C60-S3B: raw wire text is authoritative; a pre-parsed `requestJson` is read only when no wire text was recorded.
  const requestWire = readRequestWireBody(requestBody, raw.requestJson)
  const requestJson = requestWireJson(requestWire, MAX_WIRE_BODY_CHARS)
  const responseJson =
    raw.responseJson !== undefined
      ? raw.responseJson
      : sealedResponseJson(responseBody, responseHeaders)
  const status = typeof raw.status === 'number' && Number.isFinite(raw.status) ? raw.status : null
  const reqIn = {
    origin,
    method,
    path: pathAndQuery,
    headers: requestHeaders,
    body: codecRequestBody(requestWire),
  }
  const dReq = decodeProtocolRequest(reqIn)
  const { args, decodeSucceeded } = decodeRequestArgsMeta(reqIn, dReq)
  const argSlots = freeze(dReq.argSlots.map(s => freeze({ ...s })))
  const resIn = {
    status: status ?? 0,
    headers: responseHeaders,
    body: responseBody ?? undefined,
    json: responseJson,
  }
  const dRes = decodeProtocolResponse(dReq, resIn)
  // WCC-03: a JSON-RPC event stream is read by its one trusted reply; mask and job-stub readings see its `result`s.
  const stream = rpcEventStreamOf(dReq, resIn),
    streamed = stream.kind === 'reply',
    replyJson = streamed ? stream.json : responseJson,
    results = streamed ? rpcResultsOf(stream.json) : []
  const hasTypedDenialError = detectTypedStructuredDenial(dReq, dRes, responseJson, status)
  const semanticOutcome = dRes.outcome
  const semanticOutcomeBasis = semanticOutcomeBasisOf(
    dRes,
    responseJson,
    status,
    hasTypedDenialError,
  )
  const isJobStub =
      detectJobStub(status, responseJson, raw.isJobStub) ||
      (streamed && results.every(r => detectJobStub(status, r))),
    isMasked = detectMaskedPayload(streamed ? results : responseJson, responseBody, raw.isMasked),
    attestedAuthHeaders = canonicalAttestedAuthHeaders(raw.attestedAuthHeaders),
    wireAuthCustody = sealWireAuthCustody(raw.wireAuthCustody),
    hasAuthHeaders =
      Object.keys(requestHeaders).some(exchangeAuthHeaderPredicate({ attestedAuthHeaders })) ||
      sealedPersonaSession(wireAuthCustody) !== null
  // C69 (G7 / M3c): non-JSON text is non-substantive only on a structural session boundary (no English word lists).
  const decodedJson = dRes.dataPayload !== undefined ? dRes.dataPayload : responseJson
  let payload: JsonSubstantiveness = 'empty',
    vetoTextSub = false
  if (replyJson !== undefined) {
    payload = payloadSubstantiveness(
      jsonSubstantiveness(replyJson),
      jsonSubstantiveness(decodedJson),
    )
  } else if (dRes.hasSubstantiveData && responseBody?.trim()) {
    const step = { status, method, pathAndQuery, responseHeaders, body: responseBody }
    const outcome = foldTranscriptEntryOutcome({ origin, step }, dReq)
    const sb = { outcome, presentedCredential: hasAuthHeaders, body: responseBody }
    const boundary = (h: Readonly<Record<string, string>>): boolean =>
      classifySessionBoundary({ ...sb, responseHeaders: h }) === 'boundary'
    if (!boundary(responseHeaders)) payload = 'substantive'
    else
      vetoTextSub =
        Boolean(responseHeaders['www-authenticate']?.trim()) &&
        !boundary({ ...responseHeaders, 'www-authenticate': '' })
  }
  // C91 SG-6/M4: veto polarity never reads the credit-side job-stub shape (a stub-shaped public body still served data).
  const vetoSubstantive = !isMasked && semanticOutcome === 'ok' && payload === 'substantive'
  const isSubstantive = !isJobStub && vetoSubstantive
  const rt = responseBody?.trim() ?? '',
    oversizedJson =
      !isMasked &&
      responseJson === undefined &&
      rt.length > MAX_JSON_PARSE_CHARS &&
      (rt[0] === '{' || rt[0] === '[')
  const actorPersona =
    typeof raw.actorPersona === 'string' && raw.actorPersona.trim().length > 0
      ? raw.actorPersona.trim()
      : null
  // C104a W0-A1: legacy (unattested) anonymity is the host's one unauthenticated-persona id table, never a regex.
  const legacy = actorPersona && !isUnauthenticatedPersonaId(actorPersona) ? actorPersona : null,
    canonicalActor = canonicalActorOf(wireAuthCustody, legacy),
    credentialFree =
      lReq.recorded && hasNoCredential({ requestHeaders, attestedAuthHeaders, wireAuthCustody })
  const fact: FactExchange = Object.freeze({
    exchangeId: raw.exchangeId,
    seq: raw.seq,
    timestampMs:
      typeof raw.timestampMs === 'number' && Number.isFinite(raw.timestampMs)
        ? raw.timestampMs
        : null,
    hostOrder: hostOrderOf(raw.sentOrder, raw.doneOrder),
    hostOrderStamp: hostOrderStampOf(raw.sentOrder, raw.doneOrder),
    hostMs: hostMsOf(raw.startedAtMs, raw.endedAtMs),
    origin,
    method,
    pathAndQuery,
    pathTemplate: dReq.key.pathTemplate,
    transport: dReq.transport,
    opId: dReq.opId,
    operationKey: dReq.operationKey,
    isReadOperation: dReq.isReadOperation,
    isBatch: isBatchOperation(dReq),
    procedure: soleProcedureOf(dReq),
    arm: isFactExchangeArm(raw.arm) ? raw.arm : 'other',
    actorPersona,
    canonicalActor,
    attestedActorState: attestedActorStateOf(wireAuthCustody, actorPersona, credentialFree),
    tenant: normLower(raw.tenant),
    role: normLower(raw.role),
    isAnonymous: canonicalActor === null && !hasAuthHeaders,
    cleanSession: raw.cleanSession !== false,
    wireAuthCustody,
    armIdentity: armIdentityOfRecord(raw.armIdentity),
    semanticOutcome,
    semanticOutcomeBasis,
    status,
    hasTypedDenialError,
    isSubstantive,
    isJobStub,
    isMasked,
    entityId: normLower(raw.entityId),
    objectIds: extractObjectIds(raw, pathAndQuery, requestJson, responseJson, decodedJson),
    requestHeaders,
    hasRecordedRequestPlane: lReq.recorded,
    attestedAuthHeaders,
    requestBody,
    requestJson,
    args,
    argSlots,
    decodeSucceeded,
    responseHeaders,
    responseBody,
    responseJson,
    responseBinary: raw.responseBinary ? freeze({ ...raw.responseBinary }) : null,
    emittedCapabilities: freeze([...(raw.emittedCapabilities ?? [])]),
    consumedCapabilities: freeze([...(raw.consumedCapabilities ?? [])]),
    hasAuthHeaders,
    ...sessionEvidenceTagsOf(raw),
  })
  const repeatedHeaders = lReq.repeats || lRes.repeats,
    roots = [requestJson, responseJson, decodedJson, args]
  // QA-4F35-A / QA-CF0E-A (veto polarity): data served beside a refusal on any transport is substance (a REST record, a
  // tRPC / JSON-RPC `result` or a GraphQL root, in any sealed reading or batch member). `isSubstantive` stays credit-strict.
  // WCC-03: a streamed refusal is judged by its decoded reply (the sealed JSON readings hold none), and data the stream
  // carried outside that reply (a push, a cut or flawed stream) is substance whatever the reply masks.
  const vetoSub =
    vetoSubstantive ||
    (raw.isMasked !== true && rpcStreamServesBeside(stream)) ||
    (!isMasked && (streamed ? dRes.dataState !== 'none' : servedBesideRefusal(fact))) ||
    (!isMasked && servedBesideBatchFailure(fact, dRes.hasSubstantiveData)) ||
    payload === 'truncated' ||
    (!isMasked && vetoTextSub)
  const servedReading = raw.isMasked !== true && servedInSomeReading(fact, dReq)
  const procedures = dReq.transport === 'trpc' ? dReq.procedures.length : 0,
    vetoLinks = vetoLinkReading(raw, fact, roots, requestWire, procedures)
  return { fact, vetoSub, servedReading, oversizedJson, repeatedHeaders, vetoLinks }
}
/**
 * c60-0a80a4e2f2 / WCC-06 (VETO polarity only): a 2xx tRPC / JSON-RPC / GraphQL reply (codecs reading `hasSubstantiveData`
 * as "any member served data" beside a worst-outcome envelope) whose decode reads a non-refusal failure (`invalid` /
 * `error`: a `BAD_REQUEST` or `INTERNAL_SERVER_ERROR` sibling) while a member served data. {@link servedBesideRefusal}
 * reads refusals only, and `vetoSubstantive` needs `ok`, so the served member minted no public veto. Never credits.
 */
const servedBesideBatchFailure = (f: FactExchange, anyMemberServed: boolean): boolean =>
  anyMemberServed &&
  (f.transport === 'trpc' || f.transport === 'jsonrpc' || f.transport === 'graphql') &&
  f.status !== null &&
  isHttp2xx(f.status) &&
  f.semanticOutcome !== 'ok'
/**
 * VETO polarity only: a 2xx reply whose raw text repeats a JSON key serves unmasked data in either reading, whatever
 * outcome the merged decode names (disagreeing readings are an `error`, never a refusal). Each wire reading is judged
 * alone: the one fold a caller parsed decides neither the refusal nor the mask of the other reading.
 */
const servedInSomeReading = (f: FactExchange, op: DecodedOperation): boolean => {
  const { status, responseHeaders: headers, responseBody: body } = f
  if (status === null || !isHttp2xx(status) || body === null) return false
  const wire = wireBodyOf(body)
  return (
    wire.kind === 'json_duplicate_key' &&
    jsonReadingsOf(wire).some(
      json =>
        !detectMaskedPayload(json, null) &&
        decodeProtocolResponse(op, { status, headers, body, json }).dataState !== 'none',
    )
  )
}
/** Build an immutable, indexed `EvidenceFactGraph` from raw host-verified exchanges and minted canaries. */
export function buildEvidenceFactGraph(input: BuildEvidenceFactGraphInput): EvidenceFactGraph {
  const freeze = Object.freeze
  const dupIds: string[] = [],
    nonMonoIds: string[] = [],
    missingSeqIds: string[] = [],
    repeatedHeaderIds: string[] = [],
    seenIds = new Set<string>(),
    exchangesById = new Map<string, FactExchange>(),
    normalized: FactExchange[] = [],
    norms = new Map<FactExchange, NormalizedExchange>()
  let prevSeq = -1
  for (const raw of input.exchanges) {
    if (typeof raw.seq !== 'number' || !Number.isInteger(raw.seq) || raw.seq < 0)
      missingSeqIds.push(raw.exchangeId)
    else {
      if (raw.seq <= prevSeq) nonMonoIds.push(raw.exchangeId)
      prevSeq = raw.seq
    }
    const norm = normalizeExchange(raw),
      ex = norm.fact
    if (norm.repeatedHeaders) repeatedHeaderIds.push(ex.exchangeId)
    norms.set(ex, norm)
    if (seenIds.has(ex.exchangeId)) dupIds.push(ex.exchangeId)
    else {
      seenIds.add(ex.exchangeId)
      exchangesById.set(ex.exchangeId, ex)
    }
    normalized.push(ex)
  }
  const exchanges = freeze([...normalized].sort((a, b) => a.seq - b.seq))
  const mintedCanaries: readonly MintedCanaryFact[] = freeze(
    (input.mintedCanaries ?? []).map(c =>
      freeze({
        value: c.value.trim(),
        tenant: normLower(c.tenant),
        persona: normLower(c.persona),
        mintExchangeId: c.mintExchangeId?.trim() || null,
        mintSeq: typeof c.mintSeq === 'number' && Number.isFinite(c.mintSeq) ? c.mintSeq : null,
        objectId: normLower(c.objectId),
      }),
    ),
  )
  const objIndex = new Map<string, string[]>(),
    controls: ControlFact[] = [],
    readbacks: ReadbackFact[] = [],
    publicVetoes: PublicVetoFact[] = [],
    interveningMutations: InterveningMutationFact[] = [],
    reflectedCanaries = new Map<string, readonly string[]>(),
    credentialPlane = exchanges.some(e => e.hasAuthHeaders)
  for (const ex of exchanges) {
    for (const oid of ex.objectIds) {
      const list = objIndex.get(oid) ?? []
      list.push(ex.exchangeId)
      objIndex.set(oid, list)
    }
    const base = {
        exchangeId: ex.exchangeId,
        seq: ex.seq,
        origin: ex.origin,
        operationKey: ex.operationKey,
      },
      actor = {
        ...base,
        actorPersona: ex.actorPersona,
        canonicalActor: ex.canonicalActor,
        tenant: ex.tenant,
      }
    if (ex.arm === 'control' || isAuthDenied(ex) || isNotFoundOutcome(ex))
      controls.push(
        freeze({
          ...actor,
          isAnonymous: ex.isAnonymous,
          cleanSession: ex.cleanSession,
          status: ex.status,
          semanticOutcome: ex.semanticOutcome,
          objectIds: ex.objectIds,
        }),
      )
    if (ex.arm === 'readback' || ex.isReadOperation)
      readbacks.push(
        freeze({
          ...actor,
          objectIds: ex.objectIds,
          isSubstantive: ex.isSubstantive,
          isNotFound: isNotFoundOutcome(ex),
        }),
      )
    const wireOk = isHttp2xx(ex.status) || ex.status === HTTP_SWITCHING_PROTOCOLS,
      gqlAnonData =
        ex.transport === 'graphql' && gqlPartialSurvivingData(ex.responseJson, 'control') !== null,
      norm = norms.get(ex),
      oversized = norm?.oversizedJson === true,
      anonSub =
        (servedRecord(ex) && norm?.vetoSub === true) || norm?.servedReading === true || oversized,
      vetoActor =
        ex.canonicalActor === null || (ex.isReadOperation && !ex.hasAuthHeaders && credentialPlane)
    if (vetoActor && wireOk && (isSubstantiveSuccess(ex) || anonSub || gqlAnonData))
      publicVetoes.push(
        freeze({
          ...base,
          transport: ex.transport,
          ...publicVetoObjectIds(
            norm?.vetoLinks.fact ?? ex,
            norm?.vetoLinks.roots ?? [],
            oversized,
          ),
          isSubstantive: ex.isSubstantive || gqlAnonData || anonSub,
        }),
      )
    if (!ex.isReadOperation && mutationMayHaveCommitted(ex)) {
      const grantSignals = freeze(detectShareOrGrantSignals(ex, false))
      interveningMutations.push(
        freeze({
          ...actor,
          isShareOrGrant: grantSignals.length > 0,
          grantSignals,
          targetObjectIds: ex.objectIds,
        }),
      )
    }
    if (mintedCanaries.length > 0) {
      const hits = mintedCanaries.filter(
        c =>
          c.mintExchangeId !== ex.exchangeId &&
          c.value.length >= 4 &&
          hasReflectionInRequest(ex, c.value),
      )
      if (hits.length > 0) reflectedCanaries.set(ex.exchangeId, freeze(hits.map(c => c.value)))
    }
  }
  const objectIds = new Map<string, readonly string[]>()
  for (const [k, v] of objIndex.entries()) objectIds.set(k, freeze(v))
  const integrity: FactGraphIntegrity = freeze({
    ok:
      dupIds.length === 0 &&
      nonMonoIds.length === 0 &&
      missingSeqIds.length === 0 &&
      repeatedHeaderIds.length === 0,
    duplicateExchangeIds: freeze(dupIds),
    nonMonotonicSeqIds: freeze(nonMonoIds),
    missingSeqIds: freeze(missingSeqIds),
    repeatedHeaderExchangeIds: freeze(repeatedHeaderIds),
  })
  return freeze({
    exchanges,
    exchangesById: freezeReadonlyMap(exchangesById),
    mintedCanaries,
    absentAnonRefusalPairs: freeze((input.absentAnonRefusalPairs ?? []).map(p => freeze({ ...p }))),
    objectIds: freezeReadonlyMap(objectIds),
    controls: freeze(controls),
    readbacks: freeze(readbacks),
    publicVetoes: freeze(publicVetoes),
    interveningMutations: freeze(interveningMutations),
    reflectedCanaries: freezeReadonlyMap(reflectedCanaries),
    integrity,
  })
}
