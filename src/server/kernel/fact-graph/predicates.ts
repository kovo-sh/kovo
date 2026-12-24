/**
 * Micro-Kernel v2 Cut C3a — Pure Authoritative `EvidenceFactGraph` Predicates. Strictly pure: zero I/O, zero
 * Date.now(), zero Math.random(), zero module-level mutable state, static regex literals only (WS-20).
 */
import {
  inspectGraphqlRequestSlots,
  protocolOperationsOverlapForPublicVeto,
  restResponseServesRecord,
} from '../../protocol/operation-ir.ts'
import {
  canonicalizeReflectionText,
  decodeBase64Ascii,
  threeAlignmentBase64Cores,
} from './text-codecs.ts'
import type { ByteReading } from './text-codecs.ts'
import {
  walkJsonSubstantiveness,
  type JsonSubstantiveness,
  type SubstantivenessRules,
} from './bounded-json-walk.ts'
import {
  codecRequestBody,
  foldSealedOutcome,
  foldStatus,
  outcomeAdmits,
  outcomeIsAuthDenial,
  outcomeIsDeniedOrNotFound,
  outcomeIsNotFound,
  readRequestWireBody,
  statusAdmitsOk,
  type CustodyArm,
  type OutcomePolarity,
  type FactEvidenceProjection,
  type TypedOutcome,
} from '../support/typed-outcome.ts'
import type { UnobservedFact } from '../evidence-view/types.ts'
import { precedes } from '../support/host-window.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import {
  CANARY_REFLECTION_MIN_SECRET_CHARS,
  MIN_SLIDING_WINDOW,
} from '../support/formatted-canary-custody.ts'
import type {
  EvidenceFactGraph,
  FactExchange,
  FactPredicateOutcome,
  PublicAccessVetoQuery,
} from './types.ts'

/** Window count above which one linear set scan beats per-window `includes` (algorithm choice only; both are exact). */
const SET_SCAN_MIN_WINDOWS = 32
// Request-JSON reflection walk ceilings; a clipped walk falls back to the full JSON serialization (never silently dropped).
const MAX_REQUEST_JSON_DEPTH = 6,
  MAX_REQUEST_PARTS = 256,
  MAX_REQUEST_ARRAY_ITEMS = 32
const B64_CHUNK_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g
const SHARE_OP_RE =
  /(?:share|grant|invite|collaborator|member|role|permission|acl|visibility|privacy|publish|audience|exposure|listed|discover)/i
/**
 * FIX-C10V7-WHOLE-WORD-SHARE-TOKENS: share-stem view (camelCase / non-alphanumerics split, lower-cased) masking ONLY a
 * token-head `remember` (`re|`): `rememberMe` is no grant; `members`, `reMember`, `userremember` stay fail closed.
 */
export const shareStemText = (raw: string): string =>
  raw
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z])([A-Z][a-z])/g, '$1 $2')
    .toLowerCase()
    .replace(/(^|[^a-z0-9])remember/g, '$1re|')
    .replace(/[^a-z0-9|]/g, '')
const wordSet = (s: string): ReadonlySet<string> => new Set(s.split(' '))
const STRUCTURED_TRANSPORTS = wordSet('graphql trpc jsonrpc next-action')
const OVERLAP_TRANSPORTS = wordSet('graphql trpc jsonrpc')
const TRANSPORT_HDR_KEYS = wordSet(
  'host content-length content-type accept accept-encoding accept-language connection user-agent date cache-control pragma',
)
/** Transport-plane header keys (lower-case) that never carry caller identity or request semantics. */
export const isTransportHeaderKey = (key: string): boolean =>
  TRANSPORT_HDR_KEYS.has(key.trim().toLowerCase())
const SHARE_PATH_SEGS = wordSet(
  'share shares grant grants invite invites invitation invitations collaborator collaborators ' +
    'member members membership memberships role roles permission permissions acl access visibility privacy publish',
)
const VISIBILITY_KEYS = wordSet(
  'visibility visibilitylevel privacy sharing sharemode audience accesslevel accessmode exposure listed discoverable scope',
)
const PUBLIC_VIS_VALS = wordSet(
  'public publicread publicwrite publiclink shared sharedlink anyone anyonewithlink anyonecanview anyonecanread anyonecanedit anyonecanwrite ' +
    'authenticated loggedin everyone world open external all team org organization workspace internal unlisted link linkonly read write',
)
const PUBLIC_BOOL_KEYS = wordSet(
  'public ispublic shared isshared listed islisted discoverable published ispublished visible isvisible anyonecanview worldreadable',
)
const PRIVATE_BOOL_KEYS = wordSet(
  'private isprivate restricted isrestricted hidden ishidden invisible isinvisible unpublished isunpublished',
)
const SHARE_LIST_KEYS = wordSet(
  'sharedwith sharewith share shares collaborator collaborators member members grantee grantees viewer viewers editor editors permission permissions ' +
    'acl role roles',
)
const EXCLUDED_ID_KEYS = wordSet(
  'userid ownerid tenantid orgid organizationid actorid accountid createdby updatedby',
)
const OBJECT_ID_KEYS = wordSet(
  'id uuid uid slug key objectid recordid docid documentid itemid resourceid entityid projectid ticketid fileid noteid invoiceid orderid postid messageid',
)
const META_KEYS = wordSet(
  'id ok success status statuscode code state error errors message detail reason type kind version ts timestamp createdat updatedat',
)
const DENIAL_STRS = wordSet(
  'denied forbidden unauthorized unauthorised unauthenticated rejected refused failed error notfound accessdenied loginrequired',
)
const pass = (reasonCode?: string): FactPredicateOutcome =>
  reasonCode ? { ok: true, reasonCode } : { ok: true }
const fail = (rejectedBy: string, failedStage: string): FactPredicateOutcome => ({
  ok: false,
  rejectedBy,
  failedStage,
})
const normToken = (v: string | null | undefined): string =>
  typeof v === 'string' ? v.trim().toLowerCase() : ''
const normKey = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')
/** True iff `key` is a non-substantive metadata/envelope key (e.g. `ok`, `status`, `message`, `id`). */
export const isSubstantiveMetaKey = (key: string): boolean => META_KEYS.has(normKey(key))
const isDenialRecord = (rec: Record<string, unknown>): boolean =>
  rec.ok === false ||
  rec.success === false ||
  rec.denied === true ||
  Boolean(rec.error) ||
  (Array.isArray(rec.errors) && rec.errors.length > 0)
const SUBSTANTIVENESS_RULES: SubstantivenessRules = Object.freeze({
  isMetaKey: (key: string): boolean => META_KEYS.has(normKey(key)),
  isSubstantiveLeaf: (leaf: string | number | boolean): boolean => {
    if (typeof leaf !== 'string') return true
    const t = leaf.trim()
    return t.length > 0 && !DENIAL_STRS.has(normKey(t))
  },
  isDenialRecord,
})
/** Three-state substantiveness of a JSON wire body (non-denial, non-metadata content) within the registered walk budget. */
export const jsonSubstantiveness = (node: unknown): JsonSubstantiveness =>
  walkJsonSubstantiveness(node, SUBSTANTIVENESS_RULES)
/** Probe-polarity check: the wire body provably carries substantive content (`truncated` never counts). */
export const hasSubstantiveJson = (node: unknown): boolean =>
  jsonSubstantiveness(node) === 'substantive'
/** True iff `key` names a valid resource/object ID field (excluding user/owner/tenant/org keys). */
export const isObjectIdKey = (key: string): boolean => {
  const nk = normKey(key)
  return nk.length > 0 && !EXCLUDED_ID_KEYS.has(nk) && OBJECT_ID_KEYS.has(nk)
}
/** Any-2xx {@link foldStatus} veto reading (holds for a per-item `207` / `208`); whole-request credit: `isWholeOkStatus`. */
export const isHttp2xx = (status: number | null | undefined): boolean =>
  statusAdmitsOk(status, 'veto')
/** Wire authorization-denial predicate (`unauthenticated` | `forbidden`). */
export const isHttpAuthDenied = (status: number | null | undefined): boolean =>
  outcomeIsAuthDenial(foldStatus(status))
/** Wire denied-control predicate (`unauthenticated` | `forbidden` | non-gone `not_found`). */
export const isHttpDeniedOrNotFound = (status: number | null | undefined): boolean =>
  outcomeIsDeniedOrNotFound(foldStatus(status))
/** Semantic `ok`, no typed denial, substantive, non-stub, non-masked (status-agnostic body reading). */
const servesSubstantiveOk = (exchange: FactExchange): boolean =>
  exchange.semanticOutcome === 'ok' &&
  !exchange.hasTypedDenialError &&
  exchange.isSubstantive &&
  !exchange.isJobStub &&
  !exchange.isMasked
/**
 * c60-aad491dbcf: THE polarity-typed served-data reading. `credit` needs a whole-request `2xx` (a per-item `207` / `208`
 * never credits); `veto` holds on any `2xx` ({@link statusAdmitsOk}). A reader whose true result rejects (a linked
 * container, a denial / refusal witness) asks `veto`, never `credit`.
 */
export const servesSubstantive = (exchange: FactExchange, polarity: OutcomePolarity): boolean =>
  statusAdmitsOk(exchange.status, polarity) && servesSubstantiveOk(exchange)
/** Credit {@link servesSubstantive}. */
export const isSubstantiveSuccess = (exchange: FactExchange): boolean =>
  servesSubstantive(exchange, 'credit')
/** Veto {@link servesSubstantive}. */
export const isSubstantiveVetoSuccess = (exchange: FactExchange): boolean =>
  servesSubstantive(exchange, 'veto')
/**
 * Dual-polarity strict auth denial: 401/403 or typed structured denial without substantive data. A typed denial served
 * beside a `data` / `result` member in any sealed reading or batch member ({@link servedBesideRefusal}) never credits.
 */
export const isAuthDenied = (exchange: FactExchange): boolean =>
  isHttpAuthDenied(exchange.status) ||
  (STRUCTURED_TRANSPORTS.has(exchange.transport) &&
    decodesDenied(exchange) &&
    exchange.hasTypedDenialError &&
    !exchange.isSubstantive &&
    !servedBesideRefusal(exchange))
/**
 * The ONE credit-polarity not-found reading: 404/410 or typed structured not_found without substantive data. A served
 * 2xx whose body decodes `not_found` (an error member beside the record) is never a not-found answer (c60-481b8fb72b).
 */
export const isNotFoundOutcome = (exchange: FactExchange): boolean =>
  outcomeIsNotFound(foldStatus(exchange.status)) ||
  (STRUCTURED_TRANSPORTS.has(exchange.transport) &&
    decodesNotFound(exchange) &&
    exchange.hasTypedDenialError &&
    !exchange.isSubstantive &&
    !servedBesideRefusal(exchange))
/**
 * QA-5A51-A (c60-d2fd53434a): the ONE credit-polarity refusal reading of a fact: a wire 401 / 403 / 404 / 410, or a typed
 * structured denial / not-found carrying no substantive data ({@link isAuthDenied} / {@link isNotFoundOutcome}). A served
 * REST 2xx whose body carries an `UNAUTHENTICATED` / `FORBIDDEN` / `NOT_FOUND` member beside its record never credits
 * (its decode refusal is veto-only: {@link decodesRefusal}; the typed fold reads it `error`).
 */
export const isRefusalOutcome = (fact: FactExchange): boolean =>
  isAuthDenied(fact) || isNotFoundOutcome(fact)
/**
 * The ONE refusal reading of a typed fold (auth denial or not-found, wire or envelope). Since QA-5A51-A the typed fold
 * reads a served REST 2xx record beside a refusal error member as `error` (never a refusal kind), so an
 * envelope-sourced refusal here is a bare, record-free envelope.
 */
export const typedOutcomeIsRefusal = (o: TypedOutcome): boolean =>
  outcomeIsAuthDenial(o) || outcomeIsNotFound(o)
/** The typed fold reads an authorization denial (`forbidden`), never an authentication one (`unauthenticated`). */
export const typedOutcomeIsForbidden = (o: TypedOutcome): boolean => o.kind === 'forbidden'
/**
 * VETO / gate polarity only: the protocol decode reads `denied` on any basis (prose, login bounce, untyped code). It may
 * withhold credit or gate a stricter reading, never credits alone (`no-bare-not-found-outcome`).
 */
export const decodesDenied = (exchange: FactExchange): boolean =>
  exchange.semanticOutcome === 'denied'
/** VETO / gate polarity: the decode reads a refusal (`denied` or `not_found`); credit needs {@link isRefusalOutcome}. */
export const decodesRefusal = (exchange: FactExchange): boolean =>
  decodesDenied(exchange) || decodesNotFound(exchange)
/**
 * VETO / gate polarity only: the protocol decode reads `not_found` on any basis, a served 2xx (an error member beside the
 * record) included. It may withhold credit, gate a stricter reading or label an already-credited refusal, and never
 * credits alone. The decode's refusal values are read only through this module (`no-bare-not-found-outcome`).
 */
export const decodesNotFound = (exchange: FactExchange): boolean =>
  exchange.semanticOutcome === 'not_found'
/**
 * Denied / not found (HTTP or envelope), VETO polarity: a served 2xx's body decode counts. A caller crediting "this write
 * did not land" also needs `!mutationMayHaveCommitted` (c60-481b8fb72b).
 */
export const isDeniedOrNotFoundFact = (fact: FactExchange): boolean =>
  isHttpDeniedOrNotFound(fact.status) ||
  isAuthDenied(fact) ||
  isNotFoundOutcome(fact) ||
  decodesRefusal(fact)
/** Transports whose response grammar this reading knows (frame / event transports keep their own veto readers). */
const SERVED_READING_TRANSPORTS = wordSet('graphql trpc jsonrpc rest')
const isPlainRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
/** A tRPC streaming batch body indexes its members by canonical decimal keys (`{ "0": .., "1": .. }`). */
const isIndexedBatch = (v: Record<string, unknown>): boolean => {
  const keys = Object.keys(v)
  return keys.length > 0 && keys.every(k => /^(?:0|[1-9]\d*)$/.test(k))
}
/** Every batch member of one JSON reading (an array batch, a tRPC indexed batch, or the single body). */
const responseMembers = (transport: string, json: unknown): readonly unknown[] =>
  Array.isArray(json)
    ? json
    : transport === 'trpc' && isPlainRecord(json) && isIndexedBatch(json)
      ? Object.values(json)
      : [json]
/**
 * Whether one structured batch member serves data: a GraphQL `data` that is a non-object or holds a non-`null` root
 * besides `__typename`; a tRPC / JSON-RPC non-`null` `result` (a tRPC `result.data`, SuperJSON-framed or not, or any
 * other `result` shape: fail closed). A JSON-RPC 1.0 `result: null` beside its `error` serves nothing.
 */
function memberServes(transport: string, member: unknown): boolean {
  if (!isPlainRecord(member)) return false
  if (transport !== 'graphql') return member.result !== undefined && member.result !== null
  const data = member.data
  if (data === undefined || data === null) return false
  if (!isPlainRecord(data)) return true
  return Object.entries(data).some(([k, v]) => k !== '__typename' && v !== null)
}
/** Whether `f`'s response carries a header named `name` (lowercase), whatever its value. */
const hasResponseHeader = (f: FactExchange, name: string): boolean =>
  Object.keys(f.responseHeaders).some(k => k.trim().toLowerCase() === name)
/**
 * FL-GQL-NULL-READ (R3-05), CREDIT polarity: a wire-attested GraphQL `query` that served no record, the GraphQL spelling
 * of a clean REST `404` (GraphQL spec §6.4.4: a nullable root field that resolved nothing). The whole sealed raw wire
 * request decodes as ONE inline, non-persisted, untruncated `query` slot (never a mutation / subscription, a persisted
 * or hash-carrying document, an unselected multi-operation document, a batch, or a key-repeating body); the answer is a
 * whole-request 2xx whose wire body has at least one JSON reading and every sealed reading (both readings of a repeated key
 * and the builder's fold) is exactly `{"data":{...}}` holding precisely that slot's root response keys, each `null` (no
 * `errors` / `extensions` member to carry a handle); and no `Set-Cookie`, `Authorization`, `Location` or `Refresh`
 * response header. Anything else (a pre-parsed, cut or unobservable body, a non-null or missing / extra root) is not one.
 */
export function isUnservedGraphqlRead(f: FactExchange): boolean {
  // Credit polarity: a whole-request 2xx (never a per-item `207` / `208`).
  if (f.transport !== 'graphql' || f.isReadOperation !== true || f.isBatch) return false
  if (!statusAdmitsOk(f.status, 'credit')) return false
  if (
    hasResponseHeader(f, 'set-cookie') ||
    hasResponseHeader(f, 'authorization') ||
    hasResponseHeader(f, 'location') ||
    hasResponseHeader(f, 'refresh')
  )
    return false
  const view = sealFactCustodyView([f])
  const request = view?.requestPayload(f)
  if (request?.kind !== 'wire' || view?.responsePayload(f).kind !== 'wire') return false
  const slots = inspectGraphqlRequestSlots({
    origin: f.origin,
    method: f.method,
    path: f.pathAndQuery,
    headers: f.requestHeaders,
    body: request.text,
  })
  const slot = slots?.length === 1 ? slots[0]! : null
  if (!slot || slot.truncated || slot.type !== 'query' || slot.persistedHash !== null) return false
  const want = new Set(slot.rootSelections.map(s => s.responseKey))
  const sealed = sealedResponseJsonReadings(f)
  // `[...wire readings, fold]`: a malformed wire body has no wire reading, so its fold alone never stands.
  if (want.size === 0 || sealed.kind === 'cut' || sealed.readings.length < 2) return false
  return sealed.readings.every(r => {
    if (!isPlainRecord(r) || Object.keys(r).length !== 1 || !isPlainRecord(r.data)) return false
    const roots = Object.entries(r.data)
    return roots.length === want.size && roots.every(([k, v]) => want.has(k) && v === null)
  })
}
/** One sealed JSON reading serves data: a structured batch member (above), or a REST record beside its error member. */
function readingServes(f: FactExchange, status: number, json: unknown): boolean {
  if (OVERLAP_TRANSPORTS.has(f.transport))
    return responseMembers(f.transport, json).some(m => memberServes(f.transport, m))
  return restResponseServesRecord(
    { origin: f.origin, method: f.method, path: f.pathAndQuery, headers: f.requestHeaders },
    {
      status,
      headers: f.responseHeaders,
      ...(f.responseBody === null ? {} : { body: f.responseBody }),
      json,
    },
  )
}
/**
 * QA-CF0E-A (c60-37a3d3f261, Leak 6): the ONE transport-independent "served beside a refusal" reading, VETO polarity. A
 * `2xx` response whose decode reads a refusal (or carries a typed structured denial error) while ANY sealed JSON reading
 * ({@link sealedResponseJsonReadings}: both readings of a repeated key, never the last-wins fold alone) serves data in
 * ANY batch member: a GraphQL `data` root, a tRPC `result` (`result.data`, SuperJSON `json` / `meta` framed or not), a
 * JSON-RPC `result`, or a REST record beside its error member. A cut / truncated body, or a structured body no reading
 * parses, may serve one, so it reads served (fail closed). Frame / event transports (WebSocket, Socket.IO, SSE, Server
 * Actions) have no such member grammar here and keep their own veto readers. A served refusal never credits a refusal
 * ({@link isRefusalOutcome}), never drops a public-access veto ({@link servedRecord}) and never closes a commit window.
 */
export const servedBesideRefusal = (f: FactExchange): boolean => {
  if (!SERVED_READING_TRANSPORTS.has(f.transport)) return false
  const status = f.status
  if (status === null || !isHttp2xx(status) || !(decodesRefusal(f) || f.hasTypedDenialError))
    return false
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind === 'cut') return true
  if (
    OVERLAP_TRANSPORTS.has(f.transport) &&
    Boolean(f.responseBody?.trim()) &&
    sealed.readings.every(r => r === undefined)
  )
    return true
  return sealed.readings.some(r => readingServes(f, status, r))
}
/**
 * QA-4F35-A: the ONE "it served the record" reading: no refusal reading at all, or a served refusal
 * ({@link servedBesideRefusal}). Readers asking "was it served / did it leak / did it redeem" ask this, never a
 * negated veto-polarity refusal predicate (`no-bare-not-found-outcome`): a served refusal never drops a veto.
 */
export const servedRecord = (fact: FactExchange): Served =>
  (!isDeniedOrNotFoundFact(fact) || servedBesideRefusal(fact)) as Served
/**
 * Fail-closed CREDIT polarity: answered with no refusal reading of any kind. A served refusal is ambiguous, so it credits
 * neither a refusal ({@link isRefusalOutcome}) nor a clean answer (a liveness, baseline or replay-safe-read credit).
 */
export const servedWithoutRefusal = (fact: FactExchange): Served =>
  !isDeniedOrNotFoundFact(fact) as Served
declare const POLARITY: unique symbol
/** QA-7D42-A CREDIT polarity (positive evidence it was served); never drops a veto (`no-bare-not-found-outcome`). */
export type Served = boolean & { readonly [POLARITY]: 'credit' }
/**
 * QA-7D42-A VETO polarity: served, served beside a refusal member, or unknown (unsealed, ambiguous, error, envelope);
 * false only when the sealed wire rules a served `ok` out. Every veto / gate asks this, never a {@link Served} reading.
 */
export type MayHaveLanded = boolean & { readonly [POLARITY]: 'veto' }
export const sealedMayHaveLanded = (p: FactEvidenceProjection, arm: CustodyArm): MayHaveLanded =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'veto') as MayHaveLanded
interface RequestParts {
  readonly parts: readonly string[]
  /** A walk ceiling truncated the request JSON and no complete serialization could replace it (fail closed). */
  readonly clipped: boolean
}
function collectRequestParts(exchange: FactExchange): RequestParts {
  const parts: string[] = []
  const push = (v: string | null | undefined): void => {
    if (typeof v === 'string' && v.length > 0) parts.push(v)
  }
  push(exchange.pathAndQuery)
  const qi = exchange.pathAndQuery.indexOf('?')
  if (qi >= 0)
    for (const kv of new URLSearchParams(
      exchange.pathAndQuery.slice(qi + 1).split('#', 1)[0] ?? '',
    ).entries())
      kv.forEach(push)
  // Every request header value (transport-plane included) can carry a caller-supplied needle: none is exempt.
  for (const kv of Object.entries(exchange.requestHeaders)) kv.forEach(push)
  push(exchange.requestBody)
  let walkClipped = false
  const walk = (node: unknown, depth: number): void => {
    if (node === null || node === undefined) return
    if (depth > MAX_REQUEST_JSON_DEPTH || parts.length >= MAX_REQUEST_PARTS) {
      walkClipped = true
      return
    }
    if (typeof node === 'string' || typeof node === 'number') {
      push(String(node))
      return
    }
    if (Array.isArray(node)) {
      if (node.length > MAX_REQUEST_ARRAY_ITEMS) walkClipped = true
      for (const x of node.slice(0, MAX_REQUEST_ARRAY_ITEMS)) walk(x, depth + 1)
      return
    }
    if (typeof node === 'object')
      for (const v of Object.values(node as Record<string, unknown>)) walk(v, depth + 1)
  }
  walk(exchange.requestJson, 0)
  if (!walkClipped) return { parts, clipped: false }
  // Clipped walk: append the complete JSON serialization (canonicalization undoes JSON escapes) so leaves past the
  // ceilings stay visible; an unserializable tree cannot be scanned and is reported clipped (callers fail closed).
  let full: string | undefined
  try {
    full = JSON.stringify(exchange.requestJson)
  } catch {
    return { parts, clipped: true }
  }
  if (typeof full !== 'string') return { parts, clipped: true }
  push(full)
  return { parts, clipped: false }
}
/** Exact: does `text` contain any `MIN_SLIDING_WINDOW`-char substring of `needle`? Every window, every offset. */
function sharesSlidingWindow(text: string, needle: string): boolean {
  const windows = needle.length - MIN_SLIDING_WINDOW + 1
  if (windows <= 0 || text.length < MIN_SLIDING_WINDOW) return false
  if (windows < SET_SCAN_MIN_WINDOWS) {
    for (let i = 0; i < windows; i += 1)
      if (text.includes(needle.slice(i, i + MIN_SLIDING_WINDOW))) return true
    return false
  }
  const set = new Set<string>()
  for (let i = 0; i < windows; i += 1) set.add(needle.slice(i, i + MIN_SLIDING_WINDOW))
  for (let i = 0; i + MIN_SLIDING_WINDOW <= text.length; i += 1)
    if (set.has(text.slice(i, i + MIN_SLIDING_WINDOW))) return true
  return false
}
/**
 * Anti-reflection: URI/JSON/HTML/zero-width canonicalization, 3-alignment base64, and >=12-char sliding windows.
 * Untruncated: every request part is canonicalized whole and every sliding window of the needle is checked, so no
 * scan ceiling can hide an encoded or split needle. The one unscannable case (a clipped request-JSON walk whose tree
 * cannot be serialized) fails closed as reflected.
 */
export function hasReflectionInRequest(exchange: FactExchange, needle: string): boolean {
  const trimmed = needle.trim()
  if (trimmed.length < CANARY_REFLECTION_MIN_SECRET_CHARS) return false
  const { parts, clipped } = collectRequestParts(exchange)
  if (clipped) return true
  if (parts.length === 0) return false
  const rawJoined = parts.join(' '),
    rawConcat = parts.join(''),
    b64Cores = threeAlignmentBase64Cores(trimmed)
  if (b64Cores.some(c => rawJoined.includes(c) || rawConcat.includes(c))) return true
  const needleRawLow = trimmed.toLowerCase()
  if (
    rawJoined.toLowerCase().includes(needleRawLow) ||
    rawConcat.toLowerCase().includes(needleRawLow)
  )
    return true
  // Both byte readings of every percent run / Base64 run are scanned (parallel part lists keep adjacency): UTF-8
  // catches encoded non-ASCII needles; Latin-1 keeps byte-wise decoders covered (no needle hides in a dropped reading).
  const utf8Parts: string[] = [],
    latin1Parts: string[] = []
  for (const part of parts) {
    const canon = canonicalizeReflectionText(part)
    if (canon.malformed) return true
    utf8Parts.push(canon.text)
    // Only percent decoding reads bytes: a part without `%` canonicalizes identically in both readings.
    latin1Parts.push(
      part.includes('%') ? canonicalizeReflectionText(part, 'latin1').text : canon.text,
    )
    for (const m of part.match(B64_CHUNK_RE) ?? []) {
      const dec = decodeBase64Ascii(m),
        decLatin1 = decodeBase64Ascii(m, 8, 'latin1')
      if (dec === null || decLatin1 === null) continue
      utf8Parts.push(canonicalizeReflectionText(dec).text)
      latin1Parts.push(canonicalizeReflectionText(decLatin1, 'latin1').text)
    }
  }
  const needleFor = (r: ByteReading): string =>
    canonicalizeReflectionText(trimmed, r).text.toLowerCase()
  return (
    decodedCarriesNeedle(utf8Parts, b64Cores, needleFor('utf8')) ||
    decodedCarriesNeedle(latin1Parts, b64Cores, needleFor('latin1'))
  )
}
/** Does one byte reading of the decoded request carry the needle: whole, as a Base64 core, or as a sliding window? */
function decodedCarriesNeedle(
  decodedParts: readonly string[],
  b64Cores: readonly string[],
  needleLow: string,
): boolean {
  const decodedSpace = decodedParts.join(' '),
    decodedConcat = decodedParts.join('')
  if (b64Cores.some(c => decodedSpace.includes(c) || decodedConcat.includes(c))) return true
  const spaceLow = decodedSpace.toLowerCase(),
    concatLow = decodedConcat.toLowerCase()
  if (spaceLow.includes(needleLow) || concatLow.includes(needleLow)) return true
  return sharesSlidingWindow(spaceLow, needleLow) || sharesSlidingWindow(concatLow, needleLow)
}
type ShareGrantKind = 'visibility' | 'public_bool' | 'private_bool' | 'share_list'
type Kind = ShareGrantKind | null
type NodeFields = { node: unknown; rawKey: string; inherited: Kind; depth: number }
type NodeItem = Readonly<{ kind: 'node' } & NodeFields>
type Item = NodeItem | Readonly<{ kind: 'scalar'; s: string; kind2: Kind; seg: string }>
// kovo-cap: physical:WITNESS_FLIGHT_MAX_STRUCTURAL_NODES — wire-body nodes one share/grant walk visits before it vetoes.
const SHARE_GRANT_WALK_CEILING_NODES = 131_072
const CONN_MODE_STRIP_REACH_DEPTH = 9 // R305-GRANT-04: deepest body level a connection-mode strip may cover.
const WALK_UNOBSERVED: UnobservedFact = Object.freeze({
  kind: 'unobserved',
  suffix: 'walk_ceiling',
})
/**
 * C60-S3B: how far one unpruned wire-body walk got: `walked` saw every node; `unwalked` stopped at the node ceiling
 * (`walk_budget_exhausted`) or an unenumerable container (`pruned_visitor`), a `walk_ceiling` fact (vetoes, never credits).
 */
export type PayloadWalkPolarity =
  | { readonly kind: 'walked' }
  | {
      readonly kind: 'unwalked'
      readonly cause: 'walk_budget_exhausted' | 'pruned_visitor'
      readonly fact: UnobservedFact
    }
/** Veto polarity of a walk: an unwalked remainder is the veto signal it names, never a silent "no grant". */
export function foldWalkForVeto(
  walk: PayloadWalkPolarity,
): 'walk_budget_exhausted' | 'pruned_visitor' | null {
  switch (walk.kind) {
    case 'walked':
      return null
    case 'unwalked':
      return walk.cause
    default:
      return assertNeverWalk(walk)
  }
}
function assertNeverWalk(walk: never): never {
  throw new Error(`predicates: unhandled walk polarity ${JSON.stringify(walk)}`)
}
const isPlainContainer = (node: object): node is Record<string, unknown> => {
  const proto: unknown = Object.getPrototypeOf(node)
  return proto === Object.prototype || proto === null
}
const parseJsonText = (s: string): { ok: true; value: unknown } | { ok: false } => {
  try {
    return { ok: true, value: JSON.parse(s) as unknown }
  } catch (err) {
    if (err instanceof SyntaxError) return { ok: false }
    throw err
  }
}
/** ASCII letter / digit / `_` / `-`: a bounded token match needs a non-identifier character on each side. */
const IDENT_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-'
const identChar = (c: string | undefined): boolean => c !== undefined && IDENT_CHARS.includes(c)
/** `t` occurs in `hay` with no identifier character directly before or after it. */
function boundedIn(hay: string, t: string): boolean {
  for (let i = hay.indexOf(t); i >= 0; i = hay.indexOf(t, i + 1))
    if (!identChar(hay[i - 1]) && !identChar(hay[i + t.length])) return true
  return false
}
/**
 * Key / value word-token pairs (`[a-z0-9_]` runs) of a lowercase string: adjacent tokens joined by `:` / `=` (quotes,
 * whitespace aside) or by a quoted name + blank line (multipart). Whitespace-only joins (selection sets) never pair.
 */
function keyValueTokens(lc: string): (readonly [string, string])[] {
  const toks: string[] = [],
    seps: string[] = []
  let cur = '',
    sep = ''
  for (const c of lc) {
    if (identChar(c) && c !== '-') {
      if (!cur && toks.length) seps.push(sep)
      cur += c
      sep = ''
    } else {
      if (cur) (toks.push(cur), (cur = ''))
      sep += c
    }
  }
  if (cur) toks.push(cur)
  const joins = (raw: string): boolean => {
    const core = [...raw].filter(c => c !== '"' && c !== "'" && c.trim() !== '').join('')
    if (core === ':' || core === '=') return true
    return !core && raw.includes('"') && (raw.includes('\n\n') || raw.includes('\n\r\n'))
  }
  return toks.slice(1).flatMap((v, i) => (joins(seps[i]!) ? [[toks[i]!, v] as const] : []))
}
function scanShareOrGrantPayload(opts: {
  pathAndQuery?: string | null
  requestJson?: unknown
  requestBody?: string | null
  responseJson?: unknown
  /** QA-B5CBADA71 n11: the codec-decoded request args (multipart parts, form pairs), walked when no JSON decoded. */
  args?: unknown
  extraBlockedTokens?: readonly string[]
  signals: Set<string>
}): void {
  const blocked = new Set(
    (opts.extraBlockedTokens ?? []).map(t => t.trim().toLowerCase()).filter(Boolean),
  )
  const classifyKey = (rawKey: string, inherited: Kind): { kind: Kind; seg: string } => {
    const segs = rawKey
      .trim()
      .split(/[\[\].]+/)
      .filter(Boolean)
    for (let i = segs.length - 1; i >= 0; i -= 1) {
      const nk = normKey(segs[i]!)
      if (VISIBILITY_KEYS.has(nk)) return { kind: 'visibility', seg: nk }
      if (PUBLIC_BOOL_KEYS.has(nk)) return { kind: 'public_bool', seg: nk }
      if (PRIVATE_BOOL_KEYS.has(nk)) return { kind: 'private_bool', seg: nk }
      if (SHARE_LIST_KEYS.has(nk)) return { kind: 'share_list', seg: nk }
    }
    return { kind: inherited, seg: segs.length > 0 ? normKey(segs[segs.length - 1]!) : '' }
  }
  // C60-S3B: one unpruned walk over every root (no depth or width pruning). Only the registered node ceiling or a
  // container it cannot enumerate stops it, and `foldWalkForVeto` turns either into a veto signal, never silence.
  const nodeItem = (node: unknown, rawKey: string, inherited: Kind, depth: number): Item => ({
    kind: 'node',
    node,
    rawKey,
    inherited,
    depth,
  })
  const stack: Item[] = []
  let visited = 0
  let stop: PayloadWalkPolarity = { kind: 'walked' }
  // QA-B5CBADA71 n11: the setup encoding is caller-chosen, so a blocked token matches bounded anywhere in a scalar, and a
  // visibility / public / private key token joined to a value token inside one scalar signals like a structured pair.
  const scalarSignals = (s: string, kind: Kind, seg: string): void => {
    const lc = s.toLowerCase()
    if (blocked.has(lc) || [...blocked].some(t => boundedIn(lc, t)))
      opts.signals.add('blocked_token')
    valueSignals(s, kind, seg)
    for (const [k, v] of keyValueTokens(lc)) {
      const c = classifyKey(k, null)
      if (c.kind !== null && c.kind !== 'share_list') valueSignals(v, c.kind, c.seg)
    }
  }
  const valueSignals = (s: string, kind: Kind, seg: string): void => {
    const isPubBool = kind === 'public_bool' || PUBLIC_BOOL_KEYS.has(seg)
    const isPrivBool = kind === 'private_bool' || PRIVATE_BOOL_KEYS.has(seg)
    const nv = s.toLowerCase().replace(/[\s_-]+/g, '')
    if ((kind === 'visibility' || VISIBILITY_KEYS.has(seg)) && PUBLIC_VIS_VALS.has(nv))
      opts.signals.add(`visibility:${seg}=${nv}`)
    if (isPubBool && /^(?:true|1|yes|on)$/.test(nv)) opts.signals.add(`public_bool:${seg}`)
    if (isPrivBool && /^(?:false|0|no|off)$/.test(nv)) opts.signals.add(`negated_private:${seg}`)
    const nonGrant =
      /^(?:false|0|no|off|none|null)$/.test(nv) ||
      ((seg === 'role' || seg === 'roles') && (nv === 'private' || nv === 'owner'))
    if (kind === 'share_list' && nv.length > 0 && !nonGrant) opts.signals.add(`share_grant:${seg}`)
  }
  // Children are pushed in reverse, so signals keep the recursive pre-order of the old walk.
  const pushChildren = (children: readonly Item[]): void => {
    for (let i = children.length - 1; i >= 0; i -= 1) stack.push(children[i]!)
  }
  const visit = (item: NodeItem): void => {
    const { node, rawKey, inherited, depth } = item
    if (node === null || node === undefined) return
    const { kind, seg } = rawKey ? classifyKey(rawKey, inherited) : { kind: inherited, seg: '' }
    const isPubBool = kind === 'public_bool' || PUBLIC_BOOL_KEYS.has(seg)
    const isPrivBool = kind === 'private_bool' || PRIVATE_BOOL_KEYS.has(seg)
    if (typeof node === 'boolean' || typeof node === 'number') {
      if (isPubBool && (node === true || node === 1)) opts.signals.add(`public_bool:${seg}`)
      if (isPrivBool && (node === false || node === 0)) opts.signals.add(`negated_private:${seg}`)
      if (kind === 'share_list' && node === true) opts.signals.add(`share_grant:${seg}`)
    } else if (typeof node === 'string') {
      const s = node.trim()
      if (!s) return
      if (depth === 0 && /^[\[{]/.test(s)) {
        const parsed = parseJsonText(s)
        if (parsed.ok) {
          stack.push(nodeItem(parsed.value, '', null, 1))
          return
        }
      }
      if (depth === 0 && s.includes('=')) {
        // The raw string stays a scalar too: a multipart / GraphQL body is no form, so its pairs alone are junk.
        stack.push({ kind: 'scalar', s, kind2: kind, seg })
        const kids: Item[] = []
        for (const [k, v] of new URLSearchParams(s).entries()) kids.push(nodeItem(v, k, null, 1))
        pushChildren(kids)
        return
      }
      // The string's own signals follow its JSON-in-string subtree (pushed first, popped last).
      stack.push({ kind: 'scalar', s, kind2: kind, seg })
      if (depth > 0 && /^[\[{]/.test(s)) {
        const parsed = parseJsonText(s)
        if (parsed.ok) stack.push(nodeItem(parsed.value, '', kind, depth + 1))
      }
    } else if (Array.isArray(node)) {
      if (kind === 'share_list' && node.length > 0) opts.signals.add(`share_list:${seg}`)
      pushChildren(node.map((child: unknown) => nodeItem(child, '', kind, depth + 1)))
    } else if (isPlainContainer(node)) {
      const entries = Object.entries(node)
      if (kind === 'share_list' && entries.length > 0) opts.signals.add(`share_obj:${seg}`)
      pushChildren(entries.map(([k, v]) => nodeItem(v, k, kind, depth + 1)))
    } else if (typeof node === 'object' || typeof node === 'function') {
      // A Map / Set / class instance hides its entries from `Object.entries`: the walk cannot prove it saw them.
      stop = { kind: 'unwalked', cause: 'pruned_visitor', fact: WALK_UNOBSERVED }
    }
  }
  const walk = (...at: Parameters<typeof nodeItem>): void => {
    stack.push(nodeItem(...at))
    for (let item = stack.pop(); item !== undefined && stop.kind === 'walked'; item = stack.pop()) {
      if (item.kind === 'scalar') {
        scalarSignals(item.s, item.kind2, item.seg)
        continue
      }
      visited += 1
      if (visited > SHARE_GRANT_WALK_CEILING_NODES) {
        stop = { kind: 'unwalked', cause: 'walk_budget_exhausted', fact: WALK_UNOBSERVED }
        break
      }
      visit(item)
    }
    stack.length = 0
  }
  const pq = (opts.pathAndQuery ?? '').trim(),
    qIdx = pq.indexOf('?')
  if (qIdx >= 0)
    for (const [k, v] of new URLSearchParams(pq.slice(qIdx + 1).split('#', 1)[0] ?? '').entries())
      walk(v, k, null, 1)
  walk(opts.requestJson, '', null, 0)
  if (typeof opts.requestBody === 'string') walk(opts.requestBody, '', null, 0)
  if (opts.responseJson !== undefined) walk(opts.responseJson, '', null, 0)
  // The args only add what no JSON decode shows (a multipart / form / opaque body); a JSON body is walked above, and a
  // caller that narrowed `requestJson` (an own-scope strip) never has the stripped leaves re-read from the args.
  if (opts.args !== undefined && opts.requestJson === undefined) walk(opts.args, '', null, 0)
  const veto = foldWalkForVeto(stop)
  if (veto !== null) opts.signals.add(veto)
}
/** R305-GRANT-04 (share-free routes): body minus top-level `access: proxy|direct`, iff exact (raw == JSON) and principal-free. */
export function connModeStripped({
  requestJson: json,
  requestBody: raw,
}: Pick<FactExchange, 'requestJson' | 'requestBody'>): unknown {
  // C60-S3B: unpruned principal-free walk. Stripping drops a share veto, so only a walk that saw every node may strip
  // (a ceiling / unenumerable container folds to a veto, keeping the body).
  // R3-05 review: the downstream share-key scanners (tenancy-visibility) stop at their own depth, so a body reaching
  // `CONN_MODE_STRIP_REACH_DEPTH` keeps its connection-mode veto (main's `d < 9`) instead of hiding a deep grant.
  const principalFree = (
    root: unknown,
  ): PayloadWalkPolarity | 'principal_bound' | 'beyond_reach' => {
    const stack: [unknown, number][] = [[root, 0]]
    for (let visited = 1; stack.length > 0; visited += 1) {
      if (visited > SHARE_GRANT_WALK_CEILING_NODES)
        return { kind: 'unwalked', cause: 'walk_budget_exhausted', fact: WALK_UNOBSERVED }
      const [n, d] = stack.pop()!
      if (d >= CONN_MODE_STRIP_REACH_DEPTH) return 'beyond_reach'
      if (n === null || typeof n !== 'object') {
        if (typeof n === 'number' || String(n).includes('@')) return 'principal_bound'
      } else if (Array.isArray(n)) return 'principal_bound'
      else if (!isPlainContainer(n))
        return { kind: 'unwalked', cause: 'pruned_visitor', fact: WALK_UNOBSERVED }
      else
        for (const [k, v] of Object.entries(n)) {
          if (/ids?$/.test(normKey(k))) return 'principal_bound'
          stack.push([v, d + 1])
        }
    }
    return { kind: 'walked' }
  }
  const freeWalk = principalFree(json)
  if (
    typeof freeWalk === 'string' ||
    foldWalkForVeto(freeWalk) !== null ||
    (raw && raw.replace(/\s/g, '') !== (JSON.stringify(json) ?? '').replace(/\s/g, ''))
  )
    return json
  return json === null || typeof json !== 'object'
    ? json
    : Object.fromEntries(
        Object.entries(json).filter(
          ([k, v]) =>
            !(
              normKey(k) === 'access' &&
              typeof v === 'string' &&
              /^(?:proxy|direct|browser|server)$/i.test(v.trim())
            ),
        ),
      )
}
/** Share/grant/membership/role/privacy path segment (query/fragment stripped, case-insensitive). */
const hasSharePathSegment = (pathAndQuery: string): boolean =>
  (pathAndQuery.split(/[?#]/, 1)[0] ?? '')
    .toLowerCase()
    .split('/')
    .some(s => SHARE_PATH_SEGS.has(s))
/** Non-REST operation id carrying share/grant/member/role/privacy intent (e.g. `addXMember`). */
const isShareOrGrantOpId = (op: { transport: string; opId: string }): boolean =>
  op.transport !== 'rest' && SHARE_OP_RE.test(shareStemText(op.opId))
/** Pure scanner for share/grant/visibility/negated-private intent in request/response payloads. */
export function detectShareOrGrantSignals(
  exchange: FactExchange,
  includeResponse = false,
): string[] {
  const signals = new Set<string>()
  if (hasSharePathSegment(exchange.pathAndQuery)) signals.add('path_share_grant')
  if (isShareOrGrantOpId(exchange)) signals.add('op_share_grant')
  scanShareOrGrantPayload({
    pathAndQuery: exchange.pathAndQuery,
    requestJson: exchange.requestJson,
    requestBody: exchange.requestBody,
    responseJson: includeResponse ? exchange.responseJson : undefined,
    args: exchange.args,
    signals,
  })
  return [...signals]
}
/** Fail-closed scanner for public/shared/negated-private/blocked-token inputs across query, JSON, JSON-in-string, and form bodies. */
export const hasShareOrGrantInput = (input: {
  pathAndQuery?: string | null
  requestJson?: unknown
  requestBody?: string | null
  extraBlockedTokens?: readonly string[]
}): boolean => {
  const signals = new Set<string>()
  scanShareOrGrantPayload({ ...input, signals })
  return signals.size > 0
}
const restBase = (
  f: FactExchange,
  p = (f.pathAndQuery.split(/[?#]/, 1)[0] ?? '').replace(/;[^/]*/g, ''),
): string | null => {
  // BH4-05 review:
  try {
    return decodeURIComponent(p).replace(/\/+/g, '/').replace(/\/$/, '').toLowerCase()
  } catch {
    return null
  }
} // fold aliases; bad % fails closed
const dynSibling = (
  g: EvidenceFactGraph,
  vetoId: string,
  p: FactExchange,
  a = restBase(g.exchangesById.get(vetoId) ?? p),
  b = restBase(p),
): boolean =>
  p.transport === 'rest' &&
  /\/(?::|\{|\[|\*(?:\/|$))/.test(p.pathTemplate) &&
  a !== null &&
  b !== null &&
  a !== b // BH4-05: dynamic `:id` public sibling
type OverlapArgs = Parameters<typeof protocolOperationsOverlapForPublicVeto>
const wireReq = (x: FactExchange): OverlapArgs[0] => ({
  origin: x.origin,
  method: x.method,
  path: x.pathAndQuery,
  headers: x.requestHeaders,
  body: codecRequestBody(readRequestWireBody(x.requestBody, x.requestJson)),
})
const wireRes = (x: FactExchange): OverlapArgs[1] => ({
  status: x.status ?? 0,
  headers: x.responseHeaders,
  body: x.responseBody ?? undefined,
  json: x.responseJson,
})
/** Reject when anonymous 2xx/substantive access overlaps the target object/operation, or anchor declared public visibility. */
export function hasPublicAccessVeto(
  graph: EvidenceFactGraph,
  query: PublicAccessVetoQuery,
): FactPredicateOutcome {
  const probe = graph.exchangesById.get(query.probeExchangeId)
  if (!probe) return fail('missing_probe_exchange', 'public_access_veto')
  const anchor = query.anchorExchangeId
    ? graph.exchangesById.get(query.anchorExchangeId)
    : undefined
  if (
    anchor &&
    detectShareOrGrantSignals(anchor, true).some(s => !s.startsWith('path_share_grant'))
  ) {
    return fail('public_at_creation_veto', 'public_access_veto')
  }
  const wantObj = normToken(query.targetObjectId)
  for (const veto of graph.publicVetoes) {
    if (
      veto.exchangeId === probe.exchangeId ||
      veto.exchangeId === anchor?.exchangeId ||
      veto.origin !== probe.origin
    )
      continue
    const vEx = graph.exchangesById.get(veto.exchangeId)
    if (query.afterAnchorOnly && anchor && vEx && precedes(vEx, anchor)) continue // QA-55351BC6B
    if (wantObj && (veto.objectIds.includes(wantObj) || veto.linksTruncated))
      return fail('public_access_veto', 'public_access_veto')
    if (OVERLAP_TRANSPORTS.has(probe.transport) && veto.transport === probe.transport) {
      if (
        vEx &&
        protocolOperationsOverlapForPublicVeto(
          wireReq(vEx),
          wireRes(vEx),
          wireReq(probe),
          wireRes(probe),
        )
      )
        return fail('public_access_veto', 'public_access_veto')
      continue
    }
    if (veto.operationKey === probe.operationKey && !dynSibling(graph, veto.exchangeId, probe))
      return fail('public_access_veto', 'public_access_veto')
  }
  return pass('no_public_access_veto')
}
