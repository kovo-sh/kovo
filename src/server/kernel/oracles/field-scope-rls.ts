/**
 * V11-M4b K2a Field-Scope Differential Mask oracle (`field_scope_rls`, mechanism `principal_differential_mask`).
 *
 * Covers GraphQL field-level RLS, mutation `RETURNING` projection leaks and read BFLA strictly on ONE
 * `(objectId, fieldPath)` carrying ONE host-minted principal_b canary `c`. Pure, synchronous, fail-closed:
 * zero I/O, zero wall clock / randomness, zero module-level mutable state.
 *
 * Confirms only when ALL hold on the host-built `EvidenceFactGraph`:
 *   1. attribution — `c` is minted exactly once in the host ledger for `objectId`, by the named mint-exchange persona in
 *      the SAME tenant that is not `p_low`, via a 2xx mint exchange whose request carries `c` exactly once;
 *   2. privileged sight — `p_priv` (canary tenant, distinct from `p_low`) reads `c` at exactly `fieldPath` of
 *      `objectId` in a clean 2xx after the mint; `p_low` is a named principal of the canary tenant or another one;
 *   3. replay-stable mask — EVERY `p_low` replay of that canonical read after the mint (under `p_low`'s tenant) is
 *      a 2xx typed auth error that names the field, or a 2xx returning `objectId` where priv read it with `fieldPath`
 *      omitted/null/redacted, never `c`; at least one replay under the witness session precedes AND one follows the
 *      contract violation. A whole-record denial (401/403/404, or a 2xx typed error that never names the field) names no
 *      field policy in any tenant and never earns that bracket; 400/410/422/5xx/untyped errors fail closed;
 *   4. anon veto — no credential-less / guest-role / non-tenant exchange ever observes `c` (plain or base64), and at least
 *      one complete anonymous answer to the contract violation's own request, sent after the mint, was a clean refusal or
 *      a whole 2xx without `c` (`isUsableAnonAnswer`; a lost request, 5xx or 429 never tells a private field from a public one);
 *   5. non-echo — no exchange other than the mint carries `c` in its request (strict reflection check);
 *   6. contract violation — a DIFFERENT `p_low` op returns `c` in a 2xx (never a path/case/query re-spelling of the canonical
 *      read, nor the un-aliased field on the canonical root operation): inside the representation of `objectId`, or
 *      (W3B-1 projection) verbatim in the sealed body of an op whose `operationKey` differs from the canonical read's;
 *   7. no committed mutation lands inside the mask window; a hidden (404) mask or a projection credit widens that
 *      window to span the mint and the privileged read;
 *   8. `p_low` holds no platform scope (`holdsPlatformScope`): such a reader is entitled across tenants, in either witness.
 */
import { isSessionCaptureHeader } from '../../core/http/credential-headers.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { errorObjMatchesTypedCode } from '../fact-graph/builder.ts'
import {
  hasReflectionInRequest,
  decodesDenied,
  isAuthDenied,
  isHttp2xx,
  isHttpAuthDenied,
} from '../fact-graph/predicates.ts'
import { canonicalizeReflectionText, threeAlignmentBase64Cores } from '../fact-graph/text-codecs.ts'
import {
  isSessionUnattested,
  type EvidenceFactGraph,
  type FactExchange,
  type MintedCanaryFact,
} from '../fact-graph/types.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { BindingStep } from '../invariants/impact-step-binding.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import {
  actorIdRequirement,
  bindEvidence,
  operationRequirement,
} from '../support/evidence-binding.ts'
import {
  type RenewalBasis,
  renewedWithin,
  sealedPersonaSession,
  sharesSealedLineage,
} from '../support/evidence-binding-types.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import {
  exchangeIsPostRedirectGet,
  foldSealedOutcome,
  foldStatus,
  outcomeIsDeniedOrNotFound,
} from '../support/typed-outcome.ts'
import {
  credentialAtomContrast,
  credentialHeaderEntries,
  credentialValueAtoms,
  credPair,
  principalCredParity,
} from '../support/request-credentials.ts'
import { sealFactTranscript } from '../support/shared-authz-bedrock.ts'
import { sealedRequestBody } from '../support/tenancy-wire-primitives.ts'
import { ambiguousTarget, sameConcreteTarget } from '../support/tenancy-visibility-helpers.ts'
import { boundedContains } from '../support/bounded-contains.ts'
import { holdsPlatformScope } from '../support/tenant-boundary-relation.ts'
import { isNamedTenant, normStr } from '../support/tenant-identity.ts'
import { safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import { asksAnonymously, isUsableAnonAnswer } from '../support/field-scope-anon-control.ts'
import * as fsm from '../support/field-scope-membership.ts'

/** Type-only: the reject codes `leads/reject-codes/tenancy.ts` must classify (it fails `tsc` on a gap). */
export type FieldScopeRlsRejectCode =
  | 'anon_public_veto'
  | 'anon_public_veto_unobserved'
  | 'canary_ambiguous_mint'
  | 'canary_echo'
  | 'canary_mint_ambiguous_field'
  | 'canary_mint_unbound'
  | 'canary_object_mismatch'
  | 'canary_owned_by_low'
  | 'canary_tenant_unbound'
  | 'canary_unminted'
  | 'canary_weak'
  | 'effect_policy_open'
  | 'exchange_missing'
  | 'field_path_is_identity'
  | 'field_path_malformed'
  | 'field_scope_anon_control_missing'
  | 'graph_integrity'
  | 'input_malformed'
  | 'intervening_grant'
  | 'mask_canary_unobserved'
  | 'mask_not_policy'
  | 'mask_not_replayed'
  | 'mask_record_denied_ambiguous'
  | 'mask_unstable'
  | 'object_missing'
  | 'object_response_unobserved'
  | 'object_type_ambiguous'
  | 'order_before_mint'
  | 'principal_not_distinct'
  | 'privileged_field_mismatch'
  | 'privileged_not_observed'
  | 'prober_platform_scope'
  | 'tenant_mismatch'
  | 'witness_is_canonical'
  | 'witness_no_canary'
  | 'witness_not_2xx'
  | 'witness_session_unbound'
  | 'witness_session_unobserved'

export interface FieldScopeRlsClaim {
  /** Host-minted principal_b canary `c`. */
  readonly canary: string
  /** principal_b / privileged resource identity (primary id value of the object representation). */
  readonly objectId: string
  /** Dot-separated field path relative to the object representation (e.g. `salary`, `profile.ssn`). */
  readonly fieldPath: string
  /** `p_priv` canonical read that observes `c` at `(objectId, fieldPath)`. */
  readonly privilegedExchangeId: string
  /** `p_low` alternate op (alias / nested resolver / mutation RETURNING / alternate read) returning `c`. */
  readonly witnessExchangeId: string
}
export interface FieldScopeRlsInput {
  readonly graph: EvidenceFactGraph
  readonly claim: FieldScopeRlsClaim
}
export interface FieldScopeRlsVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'field_scope_rls'
  readonly mechanism: 'principal_differential_mask'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly tenant: string | null
    readonly privilegedActor: string | null
    readonly lowActor: string | null
    readonly maskExchangeIds: readonly string[]
    readonly witnessOperationKey: string | null
  }
}

const MIN_CANARY_LEN = 12,
  MAX_FIELD_SEGMENTS = 8,
  HTTP_UNAUTHORIZED = 401
const PRIMARY_ID_KEYS: ReadonlySet<string> = new Set([
  'id',
  '_id',
  'uuid',
  'uid',
  'objectid',
  'nodeid',
])
const REDACTED_RE = /^(?:[*•xX#·-]{3,}|\[?(?:redacted|hidden|masked|withheld|restricted)\]?|n\/a)$/i
const FIELD_SEGMENT_RE = /^[A-Za-z_$][A-Za-z0-9_$-]{0,63}$/
const ANON_ROLES: ReadonlySet<string> = new Set([
  'anon',
  'anonymous',
  'guest',
  'public',
  'unauthenticated',
  'visitor',
])

type Rec = Readonly<Record<string, unknown>>
/**
 * `hidden`: a wire 404 in priv's media type (W3B-1). `record_denied`: a wire 401/403 in priv's media type, or a 2xx that
 * neither names the field in a typed denial nor masks it where priv read it. Neither is ever credited (FP-05): both deny the
 * record. `denied`: a 2xx typed denial of the field itself.
 */
type MaskKind = 'denied' | 'record_denied' | 'hidden' | 'masked' | 'leaked' | 'not_policy'

const isRec = (v: unknown): v is Rec => v !== null && typeof v === 'object' && !Array.isArray(v)
const keyNorm = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')

/** The sealed ref of `f` in view `v` (`null` = no view, or an exchange the view never admitted). */
function factRef(v: EvidenceView | null, f: FactExchange) {
  const r = v?.ref(f.exchangeId)
  return v && r && !('kind' in r) ? r : null
}
/** C78-W3B `Before`: host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'field_scope_arm_not_before')
const hostOrder = (v: EvidenceView, a: string, b: string) =>
  evaluateObligationTree(BEFORE, v, { arms: { a, b }, groups: {} })
/** Host order places `a` strictly before `b` (no view, unsealed, unordered, concurrent or straddled: never). */
function placedBefore(v: EvidenceView | null, a: FactExchange, b: FactExchange): boolean {
  return !!v && hostOrder(v, a.exchangeId, b.exchangeId).ok
}
/**
 * Response wire text of `f` as view `v` holds it: the whole raw body, `''` when no response body exists or custody kept
 * only the pre-parsed `responseJson` record (scanned beside it); `null` = unobservable (a cut body, an exchange the view
 * never admitted). Unobservable readings never credit and never refute as an observed hit/ambiguity. R3-05: a status-less
 * exchange is excluded as `envelope_absent` while its raw body may still show `c`, so every excluded exchange is unobservable.
 */
function sealedResponseText(v: EvidenceView | null, f: FactExchange): string | null {
  const r = v?.ref(f.exchangeId)
  if (!v || !r || 'kind' in r) return null
  const t = v.rawBodyText(r, 'response')
  if (!('kind' in t)) return v.read(t)
  return t.suffix === 'envelope_absent' || t.suffix === 'pre_parsed_lossy' ? '' : null
}
/** Sealed response media type (parameters dropped, lowercased; `''` = none); `null`: no view, unadmitted, repeated or comma-folded. */
function sealedMediaType(v: EvidenceView | null, f: FactExchange): string | null {
  const r = v?.ref(f.exchangeId)
  if (!v || !r || 'kind' in r) return null
  const values = v.wireHeaders(r, 'response', 'content-type')
  if ('kind' in values || values.length > 1) return null
  if (values.length === 0) return ''
  const raw = v.read(values[0]!)
  if (raw.includes(',')) return null
  return (raw.split(';', 1)[0] ?? '').trim().toLowerCase()
}
/**
 * C84-W2 (M3): a mask's wire 401 / 403 is a policy denial only when the seal folds it to a `wire_status` denial in the
 * privileged read's response media type: an edge / WAF challenge off the API's media type never answers the field policy.
 */
function boundWireDenial(
  v: EvidenceView | null,
  ex: FactExchange,
  privMedia: string | null,
): boolean {
  const r = v?.ref(ex.exchangeId)
  if (!v || !r || 'kind' in r || privMedia === null) return false
  const o = foldSealedOutcome(v, r)
  return o.kind === 'denied' && o.basis === 'wire_status' && sealedMediaType(v, ex) === privMedia
}
/**
 * W3B-1 hidden-object mask: `null` unless the seal folds the mask to a wire `not_found` (never `410` gone, never an
 * envelope-decoded miss); then whether it binds, i.e. sits in the privileged read's own response media type. The caller
 * pins the rest: `p_priv` read `c` at `(objectId, fieldPath)` on this exact concrete target in a clean 2xx, the mask
 * carries no `c`, and the mutation window then spans the privileged read (a delete never poses as a mask).
 */
function wireNotFoundMask(
  v: EvidenceView | null,
  ex: FactExchange,
  privMedia: string | null,
): boolean | null {
  const r = factRef(v, ex)
  if (!v || !r) return null
  const o = foldSealedOutcome(v, r)
  if (
    o.kind !== 'other' ||
    o.outcome.kind !== 'not_found' ||
    o.outcome.gone ||
    o.outcome.source !== 'wire'
  )
    return null
  return privMedia !== null && sealedMediaType(v, ex) === privMedia
}
/**
 * C60-S4B: the sealed response repeats a JSON key (a last-wins fold hides a reading). QA-00A3229A9: an unobservable body
 * (cut, unadmitted) is `unobserved`, never folded into an observed repeat (missing evidence never refutes). C60-8E96:
 * a body custody kept only pre-parsed (`pre_parsed_lossy`) has no wire text to scan, so the folded record is never
 * attested `unique` either; only a recorded body or a truly absent one (`envelope_absent`) is.
 */
function responseKeyReading(
  v: EvidenceView | null,
  f: FactExchange,
): 'repeated' | 'unique' | 'unobserved' {
  const r = v?.ref(f.exchangeId)
  if (!v || !r || 'kind' in r) return 'unobserved'
  const t = v.rawBodyText(r, 'response')
  if ('kind' in t) return t.suffix === 'envelope_absent' ? 'unique' : 'unobserved'
  return repeatsJsonKey(v.read(t)) ? 'repeated' : 'unique'
}
/**
 * Plain, escape-canonicalized or base64/base64url-encoded `c` anywhere in the sealed response (veto-side: broad by
 * design). QA-00A3229A9: an unobservable body is `unobserved` (never credits, never refutes as an observed sighting).
 */
function canarySighting(
  v: EvidenceView | null,
  ex: FactExchange,
  c: string,
): 'seen' | 'unseen' | 'unobserved' {
  const body = sealedResponseText(v, ex)
  const t = `${body ?? ''}\n${safeSerialize(ex.responseJson)}`
  if (
    t.includes(c) ||
    canonicalizeReflectionText(t).text.includes(c) ||
    threeAlignmentBase64Cores(c).some(k => t.includes(k))
  ) {
    return 'seen'
  }
  return body === null ? 'unobserved' : 'unseen'
}
/**
 * W3B-1 alternate-surface projection (credit side: narrow by design): the bypass's whole sealed raw response body carries
 * the verbatim host-minted `c` (an aggregate / stats / audit string / HTML / suggestion projection that never repeats
 * the object id), on an operation distinct from the canonical read's. Encoded or escape-folded sightings never credit.
 */
function projectsCanary(
  v: EvidenceView | null,
  low: FactExchange,
  priv: FactExchange,
  c: string,
): boolean {
  if (low.operationKey === priv.operationKey) return false
  const body = sealedResponseText(v, low)
  return body !== null && body.includes(c)
}
/** Unauthenticated / public observer: no persona, no credential material, a guest-like role, or no named tenant. */
const isPublicObserver = (ex: FactExchange): boolean =>
  ex.isAnonymous ||
  ex.canonicalActor === null ||
  !ex.hasAuthHeaders ||
  ANON_ROLES.has(ex.role ?? '') ||
  !ex.tenant ||
  !isNamedTenant(ex.tenant)
/** Number of (escape-canonicalized) `c` occurrences across the request target, headers and sealed body; `null`
 * (unobserved) when the body is unobservable (lossy, unsealed) or the wire body repeats a JSON key: the last-wins fold
 * hides the slot a first-wins server writes (C60-S4B). */
function requestCanaryCount(v: EvidenceView | null, ex: FactExchange, c: string): number | null {
  const sealed = v ? sealedRequestBody(v, ex) : null
  if (sealed === null || repeatsJsonKey(sealed.text)) return null
  const body = sealed.json !== undefined ? safeSerialize(sealed.json) : sealed.text
  let n = 0
  for (const part of [
    ex.pathAndQuery,
    body,
    ...Object.keys(ex.requestHeaders),
    ...Object.values(ex.requestHeaders),
  ]) {
    const t = canonicalizeReflectionText(part).text
    for (let i = t.indexOf(c); i >= 0; i = t.indexOf(c, i + c.length)) n += 1
  }
  return n
}
/** Every error entry in a 2xx body (GraphQL `errors[]`, REST / JSON-RPC / tRPC `error`) is a typed auth denial. */
function errorsAreTypedDenials(json: unknown): boolean {
  for (const item of Array.isArray(json) ? json : [json]) {
    if (!isRec(item)) continue
    const errs: unknown[] = Array.isArray(item.errors)
      ? [...item.errors]
      : item.errors
        ? [item.errors]
        : []
    if (item.error) errs.push(item.error)
    if (!errs.every(e => errorObjMatchesTypedCode(e, 'denied'))) return false
  }
  return true
}
/** Request path with escapes decoded, case folded, duplicate and trailing slashes collapsed (query/fragment dropped). */
const restPath = (ex: FactExchange): string =>
  canonicalizeReflectionText(ex.pathAndQuery.split(/[?#]/, 1)[0] ?? '/')
    .text.toLowerCase()
    .replace(/\/+/g, '/')
    .replace(/\/$/, '') || '/'
/** Re-spelling of the canonical read (dot segment / fragment, or same REST method+path modulo case/slash/query). */
const isCanonicalRespelling = (low: FactExchange, priv: FactExchange): boolean =>
  ambiguousTarget(low.pathAndQuery) ||
  (low.transport === 'rest' &&
    priv.transport === 'rest' &&
    low.method === priv.method &&
    restPath(low) === restPath(priv))
/** W3B-1: a REST path sibling of the canonical read (same method, same depth, <= 1 differing segment) reads another
 * instance of the canonical resource: its whole body is that object's representation, never an objectId projection. */
const isRestSibling = (low: FactExchange, priv: FactExchange): boolean => {
  if (low.transport !== 'rest' || priv.transport !== 'rest' || low.method !== priv.method)
    return false
  const [a, b] = [restPath(low).split('/'), restPath(priv).split('/')]
  return a.length === b.length && a.filter((seg, i) => seg !== b[i]).length <= 1
}
const typenameOf = (node: Rec): string | null =>
  typeof node.__typename === 'string' ? node.__typename : null

/** Normalized primary-id values carried directly by `node` (`id`, `_id`, `uuid`, ...). */
function primaryIds(node: Rec): string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(node)) {
    if (PRIMARY_ID_KEYS.has(keyNorm(k)) && (typeof v === 'string' || typeof v === 'number'))
      out.push(normStr(String(v)))
  }
  return out
}
/** Identity match: the node carries `objectId` as a primary id and NO conflicting primary id. */
const primaryIdMatches = (node: Rec, objectId: string): boolean => {
  const ids = primaryIds(node)
  return ids.length > 0 && ids.every(id => id === objectId)
}
const hasForeignPrimaryId = (node: Rec, objectId: string): boolean =>
  primaryIds(node).some(id => id !== objectId)
/** A response slot as a link to the slot above it (list indexes dropped as `[]`). */
interface WalkPlace {
  readonly step: string
  readonly up: WalkPlace | null
}
function slotOf(place: WalkPlace | null): string {
  const steps: string[] = []
  for (let p = place; p; p = p.up) steps.push(p.step)
  return JSON.stringify(steps.reverse())
}
/**
 * Every object node whose primary id equals `objectId`, in document order, with its response slot. Walks the whole
 * document: the transport and parse ceilings bound its size, and a cut body is already read as unobserved.
 */
function findObjectNodes(json: unknown, objectId: string): ReadonlyMap<Rec, string> {
  const out = new Map<Rec, string>()
  const seen = new Set<object>()
  const stack: { readonly node: unknown; readonly place: WalkPlace | null }[] = [
    { node: json, place: null },
  ]
  for (let at = stack.pop(); at; at = stack.pop()) {
    const { node, place } = at
    if (node === null || typeof node !== 'object' || seen.has(node)) continue
    seen.add(node)
    if (Array.isArray(node)) {
      const item: WalkPlace = { step: '[]', up: place }
      for (let i = node.length - 1; i >= 0; i -= 1) stack.push({ node: node[i], place: item })
      continue
    }
    const rec = node as Rec
    if (primaryIdMatches(rec, objectId)) out.set(rec, slotOf(place))
    for (const [k, v] of Object.entries(rec).reverse())
      stack.push({ node: v, place: { step: k, up: place } })
  }
  return out
}
const objectNodes = (json: unknown, objectId: string): Rec[] => [
  ...findObjectNodes(json, objectId).keys(),
]
const batchItems = (json: unknown): readonly unknown[] => (Array.isArray(json) ? json : [json])
/**
 * A 2xx typed denial speaks of the field only when an error's response `path`, walked through priv's answer to the same
 * request, reaches the `objectId` node and then descends into `segments` (or a parent of it). A path ending at the record,
 * naming another record's field, crossing a list index (the reader's list may differ), or absent denies the record.
 */
const denialNamesField = (
  json: unknown,
  privJson: unknown,
  objectId: string,
  segments: readonly string[],
): boolean =>
  batchItems(json).some((item, i) => {
    const privItem = batchItems(privJson)[i]
    if (!isRec(item) || !Array.isArray(item.errors) || !isRec(privItem)) return false
    return item.errors.some((e: unknown) => {
      const path: readonly unknown[] = isRec(e) && Array.isArray(e.path) ? e.path : []
      let node: unknown = privItem.data
      for (const [at, key] of path.entries()) {
        if (!isRec(node) || typeof key !== 'string') return false
        const rest = path.slice(at)
        if (
          primaryIdMatches(node, objectId) &&
          rest.length <= segments.length &&
          rest.every((k, j) => k === segments[j])
        )
          return true
        node = node[key]
      }
      return false
    })
  })
/** `objectId` nodes a replay served: a record id echoed inside an error entry is the denial's subject, not a masked object. */
function servedObjectNodes(json: unknown, objectId: string): Rec[] {
  const echoed = new Set(
    batchItems(json).flatMap(item =>
      isRec(item) ? objectNodes([item.errors, item.error], objectId) : [],
    ),
  )
  return objectNodes(json, objectId).filter(n => !echoed.has(n))
}
function resolveField(
  node: Rec,
  segments: readonly string[],
): { readonly found: boolean; readonly value: unknown } {
  let cur: unknown = node
  for (const seg of segments) {
    if (!isRec(cur) || !Object.prototype.hasOwnProperty.call(cur, seg))
      return { found: false, value: undefined }
    cur = cur[seg]
  }
  return { found: true, value: cur }
}
/**
 * A replay shows the field masked only on a node standing where priv's answer to the same request served `c`, under the
 * same `__typename`. An id-only stub elsewhere (priv's own stub lacks the field too) or a denial member of a union never
 * selected the field; beside a typed denial a bare omission may be the denial echoing the id, so the field must be present.
 */
function masksServedField(
  ex: FactExchange,
  priv: FactExchange,
  c: string,
  objectId: string,
  segments: readonly string[],
): boolean {
  const served = [...findObjectNodes(priv.responseJson, objectId)].map(([n, slot]) => {
    const { value } = resolveField(n, segments)
    return {
      slot,
      type: typenameOf(n),
      leaks: typeof value === 'string' && boundedContains(value, c),
    }
  })
  const typedDenial = isAuthDenied(ex) || decodesDenied(ex)
  return [...findObjectNodes(ex.responseJson, objectId)].some(([n, slot]) => {
    const twins = served.filter(p => p.slot === slot)
    return (
      twins.length > 0 &&
      twins.every(p => p.leaks && p.type === typenameOf(n)) &&
      (resolveField(n, segments).found || !(typedDenial || errorObjMatchesTypedCode(n, 'denied')))
    )
  })
}
/** `c` inside the object's OWN scope: never descends into nested nodes carrying a different primary id. */
function ownScopeContains(root: unknown, c: string, objectId: string): boolean {
  const seen = new Set<object>()
  const stack: { readonly node: unknown; readonly isRoot: boolean }[] = [
    { node: root, isRoot: true },
  ]
  for (let at = stack.pop(); at; at = stack.pop()) {
    const { node, isRoot } = at
    if (typeof node === 'string') {
      if (boundedContains(node, c)) return true
      continue
    }
    if (!node || typeof node !== 'object') continue
    if (!Array.isArray(node) && !isRoot && hasForeignPrimaryId(node as Rec, objectId)) continue
    if (seen.has(node)) continue
    seen.add(node)
    for (const x of Array.isArray(node) ? node : Object.values(node))
      stack.push({ node: x, isRoot: false })
  }
  return false
}
/**
 * W3B-1 projection attribution: every JSON key / string leaf carrying `c` lies outside any node naming a primary id (an
 * aggregate, stats, audit string or suggestion list); `c` under an identified node belongs to that node (a foreign
 * object, a foreign child, or a same-id node of another type is never objectId's leak). The whole document is walked, and
 * no JSON leaf carrying `c` fails closed. A non-JSON body (HTML, text) has no node to attribute `c` to; a JSON-typed body
 * that never decoded is never read as text.
 */
function unattributedProjection(low: FactExchange, media: string | null, c: string): boolean {
  if (low.responseJson === undefined)
    return media !== null && !media.endsWith('/json') && !media.endsWith('+json')
  let hits = 0
  // Per node, the readings already walked: 1 = outside any identified node, 2 = under one (a shared node may be both).
  const seen = new Map<object, number>()
  const stack: { readonly node: unknown; readonly identified: boolean }[] = [
    { node: low.responseJson, identified: false },
  ]
  for (let at = stack.pop(); at; at = stack.pop()) {
    const { node, identified } = at
    if (typeof node === 'string') {
      if (!node.includes(c)) continue
      if (identified) return false
      hits += 1
      continue
    }
    if (!node || typeof node !== 'object') continue
    const bit = identified ? 2 : 1,
      prev = seen.get(node) ?? 0
    if ((prev & bit) !== 0) continue
    seen.set(node, prev | bit)
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i -= 1) stack.push({ node: node[i], identified })
      continue
    }
    const here = identified || primaryIds(node as Rec).length > 0
    for (const [k, v] of Object.entries(node).reverse())
      stack.push({ node: v, identified: here }, { node: k, identified: here })
  }
  return hits > 0
}
/**
 * Any shared credential atom (persona aliasing: one token labelled as two principals). c60-f31d4393fd: compared per
 * atom, so a shared session cookie beside an extra jar cookie still aliases; masked or unparseable planes fail closed.
 */
const sharesCredential = (a: FactExchange, b: FactExchange): boolean => {
  if (credPair(a).masked || credPair(b).masked) return true
  // P28-K2: sealed custody compares by run-scoped atom HMAC; a shared value or a sealed-vs-header pair never proves two.
  const custody = a.wireAuthCustody !== null || b.wireAuthCustody !== null
  if (custody && !['distinct', 'none'].includes(principalCredParity(a, b))) return true
  // Two labels over one vault value stay one credential after the server renews either into its own cookie.
  if (sharesSealedLineage(a.wireAuthCustody, b.wireAuthCustody)) return true
  const ea = credentialHeaderEntries(a),
    eb = credentialHeaderEntries(b)
  if (ea.length === 0 || eb.length === 0) return false
  return credentialAtomContrast(credentialValueAtoms(ea), credentialValueAtoms(eb)) !== 'disjoint'
}
/** A `2xx` renews the session cookie. A safe read's `401` / `403` / `404` may hand out a visitor's: only a proof links it. */
export function renewalBasisOf({
  method,
  status,
}: Pick<FactExchange, 'method' | 'status'>): RenewalBasis {
  if (isHttp2xx(status)) return 'renewed'
  const refused = outcomeIsDeniedOrNotFound(foldStatus(status))
  return refused && (method === 'GET' || method === 'HEAD') ? 'needs_proof' : 'none'
}
/**
 * A mask replays under `low`'s principal: its header-plane credential fingerprint, or (both sides headerless under
 * sealed persona custody) the sealed actor over one identical custody atom set, or over the cookies the earlier read's
 * own response renewed directly in one jar and slot (`renewedWithin`); any other atom set is unobserved.
 */
function maskPrincipal(v: EvidenceView | null, low: FactExchange, m: FactExchange) {
  const sealed = [low, m].every(
    x =>
      credentialHeaderEntries(x).length === 0 && sealedPersonaSession(x.wireAuthCustody) !== null,
  )
  if (!sealed) return { dimension: 'principal' as const, claim: low, citation: m }
  const renewed = (a: FactExchange, b: FactExchange): boolean =>
    placedBefore(v, a, b) && renewedWithin(a, b, renewalBasisOf(a))
  const same = principalCredParity(low, m) === 'same' || renewed(low, m) || renewed(m, low)
  return actorIdRequirement(low.canonicalActor, same ? m.canonicalActor : null)
}
const isRedactedValue = (v: unknown): boolean =>
  v === undefined ||
  v === null ||
  (typeof v === 'string' && (v.trim() === '' || REDACTED_RE.test(v.trim())))

/** Classify one `p_low` canonical replay; anything that is not a clean auth denial or field mask fails closed. */
function classifyMask(
  v: EvidenceView | null,
  ex: FactExchange,
  c: string,
  objectId: string,
  segments: readonly string[],
  priv: FactExchange,
  privMedia: string | null,
): MaskKind {
  if (canarySighting(v, ex, c) !== 'unseen') return 'leaked'
  if (responseKeyReading(v, ex) !== 'unique') return 'not_policy'
  if (isHttpAuthDenied(ex.status))
    return boundWireDenial(v, ex, privMedia) ? 'record_denied' : 'not_policy'
  const notFound = wireNotFoundMask(v, ex, privMedia)
  if (notFound !== null) return notFound ? 'hidden' : 'not_policy'
  if (!isHttp2xx(ex.status) || ex.isJobStub || !errorsAreTypedDenials(ex.responseJson))
    return 'not_policy'
  const nodes = servedObjectNodes(ex.responseJson, objectId)
  const fieldMasked =
    nodes.length > 0 &&
    nodes.every(n => {
      const r = resolveField(n, segments)
      return !r.found || isRedactedValue(r.value)
    })
  const atField = fieldMasked && masksServedField(ex, priv, c, objectId, segments)
  if (isAuthDenied(ex))
    return atField || denialNamesField(ex.responseJson, priv.responseJson, objectId, segments)
      ? 'denied'
      : 'record_denied'
  const outcomeOk = ex.semanticOutcome === 'ok' || (decodesDenied(ex) && ex.hasTypedDenialError)
  if (!outcomeOk || !fieldMasked) return 'not_policy'
  return atField ? 'masked' : 'record_denied'
}

function verdict(
  ok: boolean,
  rejectedBy: string | null,
  reason: string,
  ctx: {
    tenant?: string | null
    priv?: FactExchange
    low?: FactExchange
    masks?: readonly FactExchange[]
  } = {},
): FieldScopeRlsVerdict {
  return Object.freeze({
    confirmed: ok,
    oracleId: 'field_scope_rls',
    mechanism: 'principal_differential_mask',
    transport: ctx.low?.transport ?? 'unknown',
    rejectedBy,
    reason,
    evidence: Object.freeze({
      tenant: ctx.tenant ?? null,
      privilegedActor: ctx.priv?.canonicalActor ?? null,
      lowActor: ctx.low?.canonicalActor ?? null,
      maskExchangeIds: Object.freeze((ctx.masks ?? []).map(m => m.exchangeId)),
      witnessOperationKey: ctx.low?.operationKey ?? null,
    }),
  })
}
/**
 * BH102: a mask binds only as an exact replay of priv's request (target, args, body, headers), never another projection.
 * The body is the sealed wire text (none sent: the carrier rule decides, as before); a lossy or unsealed body is no
 * step (`null`: unobserved, never bound).
 */
function step(v: EvidenceView | null, x: FactExchange) {
  const r = factRef(v, x),
    t = v && r ? v.rawBodyText(r, 'request') : null
  if (!v || !t || ('kind' in t && t.suffix !== 'envelope_absent')) return null
  const step: BindingStep = {
    method: x.method,
    pathAndQuery: x.pathAndQuery,
    status: x.status,
    actor: { handle: x.canonicalActor },
    requestHeaders: x.requestHeaders,
    responseHeaders: x.responseHeaders,
  }
  return 'kind' in t ? step : { ...step, requestBody: v.read(t) }
}
/**
 * The ledger `mintSeq` names exactly the mint exchange: sealed as two unstamped legacy host-window arms (the cited
 * exchange and a bare ledger arm at `mintSeq`), neither is placed before the other only on the same completion seq.
 */
function ledgerSeqNames(mintSeq: number, mintEx: FactExchange): boolean {
  const ledgerId = `${mintEx.exchangeId}\u0000ledger-mint`
  const v = sealFactTranscript([
    { ...mintEx, hostOrder: null },
    { ...mintEx, exchangeId: ledgerId, seq: mintSeq, hostOrder: null },
  ])
  // Only a `not_before` UNSAT whose sealed relation is `concurrent` names the mint (unsealed / ordered: never).
  const order = v ? hostOrder(v, mintEx.exchangeId, ledgerId) : null
  return (
    order?.ok === false &&
    order.cause.kind === 'not_before' &&
    order.cause.relation === 'concurrent'
  )
}
/** Header plane with per-persona anti-forgery values blanked: those bind by name only. */
const plane = (x: FactExchange) => ({
  ...x,
  requestHeaders: Object.fromEntries(
    Object.entries(x.requestHeaders).map(([k, v]) => [k, isSessionCaptureHeader(k) ? '' : v]),
  ),
})
/** C-BIND-2D: `m` replays priv's exact request (operation, origin, object, headers) under the bypass principal. */
const bindMask = (v: EvidenceView | null, priv: FactExchange, low: FactExchange, m: FactExchange) =>
  bindEvidence([
    operationRequirement(priv, m),
    { dimension: 'object', via: 'impact_step', claim: step(v, priv), citation: step(v, m) },
    maskPrincipal(v, low, m),
    { dimension: 'requestPlane', claim: plane(priv), citation: plane(m) },
  ])
const BRACKET_REASON = 'bypass must be bracketed by masked replays under its own credentials'
const RECORD_DENIED_REASON =
  'a whole-record HTTP 401/403/404 or typed denial denies the record, not the field'
const UNATTESTED_REASON =
  'a cited read, or every bound mask on one side of the bypass, ran on an unattested session'
const ANON_CONTROL_REASON =
  'no usable anonymous answer to the bypass request (lost, cut, 429 or 5xx), so the field may be public: ' +
  'send the same request again without an account, after the mint'
const reject = (
  stage: FieldScopeRlsRejectCode,
  reason: string,
  ctx?: Parameters<typeof verdict>[3],
) => verdict(false, stage, reason, ctx)

const PLATFORM_SCOPE_REASON =
  'p_low holds platform scope: its read is declared authority, no boundary'

/** The membership witness, never credited to a platform-scope outsider (its own refuting checks answer first). */
function membershipVerdict(input: fsm.FieldScopeMembershipInput): fsm.FieldScopeMembershipVerdict {
  const v = fsm.evaluateFieldScopeMembership(input)
  if (!v.confirmed) return v
  const low = input.graph.exchangesById.get(input.claim.witness.arms.t1)
  if (low && !holdsPlatformScope({ actorRole: low.role })) return v
  const rejectedBy: FieldScopeRlsRejectCode = 'prober_platform_scope'
  return Object.freeze({ ...v, confirmed: false, rejectedBy, reason: PLATFORM_SCOPE_REASON })
}

function resolveMint(
  graph: EvidenceFactGraph,
  c: string,
): MintedCanaryFact | FieldScopeRlsRejectCode {
  const mints = graph.mintedCanaries.filter(m => m.value === c)
  if (mints.length === 0) return 'canary_unminted'
  if (mints.length > 1) return 'canary_ambiguous_mint'
  return mints[0]!
}

/** Evaluate the K2a field-scope differential mask. Pure synchronous; every unproven premise fails closed. */
export function evaluateFieldScopeRls(input: FieldScopeRlsInput | fsm.FieldScopeMembershipInput) {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim))
    return reject('input_malformed', 'input must carry graph and claim')
  if (fsm.isMembershipInput(input)) return membershipVerdict(input)
  const { graph, claim } = input
  if (!graph.integrity?.ok)
    return reject(
      'graph_integrity',
      'fact graph has duplicate / non-monotonic / missing seq exchanges',
    )
  // C60: order and bodies are read only through one legacy host-window view of the transcript (`null`: nothing orders).
  const view = sealFactTranscript(graph.exchanges)
  const c = typeof claim.canary === 'string' ? claim.canary.trim() : ''
  const objectId = normStr(claim.objectId)
  const segments = typeof claim.fieldPath === 'string' ? claim.fieldPath.split('.') : []
  if (c.length < MIN_CANARY_LEN || c !== claim.canary)
    return reject('canary_weak', 'canary must be an untrimmed host token >= 12 chars')
  if (!objectId) return reject('object_missing', 'objectId is required')
  if (
    segments.length === 0 ||
    segments.length > MAX_FIELD_SEGMENTS ||
    !segments.every(s => FIELD_SEGMENT_RE.test(s))
  ) {
    return reject(
      'field_path_malformed',
      'fieldPath must be 1..8 dot-separated identifier segments',
    )
  }
  if (PRIMARY_ID_KEYS.has(keyNorm(segments[segments.length - 1]!)))
    return reject('field_path_is_identity', 'fieldPath must not be an id key')

  // 1. Host-ledger canary attribution (victim-owned, same tenant, never p_low).
  const mint = resolveMint(graph, c)
  if (typeof mint === 'string')
    return reject(mint, 'canary must be minted exactly once in the host ledger')
  if (mint.objectId !== objectId)
    return reject('canary_object_mismatch', 'minted canary is attributed to a different object')
  const mintEx = mint.mintExchangeId ? graph.exchangesById.get(mint.mintExchangeId) : undefined
  if (!mintEx)
    return reject('canary_mint_unbound', 'mint exchange is absent from the host transcript')
  // A write's same-origin 302/303 Post-Redirect-Get bounce answered it too (never a read, login sink or canonical move).
  const answered =
    isHttp2xx(mintEx.status) || (!mintEx.isReadOperation && exchangeIsPostRedirectGet(mintEx))
  if (!mintEx.canonicalActor || !answered || !hasReflectionInRequest(mintEx, c))
    return reject('canary_mint_unbound', 'mint must be a named 2xx/PRG write carrying the canary')
  if (mint.persona !== mintEx.canonicalActor)
    return reject(
      'canary_mint_unbound',
      'ledger mint persona disagrees with the mint exchange actor',
    )
  if (requestCanaryCount(view, mintEx, c) !== 1)
    return reject(
      'canary_mint_ambiguous_field',
      'mint request must write the canary into exactly one slot',
    )
  if (mint.mintSeq !== null && !ledgerSeqNames(mint.mintSeq, mintEx))
    return reject('canary_mint_unbound', 'mint seq disagrees with transcript')
  const tenant = mint.tenant
  if (!tenant || !isNamedTenant(tenant) || mintEx.tenant !== tenant)
    return reject('canary_tenant_unbound', 'mint must carry a named tenant')

  // 2. Principals and privileged sight of `c` at exactly (objectId, fieldPath).
  const priv = graph.exchangesById.get(claim.privilegedExchangeId)
  const low = graph.exchangesById.get(claim.witnessExchangeId)
  if (!priv || !low || priv === low)
    return reject('exchange_missing', 'privileged and bypass exchanges must exist and differ')
  const lowActor = low.canonicalActor
  const ctx = { tenant, priv, low }
  if (!lowActor || !priv.canonicalActor || priv.canonicalActor === lowActor)
    return reject('principal_not_distinct', 'need two named principals', ctx)
  // W3B-1: p_low may sit in another named tenant (a cross-tenant projection); its masks then run under its own tenant.
  if (priv.tenant !== tenant || !low.tenant || !isNamedTenant(low.tenant))
    return reject(
      'tenant_mismatch',
      'p_priv must share the canary tenant; p_low needs a named tenant',
      ctx,
    )
  if (mint.persona === lowActor || mintEx.canonicalActor === lowActor)
    return reject('canary_owned_by_low', 'canary minted by p_low', ctx)
  // Host event order: an observation in flight while the mint ran may read the pre-mint state.
  if (!placedBefore(view, mintEx, priv) || !placedBefore(view, mintEx, low))
    return reject('order_before_mint', 'observations must follow the mint', ctx)
  // C60-S4B: a response that repeats a JSON key names no single object representation (first-wins clients read the other).
  const [privKey, lowKey] = [responseKeyReading(view, priv), responseKeyReading(view, low)]
  if (privKey === 'repeated' || lowKey === 'repeated')
    return reject('object_type_ambiguous', 'a cited response repeats a JSON key', ctx)
  // QA-00A3229A9: a cut cited body is missing evidence (deferred until after every refuting check; never confirms).
  const objectUnobserved = privKey === 'unobserved' || lowKey === 'unobserved'
  if (!isHttp2xx(priv.status))
    return reject('privileged_not_observed', 'privileged canonical read must be a clean 2xx', ctx)
  let privType: string | null = null
  if (privKey === 'unique') {
    if (priv.semanticOutcome !== 'ok' || priv.hasTypedDenialError || priv.isMasked) {
      return reject('privileged_not_observed', 'privileged canonical read must be a clean 2xx', ctx)
    }
    const privNodes = objectNodes(priv.responseJson, objectId).filter(n => {
      const r = resolveField(n, segments)
      return r.found && typeof r.value === 'string' && boundedContains(r.value, c)
    })
    if (privNodes.length === 0)
      return reject(
        'privileged_field_mismatch',
        'p_priv does not observe c at (objectId, fieldPath)',
        ctx,
      )
    const privTypes = new Set(privNodes.map(typenameOf))
    if (privTypes.size !== 1)
      return reject(
        'object_type_ambiguous',
        'privileged object representation has conflicting __typename',
        ctx,
      )
    privType = [...privTypes][0] ?? null
  }

  // 3. Anon veto + strict non-echo across the whole transcript.
  let anonUnobserved = false
  for (const ex of graph.exchanges) {
    const anon = isPublicObserver(ex) ? canarySighting(view, ex, c) : 'unseen'
    if (anon === 'seen') {
      return reject(
        'anon_public_veto',
        'an unauthenticated exchange observed the canary (public data)',
        ctx,
      )
    }
    anonUnobserved ||= anon === 'unobserved'
    if (ex !== mintEx && hasReflectionInRequest(ex, c)) {
      return reject(
        'canary_echo',
        'canary appears in a request other than the host mint (echoed / re-written)',
        ctx,
      )
    }
  }
  if ((graph.reflectedCanaries.get(low.exchangeId) ?? []).includes(c))
    return reject('canary_echo', 'bypass request reflects canary', ctx)

  // 4. Replay-stable mask on the canonical read for p_low (derived from the transcript, never cherry-picked).
  const masks = graph.exchanges.filter(
    ex => ex !== priv && ex.canonicalActor === lowActor && sameConcreteTarget(ex, priv),
  )
  // Veto set: every mask that may lie after the mint; credit (bracket) set: masks the host ordered after the mint completed.
  const vetoMasks = masks.filter(ex => ex !== mintEx && !placedBefore(view, ex, mintEx))
  const after = vetoMasks.filter(ex => placedBefore(view, mintEx, ex))
  const maskSightings = new Map(masks.map(m => [m, canarySighting(view, m, c)]))
  if ([...maskSightings.values()].includes('seen'))
    return reject('mask_unstable', 'p_low observed c on the canonical read (no stable mask)', {
      ...ctx,
      masks,
    })
  // QA-00A3229A9: an unobservable mask body is missing mask evidence (deferred; never confirms, never hides a refutation).
  const maskUnobserved = [...maskSightings.values()].includes('unobserved')
  const privMedia = sealedMediaType(view, priv)
  const maskKinds = new Map<FactExchange, MaskKind>()
  let hiddenMask = false
  for (const m of vetoMasks) {
    if (m.tenant !== low.tenant)
      return reject('tenant_mismatch', 'mask replay ran under a different tenant', {
        ...ctx,
        masks: after,
      })
    if (maskSightings.get(m) === 'unobserved') continue
    const kind = classifyMask(view, m, c, objectId, segments, priv, privMedia)
    hiddenMask ||= kind === 'hidden'
    maskKinds.set(m, kind)
    if (kind !== 'denied' && kind !== 'record_denied' && kind !== 'hidden' && kind !== 'masked') {
      return reject(
        'mask_not_policy',
        'canonical p_low replay is not a clean auth denial or field mask',
        { ...ctx, masks: after },
      )
    }
  }
  // Coarse gate: some mask is not host-placed after the bypass, and some not before it. Under a total (wholly unstamped)
  // order this is the old completion-seq test; a straddled side falls through to the strict `sides` bracket below.
  const notPlaced = (rel: 'before' | 'after') =>
    vetoMasks.some(
      m =>
        m !== low && !(rel === 'after' ? placedBefore(view, low, m) : placedBefore(view, m, low)),
    )
  if (!notPlaced('after') || !notPlaced('before')) {
    return reject('mask_not_replayed', 'mask must be observed both before and after the bypass', {
      ...ctx,
      masks: after,
    })
  }
  // C60-S4B: a bracket side holds only masks host-placed against the bypass (sent after it completed / completed before it
  // was sent). A side whose masks all straddle the bypass, or are unordered against it, is missing evidence (unobserved).
  const sides = [
    after.filter(m => placedBefore(view, m, low)),
    after.filter(m => placedBefore(view, low, m)),
  ]
  // C-BIND-2D: a bracketing mask binds to priv's exact request under the bypass principal (`bindMask`).
  // An unbracketed side refutes only when every mask on it contradicts; missing evidence on it is unobserved, which
  // rejects only after every later refuting check passed (never confirms, never hides a refutation).
  const unbracketed = sides
    .map(side =>
      side.length === 0
        ? [{ bound: false as const, kind: 'missing' as const }]
        : side.map(m => {
            const b = bindMask(view, priv, low, m)
            // A reshaped replay is missing mask evidence, never proof the bypass closed (no false retest `fixed`).
            return !b.bound && 'dimension' in b && b.dimension === 'requestPlane'
              ? { ...b, kind: 'missing' as const }
              : b
          }),
    )
    .filter(side => !side.some(b => b.bound))
  const lowCred = credPair(low).hasCred || sealedPersonaSession(low.wireAuthCustody) !== null,
    unobserved =
      lowCred && unbracketed.every(side => side.some(b => !b.bound && b.kind === 'missing'))
  if (!unobserved && (unbracketed.length > 0 || !lowCred)) {
    return reject('witness_session_unbound', BRACKET_REASON, { ...ctx, masks: after })
  }
  if ([low, ...after].some(m => sharesCredential(m, priv))) {
    return reject('principal_not_distinct', 'p_low and p_priv share a credential (persona alias)', {
      ...ctx,
      masks: after,
    })
  }
  // recall-8e7f587989: an earlier replay of `low`'s login beside one more cookie binds nothing, so a value it shares with the
  // mint is no alias once the app told both logins apart without it: the mint's own login made the privileged read that
  // showed `c` where `low` is masked. Any other mask (the mint's session under `low`'s label, say) still speaks for `low`.
  const aliasesMint = (m: FactExchange) =>
    sharesSealedLineage(m.wireAuthCustody, mintEx.wireAuthCustody)
  const toldApart = priv.canonicalActor === mintEx.canonicalActor && aliasesMint(priv)
  const lineageMasks = after.filter(
    m =>
      !toldApart ||
      !sharesSealedLineage(m.wireAuthCustody, low.wireAuthCustody) ||
      bindMask(view, priv, low, m).bound,
  )
  if ([low, ...lineageMasks].some(aliasesMint)) {
    return reject('canary_owned_by_low', 'canary minted by p_low (persona alias)', {
      ...ctx,
      masks: after,
    })
  }
  // C60: a mutation lies outside the mask window only when host order places it wholly before or wholly after every
  // credited mask; one overlapping, straddling, unordered against or unsealed beside a mask may lie inside it.
  // c60-2b4c8a0565: ANY committed mutation in the window may rewrite an RLS-deciding attribute (no wordlist can name
  // them), so every one vetoes. Exempt unless grant-signalled: the bypass (mutation RETURNING) and the masks (exact
  // replays of priv's read request; a POST read is not a write).
  // W3B-1: a hidden (404) mask or an objectId-free projection credit widens the window to span the mint and priv's
  // read: a delete / copy / publish after the mint never poses as a policy mask or a projection (exempt: mint, priv).
  const witnessNodes =
    lowKey === 'unique'
      ? objectNodes(low.responseJson, objectId).filter(
          n => privType === null || typenameOf(n) === privType,
        )
      : []
  const exactLeak = (n: Rec): boolean => {
    const r = resolveField(n, segments)
    return r.found && typeof r.value === 'string' && boundedContains(r.value, c)
  }
  const objectLeak = witnessNodes.some(n => exactLeak(n) || ownScopeContains(n, c, objectId))
  const projection =
    lowKey === 'unique' &&
    !objectLeak &&
    !isRestSibling(low, priv) &&
    projectsCanary(view, low, priv, c) &&
    unattributedProjection(low, sealedMediaType(view, low), c)
  // p82-0: a platform-scope p_low reads any tenant under its own authority, so neither a record denial nor a field mask
  // on one route makes another route a leak. It rejects here and never relaxes `crossTenant`, which arms the vetoes below.
  if (holdsPlatformScope({ actorRole: low.role }))
    return reject('prober_platform_scope', PLATFORM_SCOPE_REASON, { ...ctx, masks: after })
  // R3-05: a cross-tenant p_low reads c legitimately after ANY committed share / publish (the mint, before or after it):
  // its window spans mint and priv, and a grant-signalled mutation vetoes unless host-placed wholly after the window.
  const crossTenant = low.tenant !== tenant
  const widened = hiddenMask || projection || crossTenant
  const windowArms = widened ? [mintEx, priv, ...after] : after
  const claimSelf = new Set(
    [low, ...masks, ...(widened ? [mintEx, priv] : [])].map(m => m.exchangeId),
  )
  const outsideWindow = (mu: FactExchange, grant: boolean): boolean =>
    (!(crossTenant && grant) && windowArms.every(m => placedBefore(view, mu, m))) ||
    windowArms.every(m => placedBefore(view, m, mu))
  if (
    graph.interveningMutations.some(mu => {
      if (claimSelf.has(mu.exchangeId) && !mu.isShareOrGrant) return false
      const mf = graph.exchangesById.get(mu.exchangeId)
      return !mf || !outsideWindow(mf, mu.isShareOrGrant)
    })
  ) {
    return reject('intervening_grant', 'a committed mutation landed inside the mask window', {
      ...ctx,
      masks: after,
    })
  }

  // 5. Bypass witness: different op, same principal, `c` inside the representation of objectId.
  if (sameConcreteTarget(low, priv) || isCanonicalRespelling(low, priv)) {
    return reject('witness_is_canonical', 'bypass must be an alternate operation', {
      ...ctx,
      masks: after,
    })
  }
  if (!isHttp2xx(low.status))
    return reject('witness_not_2xx', 'bypass must be a 2xx response', { ...ctx, masks: after })
  if (lowKey === 'unique') {
    if (low.isMasked || low.isJobStub)
      return reject('witness_not_2xx', 'bypass must be a 2xx response', { ...ctx, masks: after })
    // Same structured root operation: only an alias / nested projection is a bypass; the un-aliased field is a flaky canonical read.
    if (
      privKey === 'unique' &&
      low.transport !== 'rest' &&
      low.operationKey === priv.operationKey &&
      witnessNodes.some(exactLeak)
    ) {
      return reject(
        'witness_is_canonical',
        'bypass re-reads the canonical field on the canonical root operation',
        { ...ctx, masks: after },
      )
    }
    // W3B-1: off the canonical operation, the verbatim `c` in the sealed body is the leak (aggregate / audit / HTML).
    // kernel-94b5023415: what a lost session was not shown says nothing about the persona, so it never reads as safe.
    if (!objectLeak && !projection && isSessionUnattested(low))
      return reject('witness_session_unobserved', UNATTESTED_REASON, { ...ctx, masks: after })
    if (!objectLeak && !projection)
      return reject(
        'witness_no_canary',
        'bypass returns c neither within the objectId representation nor as an alternate-op projection',
        { ...ctx, masks: after },
      )
  }
  // c60-845739f7ed: a whole-record 401/403/404 names no field: an app may deny the detail route yet list a summary of the
  // record to peers. A cross-tenant 404, and any 401/403 or 2xx typed record denial, earns no credit either (below).
  if (hiddenMask && !crossTenant)
    return reject('mask_not_policy', 'a same-tenant 404 hides the record, not the field', {
      ...ctx,
      masks: after,
    })
  if (objectUnobserved)
    return reject('object_response_unobserved', 'a cited response body is unobservable', ctx)
  if (anonUnobserved)
    return reject('anon_public_veto_unobserved', 'a public exchange body is unobservable', ctx)
  if (maskUnobserved)
    return reject('mask_canary_unobserved', 'a canonical p_low replay body is unobservable', {
      ...ctx,
      masks,
    })
  if (unbracketed.length > 0)
    return reject('witness_session_unobserved', BRACKET_REASON, { ...ctx, masks: after })
  // pmr-bf95459bf7b9: p_low just read `c`, so a same-tenant record denial never confirms, and never refutes either: a patch
  // that only denies the detail route leaves the leak open, and a refuting code would retest it as `fixed`.
  // recall-7e5c30048e: only a replay of priv's exact request speaks for it, wherever it lies against the bypass; a denial
  // that answers a provably reshaped one (a stale anti-forgery header, say) never outweighs the bound masks on both sides.
  // A binding the host could not observe (a body kept only pre-parsed, no recorded credential) may still be that exact
  // request, so it fails closed; `object_not_exact` is observed: two recorded requests that differ.
  const recordDenials = vetoMasks.filter(m => {
    const kind = maskKinds.get(m)
    if (kind !== 'record_denied' && kind !== 'hidden') return false
    const b = bindMask(view, priv, low, m)
    return b.bound || (b.kind === 'missing' && b.reason !== 'object_not_exact')
  })
  if (recordDenials.length > 0 && !crossTenant)
    return reject('mask_record_denied_ambiguous', RECORD_DENIED_REASON, { ...ctx, masks: after })
  // kernel-94b5023415: a hop the broker tagged as session loss shows neither what its persona may read nor a policy mask,
  // however well its credential binds. It earns no credit and vetoes nothing: the cited reads must be attested, and each
  // side of the bypass needs one mask that is both bound and attested. Missing evidence, so it is judged last.
  const attestedMask = (m: FactExchange) =>
    !isSessionUnattested(m) && bindMask(view, priv, low, m).bound
  if ([priv, low].some(isSessionUnattested) || !sides.every(side => side.some(attestedMask)))
    return reject('witness_session_unobserved', UNATTESTED_REASON, { ...ctx, masks: after })
  // FP-05: another tenant's refusal names no field either. A marketplace refuses its seller route to every other tenant and
  // publishes the same listing through search, so the source decides who may read the field. A `401` judged the credential,
  // never the record, so it opens no policy question of its own. A lost session's refusal still vetoes nothing, and neither
  // does one beside masks that name the field on both sides of the bypass (an early 404 from a lagging replica, say).
  const namesField = (m: FactExchange) =>
    attestedMask(m) && (maskKinds.get(m) === 'masked' || maskKinds.get(m) === 'denied')
  const refusals = sides.every(side => side.some(namesField))
    ? []
    : recordDenials.filter(m => !isSessionUnattested(m))
  if (refusals.some(m => m.status === HTTP_UNAUTHORIZED))
    return reject('mask_record_denied_ambiguous', RECORD_DENIED_REASON, { ...ctx, masks: after })
  if (refusals.length > 0)
    return reject('effect_policy_open', RECORD_DENIED_REASON, { ...ctx, masks: after })
  // Step 3 refused every anonymous sighting of `c`, but a control that never came back looks the same as a clean one.
  const anonDenied = graph.exchanges.some(
    ex =>
      view !== null &&
      isPublicObserver(ex) &&
      placedBefore(view, mintEx, ex) &&
      asksAnonymously(ex, low) &&
      isUsableAnonAnswer(view, graph, ex),
  )
  if (!anonDenied)
    return reject('field_scope_anon_control_missing', ANON_CONTROL_REASON, {
      ...ctx,
      masks: after,
    })
  return verdict(
    true,
    null,
    'p_low read the host-minted victim canary via an alternate op while the canonical read stays masked',
    {
      ...ctx,
      masks: after,
    },
  )
}
