import type { RecordedRequest } from '../support/evidence-binding.ts'
import { flattenJson, type ImpactAssessment } from '../../oracle-invariants.ts'
import { readBodyJson } from '../support/json-leaves.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  collectJsonLeavesBounded,
  leafVisitor,
  walkJsonBounded,
} from '../support/bounded-json-walk.ts'
import {
  buildEvidenceFactGraph,
  isAuthDenied,
  isHttpAuthDenied as isDenied,
  isObjectIdKey,
} from '../fact-graph/index.ts'
import { isLoginBounce } from '../support/login-bounce.ts'
import { SENSITIVE_DATA_KEY_RE, classifyTerminalEffect } from './effect-typing.ts'
import { sameRecordOperation } from '../support/observed-operation.ts'
import { all, evaluateObligationTree, need } from '../primitives/index.ts'
import { hostInstantOf } from '../support/host-order.ts'
import { entriesView, refIn } from '../support/hydrated-entry-primitives.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  type V8OracleFamily,
  type StubScan,
  S_SUB,
  S_HID,
  S_ST,
  S_TS,
  S_BOOL,
  S_URL,
  S_TOK,
  isEpochMs,
  isObj,
  ownEntries,
  isStatusLogTuple,
  S_LOG,
  S_WRAP,
  S_AT,
  S_TEN,
  S_BY,
  S_PEND,
  isHandleKey,
  URL_OR_PATH_VAL_RE,
  S_ANCHOR,
  S_SIGNAL,
  isMetaKey,
  isHttpSt,
  isMetaNum,
  TENANT_MARKER_KEYS,
  ID_KEY_RE,
  SCOPE_KEY_RE,
  isVerifiedSessionGrant,
  hwords,
  words,
  normStr,
  shapeEqual,
  type HRec,
  type SignatureVerifier,
  MIN_SIG_LEN,
  isErrorOrDeniedBatchObj,
  ERROR_ONLY_KEYS,
  BATCH_DENIAL_KEYS,
  type HostSignedRecord,
  type StrMap,
  mapReason,
  originErr,
  normKey,
  type WithVerifier,
  hasOwnSafe,
  isPlainKey,
  DEFAULT_TOL,
  round6,
  isOk,
} from './family-1.ts'

export type FamDec = V8OracleDecision

export interface V8OracleDecision extends ImpactAssessment {
  family: V8OracleFamily
  subRule?: string | undefined
}

function scanStub(node: unknown, d: number, a: StubScan): void {
  if (node == null || a.f & S_SUB || a.walk.clipped) return
  if (d >= KERNEL_JSON_WALK_MAX_DEPTH) {
    a.walk.clipped = true
    return
  }
  const spend = (): boolean => {
    if (a.walk.nodes >= KERNEL_JSON_WALK_MAX_NODES) a.walk.clipped = true
    else a.walk.nodes += 1
    return !a.walk.clipped
  }
  // `dom` only grows and three domain leaves are never a stub at any status, so the count settles the scan even if a
  // later node clips the walk.
  const addDom = (n: number): boolean => {
    a.dom += n
    if (a.dom > 2) a.f |= S_SUB
    return a.dom > 2
  }
  if (Array.isArray(node)) {
    for (const x of node) {
      if (!spend()) return
      if (x == null || x === '') continue
      if (typeof x === 'string' || typeof x === 'number' || typeof x === 'boolean') {
        a.n += 1
        if (
          (typeof x === 'string' && /\s/.test(x.trim())) ||
          (typeof x === 'number' && !isEpochMs(x))
        )
          a.f |= S_SUB
      } else if (isObj(x)) scanStub(x, d + 1, a)
      else a.f |= S_SUB
    }
    return
  }
  if (!isObj(node)) {
    a.f |= S_SUB
    return
  }
  const es = ownEntries(node).filter(
    ([, v]) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && v.length === 0),
  )
  if (es.length === 0) return
  if (isStatusLogTuple(node)) {
    a.f |= S_LOG | S_HID | S_ST | S_TS
    a.n += es.length
    return
  }
  const ownH = es.some(
    ([k, v]) => typeof v === 'string' && (isHandleKey(k) || URL_OR_PATH_VAL_RE.test(v.trim())),
  )
  if (d === 0 && es.length === 1 && typeof es[0]![1] === 'object') {
    if (!SENSITIVE_DATA_KEY_RE.test(es[0]![0])) a.f |= S_WRAP
  }
  for (const [k, v] of es) {
    if (!spend()) return
    if (SENSITIVE_DATA_KEY_RE.test(k)) {
      a.f |= S_SUB
      return
    }
    if (typeof v === 'object') {
      if (
        !(Array.isArray(v) && v.every(x => x == null || typeof x !== 'object')) &&
        (d >= 1 || es.length > 1)
      ) {
        const c: StubScan = { n: 0, dom: 0, f: 0, walk: a.walk }
        scanStub(v, d + 1, c)
        if (addDom(c.dom)) return
        // A clipped child is unread: a missing anchor or signal proves nothing, only substance it already saw counts.
        if (a.walk.clipped && !(c.f & S_SUB)) return
        if (c.f & S_SUB || (c.n > 0 && (!(c.f & S_ANCHOR) || !(c.f & S_SIGNAL)))) {
          a.f |= S_SUB
          return
        }
        a.n += c.n
        a.f |= c.f & (S_ANCHOR | S_SIGNAL)
      } else scanStub(v, d + 1, a)
      continue
    }
    a.n += 1
    if (typeof v === 'boolean') {
      a.f |= S_BOOL
      if (!isMetaKey(k) && addDom(1)) return
      continue
    }
    if (typeof v === 'number') {
      if (isHttpSt(k, v)) {
        a.f |= S_ST
        continue
      }
      if (isMetaNum(k, v)) {
        a.f |= S_TS | (/(?:At|_at)$/.test(k) ? S_AT : 0)
        continue
      }
      a.f |= S_SUB
      return
    }
    if (typeof v === 'string') {
      const s = v.trim()
      if (/\s/.test(s)) {
        a.f |= S_SUB
        return
      }
      const isUrl = URL_OR_PATH_VAL_RE.test(s),
        isH = isHandleKey(k)
      a.f |=
        (isUrl ? S_URL : 0) |
        (isH ? S_TOK : 0) |
        (TENANT_MARKER_KEYS.has(k.toLowerCase()) ? S_TEN : 0)
      if (/(?:By|_by)$/.test(k)) {
        a.f |= S_BY
        continue
      }
      if (ID_KEY_RE.test(k)) {
        if (!SCOPE_KEY_RE.test(k)) a.f |= S_HID
        continue
      }
      if (LIFECYCLE_STATE_KEY_RE.test(k) && INTERMEDIATE_STATES.has(s.toLowerCase())) {
        a.f |= S_PEND
        continue
      }
      if (isH || isUrl || isMetaKey(k)) continue
      if (SCOPE_KEY_RE.test(k)) {
        if (/^(?:email|roles?|origin)$/i.test(k) && !ownH && addDom(1)) return
        continue
      }
      if (addDom(1)) return
    }
  }
}

const LIFECYCLE_STATE_KEY_RE =
  /^(?:status|state|(?:workflow|approval|lifecycle|job|task|run|op(?:eration)?|export|delivery)[_-]?(?:status|state)|stage|phase)$/i
const INTERMEDIATE_STATES = hwords(
  [
    ...'approval review verification settlement'
      .split(' ')
      .flatMap(x => [`pending_${x}`, `awaiting_${x}`]),
    ...'draft queued pending pending_execution pending_processing awaiting_confirmation unapproved unverified scheduled enqueued staged initiated'.split(
      ' ',
    ),
    ...'requested submitted processing in_progress accepted primed running started starting waiting delayed working executing initializing'.split(
      ' ',
    ),
  ].join(' '),
)
const FINALIZED_LIFECYCLE_STATES = words(
  'approved settled paid disbursed released completed fulfilled captured executed published active confirmed verified ' +
    'granted promoted revoked deleted voided refunded',
)
const UNAPPROVED_BOOL_KEY_RE =
  /^(?:requires[_-]?approval|needs[_-]?approval|pending[_-]?approval|is[_-]?draft)$/i
const TERMINAL_BOOL_KEY_RE =
  /^(?:approved|settled|disbursed|verified|finalized|published|executed)$/i
const COLLECTION_COUNT_KEY_RE = /^(?:count|total_?count|length|size|updated_?at|version)$/i
type LifecycleMember =
  | { readonly kind: 'state' | 'other'; readonly leaf: string }
  | { readonly kind: 'flag'; readonly leaf: string; readonly pendingValue: 'true' | 'false' }
/** What the member at `path` says about a lifecycle by its name; a `flag` is pending at `pendingValue`. */
function lifecycleMemberOf(path: string, status: number | null | undefined): LifecycleMember {
  const leaf = (
    path
      .replace(/\[\d+\]/g, '')
      .split('.')
      .pop() ?? ''
  ).toLowerCase()
  if (LIFECYCLE_STATE_KEY_RE.test(leaf)) return { kind: 'state', leaf }
  if (UNAPPROVED_BOOL_KEY_RE.test(leaf)) return { kind: 'flag', leaf, pendingValue: 'true' }
  if ((status === 201 || status === 202) && TERMINAL_BOOL_KEY_RE.test(leaf))
    return { kind: 'flag', leaf, pendingValue: 'false' }
  return { kind: 'other', leaf }
}
/** `k` may name the record or one it refers to (`guid`, `approvalID`, `ref`): over-matching only ever ends a match. */
const namesRecord = (k: string): boolean => {
  const lk = k.toLowerCase()
  return lk.endsWith('id') || lk.endsWith('ref') || lk.endsWith('slug') || isObjectIdKey(k)
}
type JsonNode = Readonly<Record<string, unknown>>
const isNode = (v: unknown): v is JsonNode => typeof v === 'object' && v !== null
/** The node carries its own `id`: a reference (`itemId`, `tenantId`) never tells two records apart. */
const isIdValue = (v: unknown): boolean => v != null && !isNode(v)
const hasOwnRecordId = (v: JsonNode): boolean => isIdValue(v.id) || isIdValue(v._id)
const sameContainer = (a: JsonNode, b: unknown): b is JsonNode =>
  isNode(b) && Array.isArray(a) === Array.isArray(b)
/** Strict JSON equality on an explicit stack; nested past the depth bound (a cycle included) is never equal. */
function sameJson(left: unknown, right: unknown): boolean {
  const work: (readonly [unknown, unknown, number])[] = [[left, right, 0]]
  for (let next = work.pop(); next; next = work.pop()) {
    const [a, b, depth] = next
    if (a === b) continue
    if (!isNode(a) || !sameContainer(a, b) || depth > KERNEL_JSON_WALK_MAX_NODES) return false
    const keys = Object.keys(a)
    if (keys.length !== Object.keys(b).length) return false
    for (const k of keys) {
      if (!Object.hasOwn(b, k)) return false
      work.push([a[k], b[k], depth + 1])
    }
  }
  return true
}
/** `before` as the baseline of `node`: the same container kind, and the same record by every identity key of either. */
const baselineOf = (node: JsonNode, before: unknown): JsonNode | null =>
  sameContainer(node, before) &&
  (Array.isArray(node) ||
    [...Object.keys(node), ...Object.keys(before)].every(
      k => !namesRecord(k) || node[k] === before[k],
    ))
    ? before
    : null
/**
 * Veto only: some lifecycle member of `json`, past the walk ceiling included, may show an unfinished state the bounded
 * reading did not judge. A flag may at its pending value. A state may unless its value is finalized, echoes the HTTP
 * status, or is one the reading already saw under that name (`seen`): an unlisted word is unread, never ordinary. An
 * object / array is never read here. Only the identical primitive at the same path of the same records in `beforeJson`
 * clears a member: its holder, and every array element around it, keeps its own `id` or is wholly unchanged, and no
 * record around it is renamed. Nesting past the depth bound (a cycle included) may hold a member. It credits nothing.
 */
function mayHoldLifecycleState(
  json: unknown,
  status: number | null | undefined,
  seen: ReadonlySet<string>,
  beforeJson: unknown,
): boolean {
  const unread = (member: LifecycleMember, value: unknown): boolean => {
    if (member.kind === 'other' || value === null) return false
    if (typeof value === 'object') return true
    const lv = String(value).trim().toLowerCase()
    if (member.kind === 'flag') return lv === member.pendingValue
    if (INTERMEDIATE_STATES.has(lv)) return true
    return (
      !FINALIZED_LIFECYCLE_STATES.has(lv) && value !== status && !seen.has(`${member.leaf} ${lv}`)
    )
  }
  // `same`: this whole subtree already compared equal to its baseline, so nothing in it is compared again.
  const work = [{ node: json, before: beforeJson, depth: 0, same: false }]
  for (let next = work.pop(); next; next = work.pop()) {
    const { node, before, depth } = next
    if (!isNode(node)) continue
    if (depth > KERNEL_JSON_WALK_MAX_NODES) return true
    const base = baselineOf(node, before),
      listed = Array.isArray(node)
    let same = next.same
    const sameRecord = (v: JsonNode, was: unknown): boolean =>
      same || hasOwnRecordId(v) || sameJson(v, was)
    for (const [k, v] of Object.entries(node)) {
      if (!unread(lifecycleMemberOf(k, status), v)) continue
      if (isNode(v) || !base || !Object.hasOwn(base, k) || base[k] !== v) return true
      if (!sameRecord(node, base)) return true
      same ||= !hasOwnRecordId(node)
    }
    for (const [k, v] of Object.entries(node)) {
      if (!isNode(v)) continue
      const was = base && Object.hasOwn(base, k) ? base[k] : undefined
      const kept = !listed || sameRecord(v, was)
      const equal = same || (listed && kept && !hasOwnRecordId(v))
      work.push({ node: v, before: kept ? was : undefined, depth: depth + 1, same: equal })
    }
  }
  return false
}
export function intermediateLifecycleState(
  json: unknown,
  status?: number | null,
  beforeFlat?: Map<string, string>,
  beforeJson?: unknown,
): { state: string | null; existingMutated: boolean } {
  if (!json || typeof json !== 'object') return { state: null, existingMutated: false }
  let state: string | null = null,
    existingMutated = false
  const seen = new Set<string>()
  for (const [path, rawVal] of flattenJson(json)) {
    const member = lifecycleMemberOf(path, status),
      lv = rawVal.trim().toLowerCase()
    if (member.kind === 'state') seen.add(`${member.leaf} ${lv}`)
    const existed = Boolean(beforeFlat?.has(path))
    if (existed && beforeFlat!.get(path) === rawVal) continue
    if (member.kind === 'state') {
      if (FINALIZED_LIFECYCLE_STATES.has(lv)) return { state: null, existingMutated }
      if (!state && INTERMEDIATE_STATES.has(lv)) state = lv
    } else if (!state && member.kind === 'flag' && lv === member.pendingValue) state = 'unapproved'
    else if (existed && !COLLECTION_COUNT_KEY_RE.test(member.leaf)) existingMutated = true
  }
  // A state past the walk ceiling is unseen, never absent: a clipped reading holds the intermediate-state veto unless no
  // lifecycle member anywhere in the body may show a state neither this reading nor the raw baseline accounts for.
  if (
    !state &&
    collectJsonLeavesBounded(json).kind === 'exhausted' &&
    mayHoldLifecycleState(json, status, seen, beforeJson)
  )
    state = 'unread'
  return { state, existingMutated }
}
export function isJobOrHandleStub(
  json: unknown,
  body?: string,
  status?: number | null,
  method?: string,
  route?: string | null,
  baseJson?: unknown,
  deniedCtrl = false,
): boolean {
  const trimmed = normStr(body),
    reading = readBodyJson({ json, body: trimmed })
  // c60-f7910c6032: an `unread` body has no reading to type as a job / handle stub, so only its raw text is tested
  // here; every crediting caller vetoes `unread` itself (`hasSubstantivePayload`, the receipt / family unread checks).
  const val = reading.kind === 'parsed' ? reading.value : undefined
  const isTok = (s: string): boolean =>
    Boolean(s && !/[\r\n\s,;]/.test(s) && (s.length <= 32 || URL_OR_PATH_VAL_RE.test(s)))
  if (val == null) return isTok(trimmed)
  if (typeof val !== 'object') return typeof val === 'string' && isTok(val.trim())
  if (baseJson !== undefined && shapeEqual(val, baseJson)) return true
  const grant = deniedCtrl && isVerifiedSessionGrant(val, status, method)
  if (grant) return false
  if (
    classifyTerminalEffect({
      json: val,
      status,
      method,
      route,
      hasVerifiedSessionGrantWithDeniedControl: grant,
    }).kind === 'capability_mint_only'
  ) {
    return true
  }
  const a: StubScan = { n: 0, dom: 0, f: 0, walk: { nodes: 0, clipped: false } }
  scanStub(val, 0, a)
  const f = a.f,
    has = (m: number): boolean => (f & m) !== 0
  if (has(S_SUB)) return false
  if (a.walk.clipped || a.n === 0) return true // no substance seen before a walk ceiling: the stub veto holds
  const post = method && /^(?:POST|PUT)$/i.test(method) && status !== 202
  if (post && !has(S_WRAP) && has(S_BY) && has(S_AT) && !has(S_URL | S_TOK | S_ST)) return false
  if (a.dom > (status === 202 || has(S_URL | S_TOK | S_LOG) ? 2 : 1)) return false
  const pend = has(S_PEND) && a.dom === 0,
    meta = has(S_HID | S_BOOL | S_ST | S_TS) || pend
  return (
    status === 202 ||
    has(S_URL | S_TOK | S_LOG) ||
    (status === 201 && meta) ||
    (has(S_WRAP) && meta) ||
    (has(S_HID) && (has(S_BOOL | S_TS | S_ST) || (pend && !has(S_TEN)))) ||
    (a.n <= 2 && (has(S_BOOL) || pend) && !has(S_TEN) && a.dom === 0)
  )
}
export const stubRec = (r: Pick<HRec, 'json' | 'body' | 'status' | 'method' | 'route'>): boolean =>
  isJobOrHandleStub(r.json, r.body, r.status, r.method, r.route)
export function checkRecord(
  r: HRec | null | undefined,
  label: string,
  verify?: SignatureVerifier,
): string | null {
  if (!r || typeof r !== 'object') return `missing_${label}_record`
  if (!normStr(r.id)) return `empty_${label}_id`
  if (normStr(r.hostSignature).length < MIN_SIG_LEN) return `unsigned_${label}_record`
  // A host clock instant (finite, non-negative) that is not the zero epoch: the old `finite && > 0` check.
  const at = hostInstantOf(r.timestampMs)
  if (typeof at !== 'object' || !('at' in at) || at.at === 0) return `invalid_${label}_timestamp`
  return verify && !verify(r) ? `invalid_${label}_signature` : null
}
export const checkRecs = (
  verify: SignatureVerifier | undefined,
  ...items: [HRec | null | undefined, string, boolean?][]
): string | null => {
  for (const [rec, label, req = true] of items)
    if (req) {
      const err = checkRecord(rec, label, verify)
      if (err) return err
    }
  return null
}
function hasNonDeniedContent(v: unknown, d = 0): boolean {
  if (d > 4 || v === null || v === undefined || v === '') return false
  if (Array.isArray(v)) return v.some(x => hasNonDeniedContent(x, d + 1))
  if (isObj(v)) {
    return (
      !isErrorOrDeniedBatchObj(v) &&
      ownEntries(v).some(
        ([k, sv]) =>
          !ERROR_ONLY_KEYS.has(k) &&
          !BATCH_DENIAL_KEYS.has(k.trim().toLowerCase()) &&
          hasNonDeniedContent(sv, d + 1),
      )
    )
  }
  return typeof v === 'string' ? v.trim().length > 0 : true
}
export function hasSubstantivePayload(record: HostSignedRecord): boolean {
  if (stubRec(record)) return false
  const reading = readBodyJson(record)
  if (reading.kind === 'unread') return false // c60-f7910c6032: no one sealed reading is no substantive payload
  const parsed = reading.kind === 'parsed' ? reading.value : undefined
  if (parsed !== undefined && parsed !== null) return hasNonDeniedContent(parsed)
  if (record.json === null) return false
  const body = normStr(record.body)
  if (body)
    return (
      !/^\s*\{\s*"(?:ok|success)"\s*:\s*(?:true|false)\s*\}\s*$/i.test(body) &&
      !/^\s*\{\s*"(?:error|message)"\s*:/i.test(body)
    )
  // FIX-POST-SPLIT-QA-MONOLITH-CALLERS (QA-03AAD72E4 #5, BH62/C60-HY-1 class): a digest or capability handle names an
  // artifact, it never is one; with no substantive response payload the record is not substantive (fail closed).
  return false
}

/* --- Tier-1 primitives (0-LLM) --- */
export const UNIVERSAL_EVIDENCE_PRIMITIVES = [
  'causal_dag',
  'access_differential',
  'state_delta_and_conservation',
  'wire_framing_and_cache_differential',
  'oob_and_execution_witness',
] as const
export type UniversalEvidencePrimitive = (typeof UNIVERSAL_EVIDENCE_PRIMITIVES)[number]
type UPrim = UniversalEvidencePrimitive
export const [, P_ACCESS, P_STATE, P_WIRE] = UNIVERSAL_EVIDENCE_PRIMITIVES
export interface UniversalPrimitiveDecision extends ImpactAssessment {
  primitive: UniversalEvidencePrimitive
  subRule?: string | undefined
}
export type PrimDec = UniversalPrimitiveDecision
export const pOk = (
  primitive: UPrim,
  subRule: string | undefined,
  reason: string,
  evidence: Record<string, unknown>,
): PrimDec => ({ primitive, subRule, required: true, satisfied: true, reason, evidence })
export const pDeny = (
  primitive: UPrim,
  reason: string,
  subRule?: string,
  evidence?: Record<string, unknown>,
): PrimDec => ({
  primitive,
  subRule,
  required: true,
  satisfied: false,
  reason,
  ...(evidence === undefined ? {} : { evidence }),
})
export const ok = (
  family: V8OracleFamily,
  subRule: string,
  reason: string,
  evidence: Record<string, unknown>,
): FamDec => ({
  family,
  subRule,
  required: true,
  satisfied: true,
  reason,
  evidence,
})
export const deny = (
  family: V8OracleFamily,
  reason: string,
  subRule?: string,
  evidence?: Record<string, unknown>,
): FamDec => ({
  family,
  subRule,
  required: true,
  satisfied: false,
  reason,
  ...(evidence === undefined ? {} : { evidence }),
})
export const denyVia = (
  family: V8OracleFamily,
  d: PrimDec,
  reasons: StrMap,
  subRule?: string,
): FamDec => deny(family, mapReason(reasons, d.reason), subRule, d.evidence)
export const tsOf = (r: HRec): number => r.timestampMs
const recStep = (r: HRec) => ({
  ...r,
  ...{ arm: '', method: r.method ?? 'GET', status: r.status ?? 0, actor: {} },
  pathAndQuery: r.pathAndQuery || r.route || '/',
})
/** C60-S8b: host-signed records in one view; `ranked` seals the host clock as the rank (a tie never orders). */
export function recsView(rs: readonly (HRec | undefined)[], ranked = false): EvidenceView | null {
  return entriesView(
    rs.flatMap(r =>
      r ? [{ exchangeId: r.id, seq: ranked ? r.timestampMs : 0, step: recStep(r) }] : [],
    ),
  )
}
/** C78-W3F: the view constructors keep their exported names for the family-3 / family-5 / family-6 importers. */
export { recsView as sealRecs }
export {
  entriesView,
  refIn,
  entriesView as sealEntries,
} from '../support/hydrated-entry-primitives.ts'

const AFTER_OPEN = need({ kind: 'before', a: 'open', b: 'x' }, 'window_not_after_open')
const BEFORE_CLOSE = need({ kind: 'before', a: 'x', b: 'close' }, 'window_not_before_close')
const INSIDE = all(AFTER_OPEN, BEFORE_CLOSE)
/**
 * `x` lies strictly inside the host window `(open, close)`: a sealed `Before(open, x)` and / or `Before(x, close)` (the
 * old `placeIn === 'inside'`; one view and legacy host-window custody make pairwise orderability transitive through
 * `x`). A cited arm the view left out never places; at least one bound is required.
 */
export function strictlyIn(v: EvidenceView | null, x: HRec, open: HRec, close: HRec | null): boolean
export function strictlyIn(v: EvidenceView | null, x: HRec, open: null, close: HRec): boolean
export function strictlyIn(v: EvidenceView | null, x: HRec, open: HRec | null, close: HRec | null) {
  if (!v) return false
  const groups = {}
  if (open && close)
    return evaluateObligationTree(INSIDE, v, {
      arms: { open: open.id, x: x.id, close: close.id },
      groups,
    }).ok
  if (open)
    return evaluateObligationTree(AFTER_OPEN, v, { arms: { open: open.id, x: x.id }, groups }).ok
  if (close)
    return evaluateObligationTree(BEFORE_CLOSE, v, { arms: { x: x.id, close: close.id }, groups })
      .ok
  return false
}
export const rbReuseOrOriginErr = (rb: HRec, c: HRec, v: HRec, code: string): string | null =>
  rb.id === v.id || rb.id === c.id ? code : originErr(rb, v, 'readback_')
const MASKED_VALUE_RE =
  /^(?:x{4,}[\s\S]{0,8}|[\s\S]{0,24}[*•]{3,}[\s\S]{0,8}|\[(?:redacted|masked|hidden|filtered)\]|<(?:redacted|masked|hidden)>|redacted|masked|hidden)$/i
export function isMaskedReadPayload(json: unknown, body?: string): boolean {
  let masked = 0,
    clear = 0
  const reading = readBodyJson({ json, body })
  if (reading.kind === 'unread') return true // c60-f7910c6032: masked-veto polarity, an `unread` body holds the veto
  const walk = walkJsonBounded(
    reading.kind === 'parsed' ? reading.value : undefined,
    leafVisitor(
      (v, k) => {
        if (ID_KEY_RE.test(k) || isMetaKey(k) || SCOPE_KEY_RE.test(k)) return
        if (TENANT_MARKER_KEYS.has(k.toLowerCase())) return
        if (typeof v === 'string') {
          if (MASKED_VALUE_RE.test(v.trim())) masked += 1
          else if (v.trim()) clear += 1
        } else if (typeof v === 'number' && !isMetaNum(k, v)) clear += 1
      },
      { onEntry: k => (clear > 0 ? 'halt' : isPlainKey(k) ? 'descend' : 'skip') },
    ),
  )
  // A clear value seen is conclusive; past a ceiling with none seen the veto holds.
  return clear === 0 && (masked > 0 || walk.kind === 'budget_exhausted')
}

export const distinctSurfaceCount = (surfaces: Iterable<string | null | undefined>): number =>
  new Set([...surfaces].map(normKey).filter(Boolean)).size

const factOf = (c: HRec) =>
  buildEvidenceFactGraph({
    exchanges: [
      {
        ...c,
        exchangeId: c.id,
        seq: 0,
        method: c.method ?? 'GET',
        responseBody: c.body ?? null,
        responseJson: c.json,
      },
    ],
  }).exchanges[0]
/**
 * The ONE refusal reading of a host-signed record: an attested auth denial ({@link isAuthDenied}: a wire `401` / `403` or
 * a typed structured denial) and the canonical login / IdP bounce ({@link isLoginBounce}, `untyped_denial` under
 * `support/canonical-refusal.ts`). `null`: no fact decodes. No `3xx` / `semanticOutcome` reading of its own.
 */
function refusalOf(c: HRec): { authDenied: boolean; bounce: boolean } | null {
  const f = factOf(c)
  return f ? { authDenied: isAuthDenied(f), bounce: isLoginBounce(f) } : null
}
/** A negative control credited as denied: an attested auth denial; a login / IdP bounce is untyped, never a control. */
export function deniedControl(c: HRec): boolean {
  const x = refusalOf(c)
  return x !== null && x.authDenied && !x.bounce
}
/** An act vetoed as not accepted: an attested auth denial or a login / IdP bounce (refused, on any status). */
export function refusedAct(c: HRec): boolean {
  const x = refusalOf(c)
  return x === null ? isDenied(c.status) : x.authDenied || x.bounce
}
/** An unauthenticated control: a refused act ({@link refusedAct}) short of a wire `403`. */
export const unauthenticatedControl = (c: HRec): boolean => c.status !== 403 && refusedAct(c)
type ReqView = Pick<HRec, 'method' | 'origin' | 'pathAndQuery' | 'route' | 'requestHeaders'> & {
  body: string | null | undefined
}
export const decodeReq = ({ requestHeaders: h, pathAndQuery: p, route, ...r }: ReqView) =>
  decodeProtocolRequest({ ...r, path: p ?? route ?? '/', headers: h ?? {} })
/** C60-S8b: the request body exactly as the record's sealed view holds it (`undefined`: none recorded). */
function reqOf(r: HRec) {
  const v = recsView([r]),
    ref = refIn(v, r.id),
    t = v && ref ? v.rawBodyText(ref, 'request') : null
  return decodeReq({ ...r, body: t && !('kind' in t) ? v!.read(t) : undefined })
}
export const opMismatch = (c: HRec, v: HRec, a = reqOf(c), b = reqOf(v)): boolean =>
  !(sameRecordOperation(c, v) && (isDenied(c.status) || a.opId === b.opId)) // BH87: one observed operation

/* P3: state_delta_and_conservation */
export interface StateDeltaConservationInput extends WithVerifier {
  baselineReadback: HRec
  actions: readonly HRec[]
  finalReadback: HRec
  tolerance?: number
  quantitySelector?: string
  quantityBefore?: number
  quantityAfter?: number
  authorizedDelta?: number
  controlDelta?: number
  controlSuccessCount?: number
  structuralOnly?: boolean
}
const JSONPATH_TOKEN_RE = /\.([A-Za-z_$][\w$-]*)|\[(\d+)\]|\[['"]([^'"\]]+)['"]\]/g
export function evaluateJsonPathNumber(
  root: unknown,
  selector: string | null | undefined,
): number | undefined {
  const sel = normStr(selector)
  if (!sel.startsWith('$') || sel.length > 256) return undefined
  let cur: unknown = root,
    pos = 1
  for (const m of sel.slice(1).matchAll(JSONPATH_TOKEN_RE)) {
    if (m.index !== pos - 1) return undefined
    pos += m[0].length
    const k = m[1] ?? m[3]
    if (k !== undefined) {
      if (!isObj(cur) || !hasOwnSafe(cur, k)) return undefined
      cur = cur[k]
    } else {
      if (!Array.isArray(cur)) return undefined
      cur = cur[Number(m[2])]
    }
  }
  return pos === sel.length && typeof cur === 'number' && Number.isFinite(cur) ? cur : undefined
}

export function evaluateQuantityInvariant(
  before: number,
  after: number,
  ceilings: readonly (number | undefined)[],
  tol = DEFAULT_TOL,
): { violated: boolean; observedDelta: number; ceiling: number } | null {
  const cs = ceilings.filter((c): c is number => typeof c === 'number' && Number.isFinite(c))
  if (!Number.isFinite(before) || !Number.isFinite(after) || cs.length === 0) return null
  const observedDelta = after - before,
    ceiling = Math.max(...cs)
  return { violated: observedDelta > ceiling + tol, observedDelta: round6(observedDelta), ceiling }
}

/* P4: wire_framing_and_cache_differential */
const WIRE_DIFF_PROPERTIES = [
  'signature_validity',
  'signature_scope',
  'duplicate_json_key',
  'path_normalization',
  'header_normalization',
  'hop_by_hop_smuggling',
  'content_type_confusion',
  'cache_priming',
] as const
export type WireDifferentialProperty = (typeof WIRE_DIFF_PROPERTIES)[number]
export const WIRE_DIFF_SET: ReadonlySet<string> = new Set(WIRE_DIFF_PROPERTIES)
/** Forwards a caller's signature verifier only when one is set (`exactOptionalPropertyTypes`: absent, never `undefined`). */
export const withVerifier = (w: WithVerifier): WithVerifier =>
  w.verifySignature === undefined ? {} : { verifySignature: w.verifySignature }
export interface WireFramingCacheDifferentialInput extends WithVerifier {
  property: WireDifferentialProperty
  control: HRec
  variant: HRec
  controlWireValue?: string | undefined
  variantWireValue?: string | undefined
  prime?: HRec | undefined
  victimDigest?: string | undefined
  victimTenant?: string | undefined
  primeTenant?: string | undefined
  observedTenant?: string | undefined
  targetRecordId?: string | undefined
  controlContainsVictimData?: boolean | undefined
  requireDistinctPrincipals?: boolean | undefined
  principalActorId?: string | null | undefined
  impactKind?: 'read' | 'mutation' | undefined
  readback?: HRec | undefined
  persistedDelta?: boolean | undefined
  unauthorizedDigest?: string | undefined
  isolatedControl?: boolean | undefined
  /** Same principal and same concrete target (route + object) on control and variant. */
  bindRequest?: boolean | undefined
  labels?: { control?: string; variant?: string; prime?: string; readback?: string }
}
export function wireControlError(input: WireFramingCacheDifferentialInput): string | null {
  const c = input.control,
    victim = normStr(input.victimDigest)
  if (deniedControl(c)) return null
  if (input.property !== 'cache_priming' || !victim) return 'control_not_denied'
  // QA-A66FA24EF: a digest inequality alone never proves non-exposure (a dynamic field differs on the same victim data);
  // only a host-derived `false` (victim data absent from the complete clean-control wire body) clears the control.
  if (input.controlContainsVictimData !== false || normStr(c.artifactDigest) === victim)
    return 'resource_already_exposed_in_clean_control'
  return isOk(c.status) ? null : 'invalid_clean_control_status'
}
