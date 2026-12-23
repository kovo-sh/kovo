/**
 * Pure, k2-safe wire helpers of the intra-tenant RBAC premises (JSON state / caller calibration `D_cal`, resource path
 * segments, premise ADTs, query / form / primary-id readers). WRU-K4b: renamed verbatim from the retired
 * `support/rbac-premise-helpers.ts` (C111-W1 freeze-preserving extraction, frozen at 603 non-blank lines in
 * `scripts/legacy-oracle-freeze.json`), plus WRU-K4c's verbatim sealed request / role readback readers from the retired
 * `support/rbac-role-rank.ts` (its role-name ladder deleted, never relocated); both freeze ceilings transfer to this file.
 * Shrink-only: new premise behavior belongs on `causal/rbac-dynamic-premise-eval.ts`, never here.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import { stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { hasAmbiguousQuerySyntax } from './capability-lattice.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { principalCredParity } from './request-credentials.ts'
import { foldStatus, outcomeIsClientRejection } from './typed-outcome.ts'
import { exactResourceKey, mayShareAddress, queryValues } from './resource-identity.ts'
import { type SealedRequestBody, sealFactCustodyView } from './scoped-capability-lattice.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import { normStr } from './tenant-identity.ts'
import { isSlotSegment } from './declared-policy-binding.ts'
import { isLossyWireJson } from './wire-collision.ts'
import { decodeMultipartEnvelope, MAX_JSON_PARSE_CHARS } from '../../protocol/operation-ir.ts'

const VOLATILE_KEY_RE =
  /^(?:ts|timestamp|updated_?at|created_?at|request_?id|trace_?id|etag|nonce)$/i

function canonicalPayload(val: unknown, depth = 0): unknown {
  if (depth > 8 || !val || typeof val !== 'object') return val
  if (Array.isArray(val)) return val.map(v => canonicalPayload(v, depth + 1))
  // Null-prototype accumulator: an own `__proto__` key survives into the serialized state.
  const out = Object.create(null) as Record<string, unknown>
  for (const k of Object.keys(val as Record<string, unknown>).sort()) {
    if (!VOLATILE_KEY_RE.test(k))
      out[k] = canonicalPayload((val as Record<string, unknown>)[k], depth + 1)
  }
  return out
}
export function serializedState(fact: FactExchange): string {
  if (fact.responseJson !== undefined) {
    try {
      return JSON.stringify(canonicalPayload(fact.responseJson))
    } catch {
      return ''
    }
  }
  // C60: complete raw response text only; a cut or unobservable body is no state (`''`).
  return sealFactCustodyView([fact])?.responseText(fact)?.trim() ?? ''
}
export function findFieldValue(node: unknown, field: string, depth = 0): string | undefined {
  if (depth > 8 || !node || typeof node !== 'object') return undefined
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = findFieldValue(item, field, depth + 1)
      if (hit !== undefined) return hit
    }
    return undefined
  }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (k.toLowerCase() === field.toLowerCase()) return JSON.stringify(v)
    const hit = findFieldValue(v, field, depth + 1)
    if (hit !== undefined) return hit
  }
  return undefined
}
export const pathHasSegment = (pq: string, seg: string): boolean =>
  (pq.split(/[?#]/)[0] ?? '').split('/').some(s => s.trim().toLowerCase() === seg)
const isDigitCode = (c: number): boolean => c >= 48 && c <= 57
const isHexCode = (c: number): boolean => isDigitCode(c) || (c >= 97 && c <= 102)
const isLowerCode = (c: number): boolean => c >= 97 && c <= 122
/**
 * Structural path-id grammar matching `fact-graph/builder.ts` path-extracted object ids (numeric, >=16-hex, UUID, or
 * `<prefix>[-_]<suffix-with-digit>`) on a lowercased segment. Keeps query/body `objectIds` values from promoting a
 * literal path segment (`reports`, `export`) into a resource id.
 */
function isPathIdSegmentShape(s: string): boolean {
  const n = s.length
  if (n === 0) return false
  let allDigit = true,
    allHex = true
  for (let i = 0; i < n; i += 1) {
    const c = s.charCodeAt(i)
    if (!isDigitCode(c)) allDigit = false
    if (!isHexCode(c)) allHex = false
  }
  if (allDigit || (allHex && n >= 16)) return true
  if (n === 36) {
    let uuid = true
    for (let i = 0; i < 36 && uuid; i += 1) {
      const c = s.charCodeAt(i)
      uuid = i === 8 || i === 13 || i === 18 || i === 23 ? c === 45 : isHexCode(c)
    }
    if (uuid) return true
  }
  if (!isLowerCode(s.charCodeAt(0))) return false
  let sep = -1
  for (let i = 1; i < n; i += 1) {
    const c = s.charCodeAt(i)
    if (c === 45 || c === 95) {
      sep = i
      break
    }
    if (!isLowerCode(c) && !isDigitCode(c)) return false
  }
  if (sep < 2 || sep > 13 || sep === n - 1) return false
  let hasDigit = false
  for (let i = sep + 1; i < n; i += 1) {
    const c = s.charCodeAt(i)
    if (isDigitCode(c)) hasDigit = true
    else if (!isLowerCode(c) && c !== 45 && c !== 95) return false
  }
  return hasDigit
}
/**
 * Canonical path prefix up to and including `f`'s leaf resource segment (`null` when no leaf resource is bound).
 * Checks both aligned template slots and path-shaped builder `objectIds` (so a numeric/UUID ancestor `:id` never hides
 * a deeper prefixed leaf like `rpt_9b2c41`, while query/body `objectIds` on literal words never promote a literal).
 * Fails closed on dot segments or when more than one trailing action segment follows the leaf (ancestor above slugs).
 */
export function resourcePathSegments(f: FactExchange): readonly string[] | null {
  const seg = (p: string) => (p.split(/[?#]/)[0] ?? '').split('/').filter(Boolean),
    c = seg(f.pathAndQuery).map(s => s.trim().toLowerCase()),
    t = seg(f.pathTemplate)
  if (c.some(s => s === '.' || s === '..')) return null
  const aligned = t.length === c.length
  let leafIdx = -1
  for (let i = 0; i < c.length; i += 1) {
    const s = c[i]!
    const bySlot = aligned && isSlotSegment(t[i]!)
    const byPathId = f.objectIds.includes(s) && isPathIdSegmentShape(s)
    if (s && (bySlot || byPathId)) leafIdx = i
  }
  return leafIdx >= 0 && leafIdx >= c.length - 2 ? c.slice(0, leafIdx + 1) : null
}
/**
 * The path segment naming `f`'s own leaf resource (`resourcePathSegments(f)`'s last element, else `null`).
 * A shared literal prefix, a query/body-polluted literal word, or an ancestor id is never the leaf.
 */
export function resourceLeafSegment(f: FactExchange): string | null {
  const path = resourcePathSegments(f)
  return path ? path[path.length - 1]! : null
}

/**
 * Same origin, base path and query. QA 8e3ea2a05 n11/n12: delegates query identity to `exactResourceKey` (distinct
 * plain parameters may reorder while repeated and case/snake/kebab alias keys keep wire order, bare `?k` vs `?k=`
 * and `+` vs `%20` stay distinct, and non-plain keys compare verbatim); an undecodable or multi-delimiter query
 * (`queryValues` null) never matches (fail closed).
 */
export function samePathAndQuery(a: FactExchange, b: FactExchange): boolean {
  const bp = (s: string) => (s.split(/[?#]/)[0] ?? '/').replace(/\/+$/, '') || '/'
  const qk = (s: string) => exactResourceKey({ route: '/', pathAndQuery: s })
  return (
    queryValues(a.pathAndQuery) !== null &&
    queryValues(b.pathAndQuery) !== null &&
    normStr(a.origin) === normStr(b.origin) &&
    bp(a.pathAndQuery) === bp(b.pathAndQuery) &&
    qk(a.pathAndQuery) === qk(b.pathAndQuery)
  )
}
export function collectSubjectIds(node: unknown, out = new Set<string>(), d = 0): Set<string> {
  if (d > 6 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const x of node) collectSubjectIds(x, out, d + 1)
    return out
  }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    addIdIfMatch(k, v, out)
    if (v && typeof v === 'object') collectSubjectIds(v, out, d + 1)
  }
  return out
}

function allLeavesNull(node: unknown, depth = 0): boolean {
  if (depth > 6) return false
  if (node === null) return true
  if (!node || typeof node !== 'object' || Array.isArray(node)) return false
  const vals = Object.values(node as Record<string, unknown>)
  return vals.length > 0 && vals.every(v => allLeavesNull(v, depth + 1))
}
/** GraphQL `data` object with >=1 key, every leaf `null`, no `errors`/`error`. */
export function isNullDataPayload(json: unknown): boolean {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const rec = json as Record<string, unknown>
  if (rec.errors !== undefined || rec.error !== undefined) return false
  const data = rec.data
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false
  const vals = Object.values(data as Record<string, unknown>)
  return vals.length > 0 && vals.every(v => allLeavesNull(v, 1))
}

/** A JSON leaf path: object keys and array indices from the root. */
export type JsonPath = readonly (string | number)[]
/** Empirical caller-rendering calibration `D_cal`: paths whose subtrees may differ between two callers' renderings. */
export type CallerCalibration = readonly JsonPath[]
/** Uncalibrated (`D_cal = {}`): every rendering difference counts. */
export const NO_CALIBRATION: CallerCalibration = Object.freeze([])
const isRecord = (n: unknown): n is Record<string, unknown> =>
  typeof n === 'object' && n !== null && !Array.isArray(n)
/** `p` lies in the subtree of some `D_cal` path. */
export const withinCalibration = (p: JsonPath, dcal: CallerCalibration): boolean =>
  dcal.some(d => d.length <= p.length && d.every((s, i) => s === p[i]))
/**
 * R3-05 K5: paths where `a` and `b` differ. A changed scalar or type records its path; a changed key set or array
 * length records the enclosing node (its whole subtree differs). `null` once the walk passes depth 8 (fail closed).
 */
export function jsonDiffPaths(
  a: unknown,
  b: unknown,
  at: JsonPath = [],
  out: JsonPath[] = [],
): JsonPath[] | null {
  if (a === b) return out
  if (at.length > 8) return null
  const aa = Array.isArray(a),
    ba = Array.isArray(b)
  if (aa && ba && a.length === b.length) {
    for (let i = 0; i < a.length; i += 1)
      if (!jsonDiffPaths(a[i], b[i], [...at, i], out)) return null
    return out
  }
  if (!isRecord(a) || !isRecord(b)) return (out.push(at), out)
  const ak = Object.keys(a).sort(),
    bk = Object.keys(b).sort()
  if (ak.length !== bk.length || ak.some((k, i) => k !== bk[i])) return (out.push(at), out)
  for (const k of ak) if (!jsonDiffPaths(a[k], b[k], [...at, k], out)) return null
  return out
}
/**
 * R3-05 K5: `D_cal` from calibration pairs (each the two callers' renderings of one object both are entitled to): the
 * diff paths every pair shares (intersection; never a union that one noisy pair could widen). No pair, or a pair past
 * the walk ceiling, calibrates nothing (`D_cal = {}`).
 */
export function calibrateCallerRendering(
  pairs: readonly (readonly [unknown, unknown])[],
): CallerCalibration {
  let dcal: JsonPath[] | null = null
  const key = (p: JsonPath): string => JSON.stringify(p)
  for (const [x, y] of pairs) {
    const d = jsonDiffPaths(x, y)
    if (!d) return NO_CALIBRATION
    const keep = new Set(d.map(key))
    dcal = dcal === null ? d : dcal.filter(p => keep.has(key(p)))
  }
  return dcal ?? NO_CALIBRATION
}
/**
 * R3-05 K5 empirical `D_cal` for `a` vs `b` (provably distinct principal credentials, sealed custody atoms first):
 * calibration pairs are `a`'s and `b`'s 2xx JSON reads of ONE other object `s` both callers were served in their own
 * principal session (bound handler: decoded operation, origin, path template and transport of `b`; the pair shares
 * address, decoded args and the non-credential request plane), never addressed by a possibly-committed write anywhere
 * in `graph` (a non-read that is not a client rejection), so `s`'s state is fixed and its two renderings differ only
 * by caller. No pair: exact equality.
 */
export function sharedCallerCalibration(
  a: FactExchange,
  b: FactExchange,
  graph: readonly FactExchange[],
): CallerCalibration {
  if (principalCredParity(a, b) !== 'distinct') return NO_CALIBRATION
  const served = (f: FactExchange, caller: FactExchange): boolean =>
    f.isReadOperation &&
    !f.isAnonymous &&
    principalCredParity(f, caller) === 'same' &&
    f.canonicalActor === caller.canonicalActor &&
    isHttp2xx(f.status) &&
    !f.isMasked &&
    !f.hasTypedDenialError &&
    !isRedirected(f) &&
    f.responseJson !== undefined &&
    bindEvidence([
      operationRequirement(f, b),
      { dimension: 'origin', claim: b.origin, citation: f.origin },
    ]).bound &&
    f.pathTemplate === b.pathTemplate &&
    f.transport === b.transport &&
    f.pathAndQuery !== a.pathAndQuery &&
    f.pathAndQuery !== b.pathAndQuery
  const written = (f: FactExchange): boolean =>
    graph.some(
      g =>
        !g.isReadOperation &&
        !outcomeIsClientRejection(foldStatus(g.status)) &&
        mayShareAddress(g.pathAndQuery, f.pathAndQuery),
    )
  const pairs: (readonly [unknown, unknown])[] = []
  for (const x of graph) {
    if (!served(x, a) || written(x)) continue
    for (const y of graph)
      if (
        served(y, b) &&
        bindEvidence([
          operationRequirement(y, x),
          { dimension: 'requestPlane', claim: x, citation: y },
        ]).bound &&
        y.pathAndQuery === x.pathAndQuery &&
        stableJson(y.args) === stableJson(x.args)
      )
        pairs.push([x.responseJson, y.responseJson])
  }
  return calibrateCallerRendering(pairs)
}
const isRedirected = (f: FactExchange): boolean =>
  ['location', 'x-nextjs-redirect', 'x-action-redirect'].some(
    h => (f.responseHeaders[h] ?? '').trim() !== '',
  )
/**
 * `json` with every `D_cal` subtree removed (what the probe shows outside caller rendering): a calibrated object key,
 * array element (scalar or not) or root is dropped alike (`undefined` when the root itself lies in `D_cal`).
 */
export function pruneCalibrated(
  json: unknown,
  dcal: CallerCalibration,
  at: JsonPath = [],
): unknown {
  if (withinCalibration(at, dcal)) return undefined
  if (dcal.length === 0 || at.length > 8) return json
  if (Array.isArray(json))
    return json.flatMap((v, i) =>
      withinCalibration([...at, i], dcal) ? [] : [pruneCalibrated(v, dcal, [...at, i])],
    )
  if (!isRecord(json)) return json
  const kept = new Map<string, unknown>()
  for (const [k, v] of Object.entries(json))
    if (!withinCalibration([...at, k], dcal)) kept.set(k, pruneCalibrated(v, dcal, [...at, k]))
  return Object.fromEntries(kept)
}
/** Paths of scalar leaves of `json` whose case-folded, trimmed text is `folded` (bounded walk, depth 8). */
export function foldedLeafPaths(
  json: unknown,
  folded: string,
  at: JsonPath = [],
  out: JsonPath[] = [],
): JsonPath[] {
  if (at.length > 8 || json === null || json === undefined) return out
  if (typeof json === 'string' || typeof json === 'number') {
    if (String(json).trim().toLowerCase() === folded) out.push(at)
  } else if (Array.isArray(json))
    json.forEach((v, i) => foldedLeafPaths(v, folded, [...at, i], out))
  else if (isRecord(json))
    for (const [k, v] of Object.entries(json)) foldedLeafPaths(v, folded, [...at, k], out)
  return out
}
/**
 * R3-05 K5 (replaces the C68-W2-K2 caller-self / volatile key classifiers): a durable JSON state delta between two
 * owner reads bracketing a body-less write. `true` ONLY when some string / number leaf of `after` differs from
 * `before` at the same path and carries a value the write itself sent (`written`, case-folded). Server-rendered drift
 * (timestamps, nonces, counters, caller-self views) never matches a written value, so it never proves the write;
 * identical wire bodies, booleans and walks past depth 8 return `false` (fail closed).
 */
export function jsonStatesDiffer(
  before: unknown,
  after: unknown,
  written: ReadonlySet<string>,
  depth = 0,
): boolean {
  if (depth > 8 || before === after) return false
  if (typeof after === 'string' || typeof after === 'number') {
    const a = String(after).trim().toLowerCase()
    return (
      written.has(a) &&
      !(typeof before === typeof after && String(before).trim().toLowerCase() === a)
    )
  }
  if (Array.isArray(after))
    return after.some((v, i) =>
      jsonStatesDiffer(Array.isArray(before) ? before[i] : undefined, v, written, depth + 1),
    )
  if (!isRecord(after)) return false
  const b = isRecord(before) ? before : {}
  return Object.entries(after).some(([k, v]) => jsonStatesDiffer(b[k], v, written, depth + 1))
}
export const custodyResponseHdrs = (f: FactExchange): string =>
  [
    f.responseHeaders['location'] ?? '',
    f.responseHeaders['set-cookie'] ?? '',
    f.responseHeaders['x-nextjs-redirect'] ?? '',
    f.responseHeaders['x-action-redirect'] ?? '',
  ]
    .join('\n')
    .trim()
    .toLowerCase()

const SWAP_SCALAR_RE = /^[\w .:@-]{1,256}$/
/** Swapped-leaf count (-1 = mismatch): trees equal except probe strings whose ONE marker became a benign scalar. */
export function markerSwapLeaves(p: unknown, c: unknown, marker: string, depth: number): number {
  if (depth > 32) return -1
  if (typeof p === 'string' && p.includes(marker)) {
    const parts = p.split(marker),
      pre = parts[0] ?? '',
      suf = parts[1] ?? ''
    if (
      parts.length !== 2 ||
      typeof c !== 'string' ||
      c.includes(marker) ||
      c.length <= pre.length + suf.length
    )
      return -1
    return c.startsWith(pre) &&
      c.endsWith(suf) &&
      SWAP_SCALAR_RE.test(c.slice(pre.length, c.length - suf.length))
      ? 1
      : -1
  }
  if (!p || typeof p !== 'object' || !c || typeof c !== 'object') return p === c ? 0 : -1
  if (Array.isArray(p) !== Array.isArray(c)) return -1
  const pk = Object.keys(p).sort(),
    ck = Object.keys(c).sort()
  if (pk.length !== ck.length) return -1
  let n = 0
  for (let i = 0; i < pk.length; i++) {
    if (pk[i] !== ck[i]) return -1
    const k = pk[i]!,
      r = markerSwapLeaves(
        (p as Record<string, unknown>)[k],
        (c as Record<string, unknown>)[k],
        marker,
        depth + 1,
      )
    if (r < 0) return -1
    n += r
  }
  return n
}

/**
 * C21 `tenant_resource_admin`: the attested guard covers the probe's tenant resource. The guard route shares the probe
 * route up to the target subject's path segment, which it names as a param (or literally); a `route` (router-level)
 * guard must also be a segment prefix of the probe route. Subjects outside the REST path fail closed.
 */
export function sameResourceRouter(
  route: unknown,
  pf: FactExchange,
  subject: unknown,
  scope: string,
): boolean {
  const seg = (p: string) => p.split(/[?#]/, 1)[0]!.split('/').filter(Boolean)
  const r = seg(typeof route === 'string' ? route : ''),
    q = seg(pf.pathTemplate),
    c = seg(pf.pathAndQuery),
    s = normStr(String(subject))
  const i = c.findIndex(x => normStr(x) === s),
    param = (x: string) => x.startsWith(':') || x.startsWith('{')
  if (i < 1 || q.length !== c.length || r.length <= i || r.slice(0, i).some((x, k) => x !== q[k]))
    return false
  if (!param(r[i]!) && normStr(r[i]) !== s) return false
  return scope !== 'route' || (r.length <= q.length && r.every((x, k) => k === i || x === q[k]))
}

export type DynamicEffectRank = 0 | 1 | 2
export type DynamicSiblingScope = 'same_owner_entity' | 'collection_read_gate'
type DynamicBase = {
  readonly hostVerified: boolean
  readonly operationKey: string
  readonly opId?: string
  readonly requiredRole: string
  /** C49 Move 1: broker/vault-attested custody header names of the witness principals (shaping names dropped). */
  readonly attestedAuthHeaders?: readonly string[]
}
export type ServerPageGatePremise = DynamicBase & {
  readonly kind: 'server_page_gate'
  readonly ownerPageId: string
  readonly memberDeniedPageId: string
  readonly memberAliveId: string
  readonly routeExclusiveVerified: boolean
  readonly routeModuleId?: string
  readonly probeEffectRank?: 1 | 2
  readonly targetSubject?: string
  readonly actorSubject?: string
  /** C50: the actor's vault / provisioning custody identifiers (absent => no self-identity, fail closed). */
  readonly actorCustody?: readonly string[]
}
export type DynamicSiblingDenialPremise = DynamicBase & {
  readonly kind: 'dynamic_sibling_denial'
  readonly scope: DynamicSiblingScope
  readonly ownerSibId: string
  readonly memberSibId: string
  readonly memberAliveId: string
  readonly sibEffectRank: DynamicEffectRank
  readonly probeEffectRank: DynamicEffectRank
  readonly entityId?: string
  readonly actorSubject?: string
  readonly actorCustody?: readonly string[]
  readonly routeModuleId?: string
  readonly sharedScopeIds?: readonly string[]
}
export type DynamicCheckResult =
  | { readonly ok: true }
  | {
      readonly ok: false
      readonly code: string
      readonly reason: string
      /** C74 M2: a write landed inside the witness -> probe window (typed; hosts never parse the reason). */
      readonly windowMutation?: true | undefined
    }
const lossyNestedJson = (text: string): boolean => {
  const s = text.trimStart()
  return (s.startsWith('{') || s.startsWith('[')) && isLossyWireJson(text, false)
}
function singleContentType(f: FactExchange): string | null {
  const vals = Object.entries(f.requestHeaders)
    .filter(([k]) => k.trim().toLowerCase() === 'content-type')
    .map(([, v]) => v)
  return vals.length === 0 ? '' : vals.length === 1 ? vals[0]! : null
}
/** Normalized media-type essence (`application/json`), `''` when absent, `null` on repeated `content-type`. */
export function mediaTypeEssence(f: FactExchange): string | null {
  const raw = singleContentType(f)
  return raw === null ? null : (normStr(raw).split(';', 1)[0]?.trim() ?? '')
}
/** True when a query carries one unambiguous decoded reading (no dup/case/PHP/bracket/`;`/`+` or lossy JSON values). */
export function hasUnambiguousQuery(pathAndQuery: string): boolean {
  const raw = pathAndQuery.split('#')[0] ?? '',
    i = raw.indexOf('?'),
    q = i >= 0 ? raw.slice(i + 1) : ''
  if (!q) return true
  if (q.includes('+') || q.includes(';')) return false
  const plane = parseDecodedQueryPlane(`?${q}`)
  return (
    plane.kind === 'unique' &&
    parseDecodedQueryPlane(`?${q}`, { caseFoldKeys: true }).kind === 'unique' &&
    !hasAmbiguousQuerySyntax(q, plane.entries) &&
    plane.entries.every(([, v]) => !lossyNestedJson(v))
  )
}
/** True when a form-urlencoded or multipart/form-data body carries duplicate/case/PHP/bracket keys or lossy nested JSON. */
export function isAmbiguousFormBody(f: FactExchange, text: string): boolean {
  if (!text.trim()) return false
  const rawCt = singleContentType(f)
  if (rawCt === null) return true
  const essence = normStr(rawCt).split(';', 1)[0]?.trim() ?? ''
  if (essence === 'application/x-www-form-urlencoded') {
    if (text.includes(';')) return true
    const plane = parseDecodedFormUrlEncodedPlane(text)
    return (
      plane.kind !== 'unique' ||
      parseDecodedFormUrlEncodedPlane(text, { caseFoldKeys: true }).kind !== 'unique' ||
      hasAmbiguousQuerySyntax(text, plane.entries) ||
      plane.entries.some(([, v]) => lossyNestedJson(v))
    )
  }
  if (essence !== 'multipart/form-data') return false
  const env = text.length > MAX_JSON_PARSE_CHARS ? null : decodeMultipartEnvelope(rawCt, text)
  if (!env || env.boundarySource !== 'header') return true
  const seen = new Set<string>(),
    entries: Array<readonly [string, string]> = []
  for (const part of env.parts) {
    if (lossyNestedJson(part.rawBody)) return true
    if (part.name === null) continue
    const low = part.name.toLowerCase()
    if (seen.has(low)) return true
    seen.add(low)
    entries.push([part.name, part.rawBody] as const)
  }
  return hasAmbiguousQuerySyntax('', entries)
}
const PRIMARY_ID_KEYS: readonly string[] = Object.freeze(['id', '_id', 'uuid'])
/**
 * FIX-C10V9-RBAC-SERIAL-ID-AND-HTML-ALIVE: an eligible normalized entity / primary id is 2..128 chars, or one positive
 * serial digit `1`-`9` (a serial PK); `0` and any other one-char value never bind (shared with the host resolver).
 */
export const isSerialEntityId = (s: string): boolean =>
  s.length <= 128 && (s.length >= 2 || (s.length === 1 && s >= '1' && s <= '9'))
export function readOwnPrimaryId(rec: Record<string, unknown>): string | null {
  for (const k of PRIMARY_ID_KEYS) {
    const v = rec[k]
    if (typeof v === 'string' || typeof v === 'number') {
      const s = normStr(String(v))
      if (isSerialEntityId(s)) return s
    }
  }
  return null
}
/** Primary ids of collection items (`[{id}]`, `[{node:{id}}]`) up to depth 3; shared with the host resolver. */
export function collectCollectionItemPrimaryIds(
  node: unknown,
  out = new Set<string>(),
  d = 0,
): Set<string> {
  if (d > 3 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const el of node) {
      if (!el || typeof el !== 'object' || Array.isArray(el)) continue
      const rec = el as Record<string, unknown>
      const direct = readOwnPrimaryId(rec)
      if (direct) {
        out.add(direct)
        continue
      }
      const inner = rec.node
      if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
        const nid = readOwnPrimaryId(inner as Record<string, unknown>)
        if (nid) out.add(nid)
      }
    }
    return out
  }
  for (const v of Object.values(node as Record<string, unknown>)) {
    if (v && typeof v === 'object') collectCollectionItemPrimaryIds(v, out, d + 1)
  }
  return out
}
export const isDynamicDeleteProbe = (
  p: { readonly kind: string; readonly probeEffectRank?: number },
  pf: FactExchange,
): boolean =>
  p.kind === 'dynamic_sibling_denial'
    ? p.probeEffectRank === 2
    : p.kind === 'server_page_gate' && (p.probeEffectRank === 2 || pf.method === 'DELETE')

/* WRU-K4c: sealed request / role readback readers, verbatim from the retired `support/rbac-role-rank.ts`. */
const SUBJECT_ID_KEY_RE = /^(?:id|user_?id|member_?id|membership_?id)$/i
export const isSubjectIdKey = (k: string): boolean => SUBJECT_ID_KEY_RE.test(k)
const UNOBSERVED_BODY: SealedRequestBody = Object.freeze({ kind: 'unobserved' })

/**
 * C60: one exchange's request body as a sealed EvidenceView shows it (legacy host-window custody, raw bodies only). An
 * exchange the seal refuses or does not admit is unobserved; a body kept only pre-parsed is `lossy` (never decoded); a
 * raw body that repeats a JSON key decodes to a last-wins fold that hides a reading, so it is unobserved too (the
 * view's own `planeJson` contradiction rule).
 */
export function sealedRequest(f: FactExchange): SealedRequestBody {
  const body = sealFactCustodyView([f])?.requestPayload(f) ?? UNOBSERVED_BODY
  return body.kind === 'wire' && repeatsJsonKey(body.text) ? UNOBSERVED_BODY : body
}
/** The sealed request JSON (`undefined` = no body or not JSON); `null` when the body is unseen (lossy / unobserved). */
export function sealedRequestJson(f: FactExchange): { readonly json: unknown } | null {
  const body = sealedRequest(f)
  if (body.kind === 'lossy' || body.kind === 'unobserved') return null
  return { json: body.kind === 'wire' ? body.json : undefined }
}

export const containsToken = (hay: string, token: string): boolean =>
  boundedContains(hay.toLowerCase(), token.toLowerCase())
/** A decoded plain JSON object, else `null` (never re-parses text: raw bodies decode only inside the seal). */
export const asPlainObject = (val: unknown): Record<string, unknown> | null =>
  val && typeof val === 'object' && !Array.isArray(val) ? (val as Record<string, unknown>) : null
export const addIdIfMatch = (k: string, v: unknown, out: Set<string>): void => {
  if (!isSubjectIdKey(k) || (typeof v !== 'string' && typeof v !== 'number')) return
  const s = String(v).trim().toLowerCase()
  if (s.length >= 2 && s.length <= 128) out.add(s)
}
export interface BoundRoleHit {
  readonly role: string
  readonly ids: ReadonlySet<string>
}
export function extractBoundRole(
  node: unknown,
  field: string,
  targetHint: string | null,
): BoundRoleHit | null {
  const hits: BoundRoleHit[] = [],
    fl = field.toLowerCase()
  const walk = (n: unknown, d = 0): void => {
    if (d > 8 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) {
      for (const x of n) walk(x, d + 1)
      return
    }
    const rec = n as Record<string, unknown>,
      ids = new Set<string>()
    let rv: string | null = null
    for (const [k, v] of Object.entries(rec)) {
      if (k.toLowerCase() === fl && typeof v === 'string' && v.trim()) rv = normStr(v)
      addIdIfMatch(k, v, ids)
    }
    if (rv !== null) hits.push({ role: rv, ids })
    for (const v of Object.values(rec)) if (v && typeof v === 'object') walk(v, d + 1)
  }
  walk(node)
  if (targetHint) {
    const m = hits.filter(h => h.ids.has(targetHint))
    return m.length === 1 ? m[0]! : null
  }
  return hits.length === 1 ? hits[0]! : null
}
export function probeRequestedRole(
  pf: FactExchange,
  roleField: string,
  targetRole: string,
): boolean {
  // C60: an unseen (lossy / unobservable) body never credits, not even through a path token.
  const sealed = sealedRequestJson(pf)
  if (!sealed) return false
  const req = asPlainObject(sealed.json),
    found: string[] = []
  const walk = (n: unknown, d = 0): void => {
    if (d > 6 || !n || typeof n !== 'object') return
    if (Array.isArray(n)) {
      for (const x of n) walk(x, d + 1)
      return
    }
    for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
      // K4: only the declared readback field's key (an attested request key, never a `role` key-name wordlist).
      if (k.toLowerCase() === roleField.toLowerCase() && typeof v === 'string')
        found.push(normStr(v))
      else if (v && typeof v === 'object') walk(v, d + 1)
    }
  }
  if (req) {
    walk(req)
    if (found.length > 0) return found.includes(targetRole)
  }
  return containsToken(pf.pathAndQuery, targetRole)
}
