/**
 * DJ-SDR S1: the single-source, leaf-granular caller-rendering calibration `D_cal` of a
 * `visibility_item_collection_parity` premise, plus the lossless wire helpers the visibility gate shares (`layer:
 * kernel`; pure, sync, deterministic, zero-regex, zero-wordlist; host order only through the custody view).
 *
 * A permission-scoped HATEOAS API renders one record differently per caller (`_links.delete` for the owner only), so
 * the probe's `R` row never equals the owner's `GET P/R` record byte for byte. {@link deriveVisibilityCalibration}
 * excuses exactly the leaf paths where the owner's and the probe principal's renderings of the probe principal's OWN
 * record `R_own` differ on the very same filtered request `GET P?<k>=R_own`, intersected over EVERY qualifying pair in
 * the graph inside one strictly ordered, mutation-free window. Outside those leaves the probe row must match each
 * calibration template and carry an `R`-unique substantive leaf no lower principal was ever served. Gate 1 (premise
 * record parity) and Gate 2 (Stage-3 read parity) both consume this one derivation.
 *
 * Imports nothing that reaches `rbac-wire-readback.ts` (which calls {@link jsonLeafDiffPaths}): `requestTokens` lives
 * here and is re-exported there.
 */
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import { hasSubstantiveJson, isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { boundedCanonicalJson } from './bounded-json-walk.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import {
  type CallerCalibration,
  collectCollectionItemPrimaryIds,
  type JsonPath,
  pruneCalibrated,
  readOwnPrimaryId,
  sealedRequest,
  withinCalibration,
} from './rbac-wire-premise-kit.ts'
import type { DynamicPremiseContext } from './rbac-wire-principal.ts'
import type { TxEntry } from './rbac-wire-read-premise.ts'
import type { VisibilityItemCollectionPremise } from './rbac-wire-visibility-denial.ts'
import { nonCredHeadersMatch, principalCredParity } from './request-credentials.ts'
import { basePath, queryValues } from './resource-identity.ts'
import { responseLeaves } from './response-leaves.ts'
import { normStr } from './tenant-identity.ts'
import { decodeWireText, wireTextIdentity } from './wire-text-identity.ts'

/* Shared lossless wire helpers (moved verbatim from `rbac-wire-visibility-denial.ts` / `rbac-wire-readback.ts`). */
export const isRecord = (n: unknown): n is Record<string, unknown> =>
  !!n && typeof n === 'object' && !Array.isArray(n)
export const isOk2xx = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError
export const hasRedirHdr = (f: FactExchange): boolean =>
  ['location', 'x-nextjs-redirect', 'x-action-redirect'].some(h =>
    Boolean((f.responseHeaders[h] ?? '').trim()),
  )
export const servedOk = (f: FactExchange): boolean =>
  isOk2xx(f) && isSubstantiveSuccess(f) && !hasRedirHdr(f) && !f.isMasked
export const sameOrigin = (a: FactExchange, b: FactExchange): boolean =>
  bindEvidence([{ dimension: 'origin', claim: b.origin, citation: a.origin }]).bound
/** Decoded, lower-cased non-empty REST path segments; `null` on a dot / matrix / backslash segment or a bad escape. */
export function segsOf(pathAndQuery: string): string[] | null {
  const out: string[] = []
  for (const seg of basePath(pathAndQuery).split('/')) {
    if (!seg) continue
    let d: string
    try {
      d = decodeURIComponent(seg)
    } catch {
      return null
    }
    if (d === '.' || d === '..' || d.includes('/') || d.includes('\\') || d.includes(';'))
      return null
    out.push(normStr(d))
  }
  return out
}
/** Decoded query pairs; `null` when a key repeats, the query does not decode, or it carries a second delimiter. */
export function queryPairs(pq: string): Map<string, string> | null {
  const vals = queryValues(pq)
  if (!vals) return null
  const out = new Map<string, string>()
  for (const [k, vs] of vals) {
    if (vs.length !== 1) return null
    out.set(k, vs[0]!)
  }
  return out
}
/** `a` repeats `w`'s exact request: same operation, origin, path, query, non-credential header plane and empty body. */
export function exactRead(a: FactExchange, w: FactExchange): boolean {
  const qa = queryPairs(a.pathAndQuery),
    qw = queryPairs(w.pathAndQuery)
  return (
    a.transport === 'rest' &&
    a.isReadOperation &&
    a.method.toUpperCase() === w.method.toUpperCase() &&
    sameOrigin(a, w) &&
    bindEvidence([operationRequirement(a, w)]).bound &&
    basePath(a.pathAndQuery) === basePath(w.pathAndQuery) &&
    qa !== null &&
    qw !== null &&
    qa.size === qw.size &&
    [...qa].every(([k, val]) => qw.get(k) === val) &&
    nonCredHeadersMatch(a, w)
  )
}
/** Whole lossless sealed JSON of a response (`undefined`: unsealed, cut, repeated key, folded number, or not JSON). */
export function losslessJson(f: FactExchange, v: FactCustodyView): unknown {
  const text = v.responseText(f)
  if (text === null) return undefined
  const json = decodeWireText(text)
  return json !== undefined && wireTextIdentity(text, json).kind === 'bound' ? json : undefined
}
export const canonical = (n: unknown): string | null => {
  const c = boundedCanonicalJson(n)
  return c.kind === 'ok' ? c.value : null
}
/** One collection row: its JSON path, record and own primary id. */
export interface CollectionRow {
  readonly path: JsonPath
  readonly row: Record<string, unknown>
  readonly id: string
}
/** Every collection row (`[{id}]`, `[{node:{id}}]`, depth <= 3) with an own primary id, and its path. */
function collectionRows(node: unknown, at: JsonPath = [], out: CollectionRow[] = [], d = 0) {
  if (d > 3 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    node.forEach((el, i) => {
      if (!isRecord(el)) return
      const own = readOwnPrimaryId(el)
      if (own !== null) out.push({ path: [...at, i], row: el, id: own })
      else if (isRecord(el.node)) {
        const nid = readOwnPrimaryId(el.node)
        if (nid !== null) out.push({ path: [...at, i, 'node'], row: el.node, id: nid })
      }
    })
    return out
  }
  for (const [k, val] of Object.entries(node)) collectionRows(val, [...at, k], out, d + 1)
  return out
}
/** Every collection row whose own primary id is `id`, with its path. */
export const rowsWithIdWithPath = (node: unknown, id: string): CollectionRow[] =>
  collectionRows(node).filter(r => r.id === id)
/** The subtree of `n` at `p` (`undefined` when absent). */
export function valueAt(n: unknown, p: JsonPath): unknown {
  let cur = n
  for (const s of p) {
    if (typeof s === 'number') {
      if (!Array.isArray(cur) || !Number.isInteger(s) || s < 0 || s >= cur.length) return undefined
      cur = cur[s]
    } else if (isRecord(cur) && Object.hasOwn(cur, s)) cur = cur[s]
    else return undefined
  }
  return cur
}

/**
 * CE-4 record-lifecycle closure: no possibly-committed mutation in the run names `R` (request token, path segment or
 * object id) except ONE establishing create strictly before `ownerItem` that does not itself address `R` (a server
 * mint). An undecodable mutation request may name `R` (fail closed). A soft delete / sync tombstone never confirms.
 */
export function lifecycleClosed(
  rid: string,
  ownerItem: FactExchange,
  exchanges: readonly FactExchange[],
  view: FactCustodyView,
  interveningMutations: readonly { readonly exchangeId: string }[],
): boolean {
  const byId = new Map(exchanges.map(f => [f.exchangeId, f]))
  let creates = 0
  for (const m of interveningMutations) {
    const mf = byId.get(m.exchangeId)
    if (!mf) return false
    const toks = requestTokens(mf)
    if (toks === null || toks.has(rid)) return false
    if (!mf.objectIds.some(o => normStr(o) === rid)) continue
    if (!view.before(mf, ownerItem) || ++creates > 1) return false
  }
  return true
}
/** Folded response leaf values (`null` past the registered walk budget: unproven, callers fail closed). */
export function leafValues(f: FactExchange, v: FactCustodyView): ReadonlySet<string> | null {
  const body = v.responseText(f)
  if (body === null) return null
  const l = responseLeaves({ body, json: f.responseJson }, 'folded')
  return l.kind === 'truncated' ? null : new Set(l.kind === 'undecodable' ? [] : l.leaves.values())
}
/**
 * C20-M1 R3-05: whole path segments, query values, JSON leaves and decoded args (form body via the shared codec),
 * case-folded; never a header or a raw substring. BH78: `null` (unknown) when a body decodes through neither carrier.
 * BH78 R3-05 review: each token is also kept trimmed (callers compare `normStr` ids, so a padded own id is still self),
 * and a walk exhausted by depth is `null` (a hidden deep leaf could name self).
 */
export function requestTokens(pf: FactExchange): Set<string> | null {
  // C60: a lossy, unobservable or repeated-key body may name any id (unknown); see `sealedRequest`.
  const body = sealedRequest(pf)
  if (body.kind === 'lossy' || body.kind === 'unobserved') return null
  const json = body.kind === 'wire' ? body.json : undefined
  if (body.kind === 'wire' && json === undefined && body.text.trim() && !pf.decodeSucceeded)
    return null
  const out = new Set<string>(),
    raw = pf.pathAndQuery.split('#')[0] ?? '',
    qi = raw.indexOf('?')
  const add = (v: string): void => {
    const l = v.toLowerCase()
    out.add(l)
    out.add(l.trim())
  }
  for (const seg of (qi >= 0 ? raw.slice(0, qi) : raw).split('/')) {
    let d = seg
    try {
      d = decodeURIComponent(seg)
    } catch {
      d = seg
    }
    add(d)
  }
  if (qi >= 0) for (const [, v] of new URLSearchParams(raw.slice(qi + 1))) add(v)
  let exhausted = false
  const walk = (n: unknown, depth: number): void => {
    if (n === null || n === undefined) return
    if (depth > 8) exhausted = true
    else if (typeof n === 'string' || typeof n === 'number') add(String(n))
    else if (typeof n === 'object')
      for (const v of Object.values(n as Record<string, unknown>)) walk(v, depth + 1)
  }
  walk(json, 0)
  walk(pf.args, 0)
  return exhausted ? null : out
}

/**
 * DJ-SDR S1 (CE-1): leaf-granular diff paths of `a` vs `b`. Two plain objects descend into every key both carry and
 * record `[...at, k]` for a key only one side carries (never the shared parent `at`); equal-length arrays descend by
 * index; any other differing pair (scalar, type, array length) records `at`. `null` past depth 8 (fail closed).
 */
export function jsonLeafDiffPaths(
  a: unknown,
  b: unknown,
  at: JsonPath = [],
  out: JsonPath[] = [],
): JsonPath[] | null {
  if (a === b) return out
  if (at.length > 8) return null
  if (Array.isArray(a) && Array.isArray(b) && a.length === b.length) {
    for (let i = 0; i < a.length; i += 1)
      if (!jsonLeafDiffPaths(a[i], b[i], [...at, i], out)) return null
    return out
  }
  if (!isRecord(a) || !isRecord(b)) return (out.push(at), out)
  for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
    if (Object.hasOwn(a, k) !== Object.hasOwn(b, k)) out.push([...at, k])
    else if (!jsonLeafDiffPaths(a[k], b[k], [...at, k], out)) return null
  }
  return out
}

export type VisibilityCalibrationReject =
  | 'visibility_calibration_absent'
  | 'visibility_calibration_container_path'
  | 'visibility_calibration_row_ancestor'
  | 'visibility_calibration_request_plane_drift'
  | 'visibility_calibration_window_unordered'
  | 'visibility_calibration_window_intruded'
  | 'visibility_calibrated_subtree_drift'
  | 'visibility_no_r_unique_leak_leaf'
export type VisibilityCalibration =
  | {
      readonly kind: 'calibrated'
      /** Path of the probe's `R` row (equal in the probe, the privileged control and every calibration read). */
      readonly rowPath: JsonPath
      /** Row-relative leaf `D_cal`: every calibration pair's row diff, intersected. */
      readonly rowCalibration: CallerCalibration
      /** Whole-body leaf `D_cal`: every calibration pair's body diff, intersected. */
      readonly bodyCalibration: CallerCalibration
    }
  | { readonly kind: 'uncalibrated'; readonly reason: VisibilityCalibrationReject }
/**
 * Gate-2 read-parity calibration of a validated premise: a container-diff `D_cal` (`readBflaReadbackParity`), or the
 * visibility leaf-diff `D_cal` with its row (`readVisibilityLeafParity`).
 */
export type ValidatedPremiseCalibrationResult =
  | { readonly diff: 'container'; readonly dcal: CallerCalibration }
  | {
      readonly diff: 'leaf'
      readonly dcal: CallerCalibration
      readonly rowPath: JsonPath
      readonly rowCalibration: CallerCalibration
    }

const un = (reason: VisibilityCalibrationReject): VisibilityCalibration => ({
  kind: 'uncalibrated',
  reason,
})
const pkey = (p: JsonPath): string => JSON.stringify(p)
const isPrefix = (a: JsonPath, b: JsonPath): boolean =>
  a.length <= b.length && a.every((s, i) => s === b[i])
const intersect = (acc: readonly JsonPath[] | null, d: readonly JsonPath[]): JsonPath[] => {
  if (acc === null) return [...d]
  const keep = new Set(d.map(pkey))
  return acc.filter(p => keep.has(pkey(p)))
}
/** Structural template of a subtree (key sets, element-shape sets, scalar types; `-` absent; `null` past depth 8). */
function shapeOf(n: unknown, d = 0): string | null {
  if (d > 8) return null
  if (n === undefined) return '-'
  if (n === null || typeof n !== 'object') return n === null ? 'null' : typeof n
  const parts = new Set<string>()
  for (const [k, x] of Array.isArray(n) ? n.map(e => ['', e] as const) : Object.entries(n)) {
    const s = shapeOf(x, d + 1)
    if (s === null) return null
    parts.add(`${JSON.stringify(k)}:${s}`)
  }
  const [open, close] = Array.isArray(n) ? ['[', ']'] : ['{', '}']
  return `${open}${[...parts].sort().join(',')}${close}`
}
/** Scalar (string / number) leaves of `n` with their paths; `false` past depth 8 (fail closed). */
function scalarLeaves(n: unknown, at: JsonPath, out: { path: JsonPath; value: unknown }[]): boolean {
  if (at.length > 8) return false
  if (typeof n === 'string' || typeof n === 'number') out.push({ path: at, value: n })
  else if (Array.isArray(n)) return n.every((x, i) => scalarLeaves(x, [...at, i], out))
  else if (isRecord(n)) return Object.entries(n).every(([k, x]) => scalarLeaves(x, [...at, k], out))
  return true
}
/** One calibration read: its fact, whole lossless body and its one `R_own` row. */
interface CalRead {
  readonly f: FactExchange
  readonly body: unknown
  readonly row: Record<string, unknown>
}

/**
 * The visibility premise's leaf `D_cal` (module doc). Calibration pairs are owner (the outranking owner's credential,
 * also `priv`'s) and probe-principal 2xx reads of `GET P?<k>=R_own` (the probe's base path and one query key, the
 * specificity control's `R_own`), exact repeats of each other, on `priv`'s / `pf`'s non-credential header plane, each
 * serving ONE lossless row `R_own` at the probe row's path; the member row equals the member's own `GET P/R_own` item
 * and the owner's `GET P/R` item equals `priv`'s row. Every same-principal read naming `R_own` on `P` must qualify
 * (fail closed). Any ambiguity fails closed with the first broken leg.
 */
export function deriveVisibilityCalibration(
  p: VisibilityItemCollectionPremise,
  ctx: DynamicPremiseContext & { readonly v: FactCustodyView },
  arms: {
    readonly own: TxEntry
    readonly mem: TxEntry
    readonly spec: TxEntry
    readonly re: TxEntry
    readonly ownAfter: TxEntry
    readonly ownCol: TxEntry
    readonly priv: FactExchange
  },
): VisibilityCalibration {
  const { pf, v, graph } = ctx
  const { own, mem, spec, re, ownAfter, ownCol, priv } = arms
  const rid = normStr(p.entityId),
    rOwn = segsOf(spec.fact.pathAndQuery)?.at(-1) ?? ''
  if (!rid || !rOwn || rOwn === rid || !own.fact.canonicalActor || !pf.canonicalActor)
    return un('visibility_calibration_absent')
  const principal = (f: FactExchange, of: FactExchange): boolean =>
    !f.isAnonymous &&
    f.tenant === ctx.tenant &&
    f.canonicalActor === of.canonicalActor &&
    principalCredParity(f, of) === 'same'
  const base = basePath(pf.pathAndQuery)
  const namesOwn = (f: FactExchange): boolean => {
    const q = queryValues(f.pathAndQuery)
    return q === null || [...q.values()].some(vs => vs.some(x => normStr(x) === rOwn))
  }
  // CE-7: every same-principal read of `P` naming `R_own` anywhere in the graph, never a host-picked subset.
  const loose = graph.exchanges.filter(
    f =>
      f.exchangeId !== pf.exchangeId &&
      f.transport === 'rest' &&
      f.isReadOperation &&
      f.method.toUpperCase() === 'GET' &&
      sameOrigin(f, pf) &&
      basePath(f.pathAndQuery) === base &&
      namesOwn(f),
  )
  const looseOwn = loose.filter(f => principal(f, own.fact)),
    looseMem = loose.filter(f => principal(f, pf))
  if (looseOwn.length === 0 || looseMem.length === 0) return un('visibility_calibration_absent')
  if (
    !principal(priv, own.fact) ||
    !principal(ownAfter.fact, own.fact) ||
    principalCredParity(own.fact, pf) !== 'distinct'
  )
    return un('visibility_calibration_absent')
  // CE-5 request plane: the probe carries ONE query key; each calibration read is `P?<k>=R_own` on its peer's plane.
  const pq = queryPairs(pf.pathAndQuery)
  const [k, pv] = pq?.size === 1 ? [...pq][0]! : ['', '']
  const plane = (f: FactExchange, peer: FactExchange): boolean => {
    const q = queryPairs(f.pathAndQuery)
    return (
      q?.size === 1 &&
      q.has(k) &&
      normStr(q.get(k)) === rOwn &&
      nonCredHeadersMatch(f, peer) &&
      v.requestPayload(f).kind === 'none'
    )
  }
  if (!k || normStr(pv) !== rid || !looseOwn.every(f => plane(f, priv)))
    return un('visibility_calibration_request_plane_drift')
  if (!looseMem.every(f => plane(f, pf))) return un('visibility_calibration_request_plane_drift')
  // Probe / control rows and the projection anchors (lossless decode only, CE-8).
  const probeJson = losslessJson(pf, v),
    privJson = losslessJson(priv, v)
  const onlyRow = (j: unknown, id: string): boolean => {
    const ids = collectCollectionItemPrimaryIds(j)
    return ids.size === 1 && ids.has(id)
  }
  const pr = rowsWithIdWithPath(probeJson, rid),
    vr = rowsWithIdWithPath(privJson, rid)
  if (
    pr.length !== 1 ||
    vr.length !== 1 ||
    pkey(pr[0]!.path) !== pkey(vr[0]!.path) ||
    !onlyRow(probeJson, rid) ||
    !onlyRow(privJson, rid) ||
    !isOk2xx(pf) ||
    !servedOk(priv)
  )
    return un('visibility_calibration_absent')
  const rowPath = pr[0]!.path,
    probeRow = pr[0]!.row,
    privRow = vr[0]!.row
  const ownItem = losslessJson(own.fact, v),
    want = canonical(ownItem),
    specWant = canonical(losslessJson(spec.fact, v))
  if (want === null || specWant === null || canonical(privRow) !== want)
    return un('visibility_calibration_absent')
  const decode = (f: FactExchange): CalRead | null => {
    const body = losslessJson(f, v),
      rows = rowsWithIdWithPath(body, rOwn)
    const ok = servedOk(f) && rows.length === 1 && pkey(rows[0]!.path) === pkey(rowPath)
    return ok && onlyRow(body, rOwn) ? { f, body, row: rows[0]!.row } : null
  }
  const owners = looseOwn.map(decode),
    members = looseMem.map(decode)
  const calOwn = owners.filter((r): r is CalRead => r !== null),
    calMem = members.filter((r): r is CalRead => r !== null && canonical(r.row) === specWant)
  if (calOwn.length !== owners.length || calMem.length !== members.length)
    return un('visibility_calibration_absent')
  const pairs = calOwn.flatMap(o =>
    calMem.filter(m => exactRead(o.f, m.f) && exactRead(m.f, o.f)).map(m => [o, m] as const),
  )
  if (pairs.length === 0) return un('visibility_calibration_request_plane_drift')
  // CE-4 strict hull order and mutation closure.
  const hull = [
    ...new Map(
      [own, mem, spec, re, ownAfter]
        .map(e => e.fact)
        .concat([pf, priv, ...calOwn.map(r => r.f), ...calMem.map(r => r.f)])
        .map(f => [f.exchangeId, f] as const),
    ).values(),
  ]
  const first = hull.find(a => hull.every(o => o === a || v.before(a, o))),
    last = hull.find(a => hull.every(o => o === a || v.before(o, a)))
  const ordered =
    [...calOwn, ...calMem].every(r => v.before(r.f, pf)) &&
    pairs.every(([o, m]) => v.before(o.f, m.f) || v.before(m.f, o.f))
  if (!first || !last || !ordered) return un('visibility_calibration_window_unordered')
  const byId = new Map(graph.exchanges.map(f => [f.exchangeId, f] as const))
  const intruded = graph.interveningMutations.some(m => {
    const mf = byId.get(m.exchangeId)
    return !mf || v.mayLieIn(mf, first, last, [])
  })
  if (
    intruded ||
    !lifecycleClosed(rOwn, first, graph.exchanges, v, graph.interveningMutations)
  )
    return un('visibility_calibration_window_intruded')
  // CE-1 / CE-2 / CE-6 intersection and path safety.
  let rowAcc: JsonPath[] | null = null,
    bodyAcc: JsonPath[] | null = null
  for (const [o, m] of pairs) {
    const rd = jsonLeafDiffPaths(o.row, m.row),
      bd = jsonLeafDiffPaths(o.body, m.body)
    if (!rd || !bd) return un('visibility_calibration_absent')
    rowAcc = intersect(rowAcc, rd)
    bodyAcc = intersect(bodyAcc, bd)
  }
  const rowCal: readonly JsonPath[] = rowAcc ?? [],
    bodyCal: readonly JsonPath[] = bodyAcc ?? []
  const allRows = [probeRow, privRow, ...pairs.flatMap(([o, m]) => [o.row, m.row])]
  const idKey = (s: string | number | undefined): boolean =>
    typeof s === 'string' && allRows.some(r => readOwnPrimaryId({ [s]: r[s] }) !== null)
  const lifted = new Set(rowCal.map(d => pkey([...rowPath, ...d])))
  const under = bodyCal.filter(d => d.length > rowPath.length && isPrefix(rowPath, d))
  if (
    rowCal.some(d => d.length === 0 || idKey(d[0])) ||
    bodyCal.some(d => isPrefix(d, rowPath)) ||
    under.length !== lifted.size ||
    under.some(d => !lifted.has(pkey(d)))
  )
    return un('visibility_calibration_row_ancestor')
  for (const [o, m] of pairs)
    for (const d of rowCal)
      if (isRecord(valueAt(o.row, d)) && isRecord(valueAt(m.row, d)))
        return un('visibility_calibration_container_path')
  // CE-6: inside `D_cal` the probe row keeps the member's own-record template, the control row the owner's.
  const twin = (a: unknown, b: unknown): boolean => {
    const sa = shapeOf(a)
    return sa !== null && sa === shapeOf(b) && hasSubstantiveJson(a) === hasSubstantiveJson(b)
  }
  if (
    pf.hasTypedDenialError ||
    priv.hasTypedDenialError ||
    pairs.some(([o, m]) =>
      rowCal.some(
        d =>
          !twin(valueAt(probeRow, d), valueAt(m.row, d)) ||
          !twin(valueAt(privRow, d), valueAt(o.row, d)),
      ),
    )
  )
    return un('visibility_calibrated_subtree_drift')
  // CE-3: the probe row, outside `D_cal`, carries a substantive `R`-unique leaf no lower principal was served.
  if (!hasSubstantiveJson(pruneCalibrated(probeRow, rowCal)))
    return un('visibility_no_r_unique_leak_leaf')
  const leak = rUniqueLeaf(rid, probeRow, ownItem, rowCal, ctx, {
    ownCol: ownCol.fact,
    spec: spec.fact,
    calOwnerRows: calOwn.map(r => r.row),
  })
  return leak
    ? { kind: 'calibrated', rowPath, rowCalibration: rowCal, bodyCalibration: bodyCal }
    : un('visibility_no_r_unique_leak_leaf')
}

/**
 * CE-3: some string leaf of the owner's `R` record outside `rowCal` that the probe row carries verbatim, that is no
 * primary id, contains neither `rid` nor any probe request token, appears in no other owner-collection row, no owner
 * calibration row and no specificity-control response, and in no response (JSON leaf, markup leaf or raw text) of a
 * member or anonymous 2xx not provably after the probe. Any unreadable walk fails closed.
 */
function rUniqueLeaf(
  rid: string,
  probeRow: Record<string, unknown>,
  ownItem: unknown,
  rowCal: readonly JsonPath[],
  ctx: DynamicPremiseContext & { readonly v: FactCustodyView },
  seen: {
    readonly ownCol: FactExchange
    readonly spec: FactExchange
    readonly calOwnerRows: readonly unknown[]
  },
): boolean {
  const { pf, v } = ctx
  const toks = requestTokens(pf),
    colJson = losslessJson(seen.ownCol, v),
    specVals = leafValues(seen.spec, v)
  if (!toks || colJson === undefined || !specVals) return false
  const others: { path: JsonPath; value: unknown }[] = []
  const otherRows = collectionRows(colJson).filter(r => r.id !== rid)
  for (const n of [...otherRows.map(r => r.row), ...seen.calOwnerRows])
    if (!scalarLeaves(n, [], others)) return false
  const known = new Set(others.map(l => normStr(String(l.value))))
  const lower: string[] = []
  for (const f of ctx.graph.exchanges) {
    if (f.exchangeId === pf.exchangeId || !isHttp2xx(f.status) || v.before(pf, f)) continue
    const isLower =
      f.isAnonymous ||
      principalCredParity(f, pf) === 'same' ||
      (f.canonicalActor !== null && f.canonicalActor === pf.canonicalActor)
    if (!isLower) continue
    const vals = leafValues(f, v),
      text = v.responseText(f)
    if (!vals || text === null) return false
    for (const x of vals) known.add(x)
    lower.push(text.toLowerCase())
  }
  const reqToks = [...toks].filter(t => t.length > 0)
  const cands: { path: JsonPath; value: unknown }[] = []
  if (!scalarLeaves(ownItem, [], cands)) return false
  return cands.some(({ path, value }) => {
    const last = path.at(-1),
      folded = normStr(String(value))
    return (
      typeof value === 'string' &&
      !withinCalibration(path, rowCal) &&
      valueAt(probeRow, path) === value &&
      !(typeof last === 'string' && readOwnPrimaryId({ [last]: value }) !== null) &&
      folded.length > 0 &&
      !folded.includes(rid) &&
      !reqToks.some(t => folded.includes(t)) &&
      !known.has(folded) &&
      !specVals.has(folded) &&
      !lower.some(t => t.includes(folded))
    )
  })
}
