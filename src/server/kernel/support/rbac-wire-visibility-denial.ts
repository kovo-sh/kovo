/**
 * DJ-VIS S1: wire-proven visibility parity and HTML form-action page binding for the dynamic intra-tenant RBAC premises
 * (`layer: kernel`; pure, sync, deterministic, zero-regex, zero-wordlist; host order only through the custody view).
 *
 * 1. `visibility_item_collection_parity` (READ probe `GET P?<k>=R`): the member's item read `GET P/R` is refused (wire
 *    `404` / `403`, {@link isPairedRole404}) between two outranking owner reads of the SAME request that both serve `R`,
 *    with no possibly-committed mutation in that bracket and no non-create write ever naming `R`; the member is served a
 *    sibling record of the same handler inside its own denial sandwich (specificity control) and is refused `GET P/R`
 *    again after the probe; the exact same unfiltered collection `GET P` lists `R` to the owner but not to the member
 *    (the member's row set a strict subset: filtered, never page-capped); and the probe, adding only `R` over that
 *    request plane, serves ONE row whose lossless canonical JSON equals the owner's full `GET P/R` record.
 * 2. HTML form-action page gate ({@link htmlFormAddressesProbe}): the owner page renders exactly one `<form>` whose
 *    resolved `(method, action)` is the probe's own request, on the page's narrow router and entity, the probe body
 *    carries every fixed-value control of that form, no member page renders such a form, and every other outranking
 *    principal's render of the page shares its structure (principal-invariant).
 * Also owns the dynamic premises' shared credential-key, leaf-value and foreign-minted-material helpers (moved
 * verbatim from `causal/rbac-dynamic-premise-eval.ts`).
 */
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
  htmlTokens,
  htmlWireValues,
  type HtmlToken,
} from '../../core/http/html-wire-codec.ts'
import { hasPublicAccessVeto, isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import { boundedCanonicalJson } from './bounded-json-walk.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import {
  credId,
  distinctPrincipal,
  getTx,
  indexTx,
  principalCredKey,
  sameCred,
  type TxEntry,
} from './rbac-wire-read-premise.ts'
import { requestTokens } from './rbac-wire-readback.ts'
import { selfIdNorm, type DynamicPremiseContext } from './rbac-wire-principal.ts'
import {
  collectCollectionItemPrimaryIds,
  type DynamicCheckResult,
  readOwnPrimaryId,
  samePathAndQuery,
} from './rbac-wire-premise-kit.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from './request-credentials.ts'
import { basePath, mayShareAddress, queryValues } from './resource-identity.ts'
import { responseLeaves } from './response-leaves.ts'
import { decodeResponse } from './response-skeleton.ts'
import { sameQueryReading } from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
import { foldStatus } from './typed-outcome.ts'
import { decodeWireText, wireTextIdentity } from './wire-text-identity.ts'

export interface VisibilityItemCollectionPremise {
  readonly kind: 'visibility_item_collection_parity'
  readonly hostVerified: boolean
  readonly operationKey: string
  readonly opId?: string
  readonly requiredRole: string
  /** C49 Move 1: broker/vault-attested custody header names of the witness principals. */
  readonly attestedAuthHeaders?: readonly string[]
  /** An outranking owner's substantive 2xx on `GET P/R`, before every member exchange that may address `P/R`. */
  readonly ownerItemId: string
  /** The probe principal's wire `404` / `403` on that exact request, strictly before the probe. */
  readonly memberDeniedItemId: string
  /** The probe principal's 2xx on `GET P/R_own` (another record of the same handler), inside the denial sandwich. */
  readonly specificityControlId: string
  /** The probe principal's wire `404` / `403` on `GET P/R` again, strictly after the probe. */
  readonly reDeniedItemId: string
  /** The owner's substantive 2xx on `GET P/R` again, strictly after the re-denial (closing bracket). */
  readonly ownerAfterItemId: string
  /** An outranking owner's unfiltered `GET P` listing `R`. */
  readonly ownerCollectionId: string
  /** The probe principal's exact same unfiltered `GET P`, not carrying `R`. */
  readonly memberCollectionId: string
  /** `R`, the record the item read refuses and the probe serves. */
  readonly entityId: string
  /** Only a read denial (rank 0) licenses a read probe. */
  readonly sibEffectRank: 0
}

type Ctx = DynamicPremiseContext & { readonly v: FactCustodyView }
const OK: DynamicCheckResult = Object.freeze({ ok: true })
const fail = (code: string, reason: string): DynamicCheckResult => ({ ok: false, code, reason })
const isOk2xx = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const hasRedirHdr = (f: FactExchange): boolean =>
  ['location', 'x-nextjs-redirect', 'x-action-redirect'].some(h =>
    Boolean((f.responseHeaders[h] ?? '').trim()),
  )
const servedOk = (f: FactExchange): boolean =>
  isOk2xx(f) && isSubstantiveSuccess(f) && !hasRedirHdr(f) && !f.isMasked
const sameOrigin = (a: FactExchange, b: FactExchange): boolean =>
  bindEvidence([{ dimension: 'origin', claim: b.origin, citation: a.origin }]).bound
const headerOf = (f: FactExchange, name: string): string => {
  for (const [k, val] of Object.entries(f.requestHeaders))
    if (k.trim().toLowerCase() === name) return val.trim().toLowerCase()
  return ''
}

/** Credential id of a fact: its transcript copy's `credId`, else its principal credential key (custody first). */
export function txCredKey(ctx: DynamicPremiseContext): (f: FactExchange) => string {
  const txCred = new Map<string, string>()
  for (const ex of ctx.transcript) {
    const f = ctx.graph.exchangesById.get(oracleFactId(ex))
    if (f) txCred.set(f.exchangeId, credId(ex, f))
  }
  return f => txCred.get(f.exchangeId) ?? principalCredKey(f)
}
/** Folded response leaf values (`null` past the registered walk budget: unproven, callers fail closed). */
export function leafValues(f: FactExchange, v: FactCustodyView): ReadonlySet<string> | null {
  const body = v.responseText(f)
  if (body === null) return null
  const l = responseLeaves({ body, json: f.responseJson }, 'folded')
  return l.kind === 'truncated' ? null : new Set(l.kind === 'undecodable' ? [] : l.leaves.values())
}
/**
 * R3-05 review (C10V16-P0-2A, zero wordlist): the paired-400 request carries material minted to another principal that
 * the member never observed: a query / body / non-credential header value found in a non-anonymous foreign credential
 * value, or in a foreign-credential response not provably after the 400 and not echoing that value from its own
 * request, but in no member credential value and no earlier member ok-2xx response. Such a request (an owner-only
 * object reference, an owner-session anti-forgery token) refuses the member whatever its role. An unreadable request or
 * response walk counts as foreign.
 */
export function carriesForeignMintedMaterial(mem: FactExchange, ctx: Ctx, memKey: string): boolean {
  const path = (mem.pathAndQuery.split('#')[0] ?? '').split('?')[0] ?? '',
    req = requestTokens(mem)
  if (!req) return true
  const pathToks = new Set(path.split('/').map(s => selfIdNorm(s)))
  const isAuth = new Set(credentialHeaderEntries(mem).map(([h]) => h))
  const mat = new Set(
    [...req, ...Object.entries(mem.requestHeaders).flatMap(([h, v]) => (isAuth.has(h) ? [] : [v]))]
      .map(t => selfIdNorm(t))
      .filter(t => t && !pathToks.has(t)),
  )
  if (mat.size === 0) return false
  const ck = txCredKey(ctx),
    seen = new Set<string>()
  for (const f of ctx.graph.exchanges) {
    if (f.isAnonymous) continue
    const mine = ck(f) === memKey
    // A credential value is bound to its principal whenever it is sent (a double-submit anti-forgery cookie).
    for (const [, v] of credentialHeaderEntries(f))
      for (const c of v
        .split(';')
        .flatMap(kv => kv.split('='))
        .map(selfIdNorm))
        if (mat.has(c)) seen.add(mine ? c : `\u0000${c}`)
    if (ctx.v.before(mem, f)) continue
    const vals = leafValues(f, ctx.v)
    if (mine) {
      if (vals && isOk2xx(f) && ctx.v.before(f, mem)) for (const t of vals) seen.add(t)
      continue
    }
    const echo = requestTokens(f)
    for (const t of mat) if (!echo?.has(t) && (!vals || vals.has(t))) seen.add(`\u0000${t}`)
  }
  return [...mat].some(t => seen.has(`\u0000${t}`) && !seen.has(t))
}

/** Decoded, lower-cased non-empty REST path segments; `null` on a dot / matrix / backslash segment or a bad escape. */
function segsOf(pathAndQuery: string): string[] | null {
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
const sameSegs = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
/** Decoded query pairs; `null` when a key repeats, the query does not decode, or it carries a second delimiter. */
function queryPairs(pq: string): Map<string, string> | null {
  const vals = queryValues(pq)
  if (!vals) return null
  const out = new Map<string, string>()
  for (const [k, vs] of vals) {
    if (vs.length !== 1) return null
    out.set(k, vs[0]!)
  }
  return out
}
/** A REST `GET` read on `f`'s exact item address `P/R` or any other path spelling of it (veto polarity). */
function mayAddressItem(f: FactExchange, item: FactExchange, itemSegs: readonly string[]): boolean {
  if (f.transport !== 'rest' || !sameOrigin(f, item)) return false
  const s = segsOf(f.pathAndQuery)
  return s === null || sameSegs(s, itemSegs)
}
/** `a` repeats `w`'s exact request: same operation, origin, path, query, non-credential header plane and empty body. */
function exactRead(a: FactExchange, w: FactExchange): boolean {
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
function losslessJson(f: FactExchange, v: FactCustodyView): unknown {
  const text = v.responseText(f)
  if (text === null) return undefined
  const json = decodeWireText(text)
  return json !== undefined && wireTextIdentity(text, json).kind === 'bound' ? json : undefined
}
const isRecord = (n: unknown): n is Record<string, unknown> =>
  !!n && typeof n === 'object' && !Array.isArray(n)
/** Every collection row (`[{id}]`, `[{node:{id}}]`, depth <= 3) whose own primary id is `id`. */
function rowsWithId(node: unknown, id: string, out: Record<string, unknown>[] = [], d = 0) {
  if (d > 3 || !node || typeof node !== 'object') return out
  if (Array.isArray(node)) {
    for (const el of node) {
      if (!isRecord(el)) continue
      const own = readOwnPrimaryId(el)
      if (own === id) out.push(el)
      else if (own === null && isRecord(el.node) && readOwnPrimaryId(el.node) === id)
        out.push(el.node)
    }
    return out
  }
  for (const val of Object.values(node)) rowsWithId(val, id, out, d + 1)
  return out
}
const canonical = (n: unknown): string | null => {
  const c = boundedCanonicalJson(n)
  return c.kind === 'ok' ? c.value : null
}
const isDenied404or403 = (f: FactExchange): boolean => {
  const s = foldStatus(f.status)
  return (s.kind === 'not_found' && !s.gone) || s.kind === 'forbidden'
}

/**
 * CE-4 record-lifecycle closure: no possibly-committed mutation in the run names `R` (request token, path segment or
 * object id) except ONE establishing create strictly before `ownerItem` that does not itself address `R` (a server
 * mint). An undecodable mutation request may name `R` (fail closed). A soft delete / sync tombstone never confirms.
 */
function lifecycleClosed(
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

/**
 * CE-1: the member's wire `404` / `403` on `GET P/R` is a principal-relative refusal of an EXISTING record: an outranking
 * owner (distinct credential) is served the identical request substantively strictly before EVERY member exchange that
 * may address `P/R` (first-touch existence, never a negative-cached pre-create 404) and again strictly after it, no
 * possibly-committed mutation lies in `[ownerBefore, ownerAfter]`, the record's lifecycle is closed (CE-4), no member
 * 2xx anywhere may address `P/R`, and the refused request carries no unshared foreign-minted material.
 */
export function isPairedRole404(
  ownerBefore: FactExchange,
  mem: FactExchange,
  ownerAfter: FactExchange,
  exchanges: readonly FactExchange[],
  view: FactCustodyView,
  interveningMutations: readonly { readonly exchangeId: string }[],
  memCredKey: string,
  credKeyOf: (f: FactExchange) => string,
  foreignMinted: (f: FactExchange) => boolean,
): boolean {
  const itemSegs = segsOf(mem.pathAndQuery)
  const rid = itemSegs?.at(-1)
  if (!itemSegs || !rid || itemSegs.length < 2 || !memCredKey) return false
  if (!isDenied404or403(mem) || mem.isMasked || hasRedirHdr(mem) || mem.hasTypedDenialError)
    return false
  if (view.responseText(mem) === null) return false
  for (const o of [ownerBefore, ownerAfter]) {
    const k = credKeyOf(o)
    if (!k || k === memCredKey || !exactRead(o, mem) || !servedOk(o)) return false
    if (view.responseText(o) === null) return false
  }
  if (credKeyOf(ownerBefore) !== credKeyOf(ownerAfter)) return false
  if (!view.before(ownerBefore, mem) || !view.before(mem, ownerAfter)) return false
  for (const f of exchanges) {
    if (credKeyOf(f) !== memCredKey || !mayAddressItem(f, mem, itemSegs)) continue
    if (f.exchangeId !== mem.exchangeId && !view.before(ownerBefore, f)) return false
    if (isHttp2xx(f.status)) return false
  }
  const byId = new Map(exchanges.map(f => [f.exchangeId, f]))
  for (const m of interveningMutations) {
    const mf = byId.get(m.exchangeId)
    if (!mf || view.mayLieIn(mf, ownerBefore, ownerAfter, [])) return false
  }
  if (!lifecycleClosed(rid, ownerBefore, exchanges, view, interveningMutations)) return false
  return !foreignMinted(mem)
}

/** {@link isPairedRole404} bound to one premise context (the evaluator supplies its credential and custody planes). */
export type PairedRole404 = (
  ownerBefore: FactExchange,
  mem: FactExchange,
  ownerAfter: FactExchange,
) => boolean

/** The probe principal's own exchange (same tenant, canonical actor and keyed credential; never anonymous). */
const memberSide = (e: TxEntry, ctx: Ctx): boolean =>
  !isAnonExchange(e.ex) &&
  e.fact.tenant === ctx.tenant &&
  e.fact.canonicalActor === ctx.pf.canonicalActor &&
  sameCred(e, ctx.probe, ctx.pf)
/** A same-tenant principal at or above the required role, distinct from the probe principal. */
const ownerSide = (e: TxEntry, ctx: Ctx): boolean =>
  !isAnonExchange(e.ex) &&
  e.fact.tenant === ctx.tenant &&
  ctx.atLeast(e.ex.actorRole) &&
  distinctPrincipal(e, ctx.probe, ctx.pf)

/**
 * Validate a `visibility_item_collection_parity` premise (module doc 1) against the kernel transcript; `pairedRole404` is
 * {@link isPairedRole404} over the evaluator's context. Every check reads sealed wire facts; a cut, unsealed or lossy
 * body fails closed. Calibration is never licensed: the record parity is
 * exact canonical JSON equality.
 */
export function validateVisibilityItemCollectionParity(
  p: VisibilityItemCollectionPremise,
  ctx: Ctx,
  pairedRole404: PairedRole404,
): DynamicCheckResult {
  const { pf, v } = ctx
  if (!pf.isReadOperation || pf.transport !== 'rest' || pf.method.toUpperCase() !== 'GET')
    return fail('visibility_read_probe_not_read', 'visibility parity requires a REST GET probe')
  if (p.sibEffectRank !== 0)
    return fail('non_monotonic_sibling_effect_rank', 'only a read denial (rank 0) licenses a read')
  const tx = indexTx(ctx.graph, ctx.transcript),
    pid = ctx.probe.exchangeId
  const ids = [
    p.ownerItemId,
    p.memberDeniedItemId,
    p.specificityControlId,
    p.reDeniedItemId,
    p.ownerAfterItemId,
    p.ownerCollectionId,
    p.memberCollectionId,
  ]
  const [own, mem, spec, re, ownAfter, ownCol, memCol] = ids.map(id => getTx(tx, id, pid))
  if (
    !own ||
    !mem ||
    !spec ||
    !re ||
    !ownAfter ||
    !ownCol ||
    !memCol ||
    new Set([own, mem, spec, re, ownAfter, ownCol, memCol].map(e => e.fact.exchangeId)).size !== 7
  )
    return fail('visibility_existence_unproven', 'seven distinct visibility witnesses required')
  const rid = normStr(p.entityId)
  const itemSegs = segsOf(mem.fact.pathAndQuery),
    probeSegs = segsOf(pf.pathAndQuery),
    memQ = queryPairs(mem.fact.pathAndQuery)
  if (
    !itemSegs ||
    !probeSegs ||
    !rid ||
    itemSegs.length < 2 ||
    itemSegs.at(-1) !== rid ||
    !sameSegs(probeSegs, itemSegs.slice(0, -1)) ||
    memQ === null ||
    memQ.size !== 0 ||
    mem.fact.transport !== 'rest' ||
    !mem.fact.isReadOperation ||
    mem.fact.method.toUpperCase() !== 'GET' ||
    !sameOrigin(mem.fact, pf)
  )
    return fail('visibility_read_not_parent_collection', 'probe must read the parent collection P')
  if (!memberSide(mem, ctx) || !memberSide(re, ctx) || !memberSide(spec, ctx))
    return fail(
      'visibility_existence_unproven',
      'item denials and control must be the probe principal',
    )
  if (
    !ownerSide(own, ctx) ||
    !ownerSide(ownAfter, ctx) ||
    !sameCred(own, ownAfter.ex, ownAfter.fact)
  )
    return fail(
      'visibility_existence_unproven',
      'one outranking owner must bracket the item denial',
    )
  if (!lifecycleClosed(rid, own.fact, ctx.graph.exchanges, v, ctx.graph.interveningMutations))
    return fail('visibility_entity_mutated', 'a write other than its one create names R')
  if (!pairedRole404(own.fact, mem.fact, ownAfter.fact))
    return fail(
      'visibility_existence_unproven',
      'item 404 not bracketed by first-touch owner reads',
    )
  // Causal order: the probe follows the member's first item refusal inside the owner bracket, never a read served while
  // R was still visible to the member (a later write not naming R may have revoked that visibility).
  if (!v.before(mem.fact, pf))
    return fail('visibility_existence_unproven', 'probe must follow the member item refusal')
  const specSegs = segsOf(spec.fact.pathAndQuery)
  if (
    !specSegs ||
    !sameSegs(specSegs.slice(0, -1), probeSegs) ||
    specSegs.length !== itemSegs.length ||
    specSegs.at(-1) === rid ||
    spec.fact.transport !== 'rest' ||
    !spec.fact.isReadOperation ||
    spec.fact.method.toUpperCase() !== 'GET' ||
    !sameOrigin(spec.fact, mem.fact) ||
    queryPairs(spec.fact.pathAndQuery)?.size !== 0 ||
    !nonCredHeadersMatch(spec.fact, mem.fact) ||
    !servedOk(spec.fact) ||
    !v.before(mem.fact, spec.fact) ||
    !v.before(spec.fact, re.fact)
  )
    return fail('visibility_no_specificity_control', 'member 2xx on P/R_own inside the sandwich')
  if (
    !exactRead(re.fact, mem.fact) ||
    !isDenied404or403(re.fact) ||
    re.fact.isMasked ||
    hasRedirHdr(re.fact) ||
    !v.before(pf, re.fact) ||
    !v.before(re.fact, ownAfter.fact)
  )
    return fail('visibility_no_post_probe_denial', 'member item denial must repeat after the probe')
  // CE-2 request-plane closure: one unambiguous query reading adding only `R` over the unfiltered collection request.
  const pq = queryPairs(pf.pathAndQuery),
    colQ = queryPairs(memCol.fact.pathAndQuery)
  const added = pq && colQ ? [...pq].filter(([k, val]) => colQ.get(k) !== val) : null
  const closed =
    !!added &&
    colQ?.size === 0 &&
    added.length > 0 &&
    added.every(([, val]) => normStr(val) === rid) &&
    basePath(pf.pathAndQuery) === basePath(memCol.fact.pathAndQuery) &&
    bindEvidence([{ dimension: 'requestPlane', claim: memCol.fact, citation: pf }]).bound &&
    v.requestPayload(pf).kind === 'none'
  if (!closed)
    return fail(
      'visibility_framing_extension_unbound',
      'probe may add only R over unfiltered GET P',
    )
  // CE-3 collection self-differential.
  const inWindow = (f: FactExchange): boolean => v.before(own.fact, f) && v.before(f, ownAfter.fact)
  const ownJson = losslessJson(ownCol.fact, v),
    memJson = losslessJson(memCol.fact, v),
    memText = v.responseText(memCol.fact)
  const ownPks = collectCollectionItemPrimaryIds(ownJson),
    memPks = collectCollectionItemPrimaryIds(memJson)
  if (
    !ownerSide(ownCol, ctx) ||
    !memberSide(memCol, ctx) ||
    !exactRead(ownCol.fact, memCol.fact) ||
    !exactRead(memCol.fact, ownCol.fact) ||
    !servedOk(ownCol.fact) ||
    !isOk2xx(memCol.fact) ||
    hasRedirHdr(memCol.fact) ||
    ownJson === undefined ||
    memJson === undefined ||
    memText === null ||
    !inWindow(ownCol.fact) ||
    !inWindow(memCol.fact) ||
    !ownPks.has(rid) ||
    memText.toLowerCase().includes(rid) ||
    memPks.size >= ownPks.size ||
    [...memPks].some(k => !ownPks.has(k))
  )
    return fail('visibility_collection_not_filtered', 'GET P must list R to the owner only')
  // Lossless full-record parity: the probe's one R row IS the owner's whole item record.
  const ownItem = losslessJson(own.fact, v),
    probeJson = losslessJson(pf, v)
  const rows = probeJson === undefined ? [] : rowsWithId(probeJson, rid)
  const want = isRecord(ownItem) && readOwnPrimaryId(ownItem) === rid ? canonical(ownItem) : null
  if (want === null || rows.length !== 1 || !isOk2xx(pf) || canonical(rows[0]) !== want)
    return fail('visibility_read_record_mismatch', 'probe row must equal the owner R record')
  // Anonymous veto: a public sighting of R or of the collection operation is no role boundary.
  const anonCarries = ctx.graph.exchanges.some(f => {
    if (!f.isAnonymous || !isHttp2xx(f.status) || !sameOrigin(f, pf)) return false
    const s = segsOf(f.pathAndQuery)
    if (s !== null && !sameSegs(s, probeSegs) && !sameSegs(s, itemSegs)) return false
    const text = v.responseText(f)
    return text === null || text.toLowerCase().includes(rid)
  })
  const pub = hasPublicAccessVeto(ctx.graph, {
    probeExchangeId: pf.exchangeId,
    targetObjectId: rid,
  })
  if (anonCarries || !pub.ok)
    return fail('visibility_public_operation_veto', 'an anonymous caller is served R')
  return OK
}

/**
 * BH86: a server page gate is a path-addressed page (a REST read) whose exact path and query the probe itself targets
 * (a form or Next action posted to that page), in the probe's origin. On a multiplexed endpoint (GraphQL, JSON-RPC,
 * tRPC, Socket.IO, WebSocket) the path names no page, so a denial there never gates another operation.
 */
export const pageAddressesProbe = (page: FactExchange, pf: FactExchange): boolean =>
  page.transport === 'rest' &&
  (pf.transport === 'rest' || pf.transport === 'next-action') &&
  samePathAndQuery(page, pf) &&
  sameQueryReading(page.pathAndQuery, pf.pathAndQuery) &&
  bindEvidence([{ dimension: 'origin', claim: pf.origin, citation: page.origin }]).bound

/** A form's fixed-value `(name, value)` entries: hidden, checked, selected and named submit values (`null`: inexact). */
function fixedEntries(contents: readonly HtmlToken[]): [string, string][] | null {
  const out: [string, string][] = []
  const attr = (t: HtmlToken, n: string): string | undefined => {
    const raw = htmlAttributeOf(t, n)
    return raw === undefined ? undefined : decodeHtmlWireCharRefs(raw)
  }
  let select: string | null = null
  for (const t of contents) {
    if (t.name === 'option' || t.name === 'optgroup') {
      if (select !== null && t.name === 'option' && htmlAttributeOf(t, 'selected') !== undefined) {
        const val = attr(t, 'value')
        if (val === undefined) return null
        out.push([select, val])
      }
      continue
    }
    select = null
    const name = attr(t, 'name')
    if (t.name === 'select') {
      select = name || null
      continue
    }
    if (!name) continue
    const type = (attr(t, 'type') ?? (t.name === 'button' ? 'submit' : 'text')).trim().toLowerCase()
    const val = attr(t, 'value')
    if (t.name === 'input' && type === 'hidden') out.push([name, val ?? ''])
    else if (t.name === 'input' && (type === 'checkbox' || type === 'radio')) {
      if (htmlAttributeOf(t, 'checked') !== undefined) out.push([name, val ?? 'on'])
    } else if (
      (t.name === 'button' || t.name === 'input') &&
      type === 'submit' &&
      val !== undefined
    )
      out.push([name, val])
  }
  return out
}

type Target = Pick<FactExchange, 'origin' | 'pathAndQuery'>
const trimmedBase = (pq: string): string => {
  const b = basePath(pq)
  let end = b.length
  while (end > 0 && b[end - 1] === '/') end -= 1
  return b.slice(0, end) || '/'
}
/** `a` and `b` name one request target: origin, base path (trailing slash folded) and one unambiguous query reading. */
const sameTarget = (a: Target, b: Target): boolean =>
  bindEvidence([{ dimension: 'origin', claim: b.origin, citation: a.origin }]).bound &&
  trimmedBase(a.pathAndQuery) === trimmedBase(b.pathAndQuery) &&
  queryValues(a.pathAndQuery) !== null &&
  queryValues(b.pathAndQuery) !== null &&
  sameQueryReading(a.pathAndQuery, b.pathAndQuery)
const contentTypeOf = (f: FactExchange): string => {
  for (const [k, val] of Object.entries(f.responseHeaders))
    if (k.trim().toLowerCase() === 'content-type') return val.trim().toLowerCase()
  return ''
}

/** One `<form>` resolving to a target, with its fixed entries. */
interface FormHit {
  readonly entries: readonly [string, string][] | null
}
type FormScan = { readonly kind: 'ambiguous' } | { readonly kind: 'read'; readonly hits: FormHit[] }
const AMBIGUOUS: FormScan = Object.freeze({ kind: 'ambiguous' })
/**
 * Every `<form>` of a whole HTML page whose WHATWG submission target (declared method, `action` resolved against the
 * page URL) is `(verb, origin + pathAndQuery)`. `ambiguous` (fail closed) on a cut tag, a `<base href>`, a
 * `formaction` / `formmethod` override, a `form`-attribute association, a nested `<form>`, a repeated attribute on any
 * tag, or an inexact / multi-line `method` / `action`.
 */
function scanForms(html: string, pageUrl: string, verb: string, target: Target): FormScan {
  const wire = htmlWireValues(html)
  if (wire.truncated) return AMBIGUOUS
  for (const val of wire.values) {
    const c = val.kind === 'markup' ? val.raw.charAt(1).toLowerCase() : ''
    if (c >= 'a' && c <= 'z') return AMBIGUOUS
  }
  const live = htmlTokens(html).filter(t => !t.inTemplate)
  const overrides = ['formaction', 'formmethod', 'form']
  if (
    live.some(
      t =>
        (t.name === 'base' && htmlAttributeOf(t, 'href') !== undefined) ||
        (t.name !== 'form' && overrides.some(a => htmlAttributeOf(t, a) !== undefined)),
    )
  )
    return AMBIGUOUS
  const scopes = htmlFormScopes(html)
  if (live.filter(t => t.name === 'form').length !== scopes.length) return AMBIGUOUS
  const hits: FormHit[] = []
  for (const { form, contents } of scopes) {
    const rawM = htmlAttributeOf(form, 'method'),
      rawA = htmlAttributeOf(form, 'action') ?? ''
    const m = rawM === undefined ? 'get' : decodeHtmlWireCharRefs(rawM).trim().toLowerCase()
    const a = decodeHtmlWireCharRefs(rawA)
    if (m !== 'get' && m !== 'post') return AMBIGUOUS
    if (a.includes('\n') || a.includes('\r')) return AMBIGUOUS
    let url: URL
    try {
      url = new URL(a, pageUrl)
    } catch {
      return AMBIGUOUS
    }
    const resolved = { origin: url.origin, pathAndQuery: `${url.pathname}${url.search}` }
    if (m.toUpperCase() === verb.toUpperCase() && sameTarget(resolved, target))
      hits.push({ entries: fixedEntries(contents) })
  }
  return { kind: 'read', hits }
}
const pageUrlOf = (f: FactExchange): string | null => {
  try {
    return new URL(f.pathAndQuery, f.origin).href
  } catch {
    return null
  }
}
const hasAsciiDigit = (s: string): boolean => [...s].some(c => c >= '0' && c <= '9')
/**
 * CE-5 narrow router scope: the page's segments are an ordered subsequence of the probe's, its last segment is a
 * concrete entity id, and both carry exactly the same digit-bearing id segments in order (`/mod/1` -> `/mod/feed/1`).
 */
function sameRouterEntity(page: FactExchange, pf: FactExchange): boolean {
  const ps = segsOf(page.pathAndQuery),
    fs = segsOf(pf.pathAndQuery)
  if (!ps || !fs || ps.length === 0 || !hasAsciiDigit(ps.at(-1)!)) return false
  let i = 0
  for (const s of fs) if (i < ps.length && s === ps[i]) i++
  const idsOf = (xs: readonly string[]) => xs.filter(hasAsciiDigit)
  return i === ps.length && sameSegs(idsOf(ps), idsOf(fs))
}
/** The probe's sealed `application/x-www-form-urlencoded` body as unique pairs (`null`: other, repeated, unreadable). */
function formBodyPairs(pf: FactExchange, v: FactCustodyView): ReadonlyMap<string, string> | null {
  const body = v.requestPayload(pf)
  if (
    body.kind !== 'wire' ||
    !headerOf(pf, 'content-type').startsWith('application/x-www-form-urlencoded')
  )
    return null
  const plane = parseDecodedFormUrlEncodedPlane(body.text)
  return plane.kind === 'unique' ? plane.values : null
}

/**
 * The owner page gates the probe: its exact request is the probe's (`pageAddressesProbe`), or (a non-read REST probe)
 * its whole sealed HTML renders exactly one `<form>` posting to the probe's exact request on the page's narrow router
 * and entity, the probe's unambiguous form body carries every fixed-value control of that form verbatim (CE-5), the
 * member page is the owner page's exact request, no member-served page (the denied one included) renders a form
 * posting there, and every other outranking principal's render of the page has the owner render's structure (CE-6).
 * Any ambiguous, cut or unsealed page fails closed.
 */
export function htmlFormAddressesProbe(
  ownerPage: FactExchange,
  memberPage: FactExchange,
  pf: FactExchange,
  view: FactCustodyView,
  memberHtmlPages: readonly FactExchange[],
  ownerPeers: readonly FactExchange[],
): boolean {
  if (pageAddressesProbe(ownerPage, pf)) return true
  if (pf.transport !== 'rest' || pf.isReadOperation || ownerPage.transport !== 'rest') return false
  const ownText = view.responseText(ownerPage),
    ownUrl = pageUrlOf(ownerPage)
  if (ownText === null || ownUrl === null || !sameRouterEntity(ownerPage, pf)) return false
  const sameRequest =
    samePathAndQuery(memberPage, ownerPage) &&
    sameQueryReading(memberPage.pathAndQuery, ownerPage.pathAndQuery) &&
    bindEvidence([operationRequirement(memberPage, ownerPage)]).bound
  if (!sameRequest) return false
  const scan = scanForms(ownText, ownUrl, pf.method, pf)
  const hit = scan.kind === 'read' && scan.hits.length === 1 ? scan.hits[0]!.entries : null
  const body = formBodyPairs(pf, view)
  if (!hit || !body || hit.some(([k, val]) => body.get(k) !== val)) return false
  for (const f of [memberPage, ...memberHtmlPages]) {
    if (f.exchangeId === pf.exchangeId || (f !== memberPage && !isHttp2xx(f.status))) continue
    const text = view.responseText(f),
      url = pageUrlOf(f)
    if (text === null || url === null) {
      if (f === memberPage || contentTypeOf(f).includes('html')) return false
      continue
    }
    const s = scanForms(text, url, pf.method, pf)
    if (s.kind === 'ambiguous' || s.hits.length > 0) return false
  }
  const ownShape = decodeResponse(ownText, undefined)?.structure
  if (ownShape === undefined) return false
  // Veto polarity: every other outranking render that MAY be this page (any reading of a repeated query key).
  for (const g of ownerPeers) {
    const same =
      g.exchangeId !== ownerPage.exchangeId &&
      g.isReadOperation &&
      isHttp2xx(g.status) &&
      sameOrigin(g, ownerPage) &&
      mayShareAddress(g.pathAndQuery, ownerPage.pathAndQuery)
    if (!same) continue
    const text = view.responseText(g)
    if (text === null || decodeResponse(text, undefined)?.structure !== ownShape) return false
  }
  return true
}

/**
 * Host pre-filter (the live Tier-1 resolver): a whole HTML page served at `pageUrl` renders exactly one unambiguous
 * `<form>` whose resolved `(method, action)` is `method targetUrl`. The kernel re-derives the full binding.
 */
export function htmlPageFormTargets(
  html: string,
  pageUrl: string,
  method: string,
  targetUrl: string,
): boolean {
  let t: URL
  try {
    t = new URL(targetUrl)
  } catch {
    return false
  }
  const scan = scanForms(html, pageUrl, method, {
    origin: t.origin,
    pathAndQuery: `${t.pathname}${t.search}`,
  })
  return scan.kind === 'read' && scan.hits.length === 1
}
