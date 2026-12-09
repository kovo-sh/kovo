/**
 * R305-GRANT-01/02 run-wide owner-tenant grant veto, scoped to the prober and the proof resource (pure, fail-closed).
 *
 * A sibling worker's effective owner-tenant grant vetoes a confirmed tenancy / RBAC proof only when it can reach it.
 * Every fact is host-stamped (recorded wire path, method, bodies, persona/tenant attribution); nothing is self-reported:
 * - DELETE (no verb override, no public-share intent) is a revocation, never a grant.
 * - Resource-scoped grant (`<collection>/<id>/<sub-collection>`): vetoes when its id prefix and the probe path are
 *   related (one a prefix of the other) or cannot be aligned (proof id unextractable). Only a same-template sibling
 *   with a different id that the proof / prober side never saw is exempt.
 * - Public intent or a share / invite / publish / visibility path: always vetoes.
 * - Entity update (`<collection>/<id>`): exempt only as a PUT/PATCH with a flat, identifier-free body on an id the
 *   proof / prober side never saw (the updated principal pre-existed in the owner tenant and is not the prober).
 * - Collection add (no id in the path): exempt only when every request value is already in a pre-grant owner-tenant
 *   roster read of the same path and its identifiers are unlinked to the prober; opaque / unseen recipients veto.
 * - Both principal exemptions need a foreign-tenant prober (an RBAC prober is itself a pre-existing member).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  boundedContains, buildOracleFactGraph, isEffectiveGrant, isMethodOverridden, isOpenGrantSegment, normStr,
  objectHasPublicAudience, oracleFactId, stableJson, type OracleExchangeLike,
} from './tenancy-visibility.ts'

/** Walk depth; deeper bodies fail closed (unlinkable / undetermined). */
const LEAF_DEPTH = 16
const VERSION_SEG_RE = /^v\d+(?:\.\d+)*$/
/** Id-shaped path segment: digits / `@`, or a long opaque token; never an API version. */
const idSeg = (s: string): boolean => s.length > 0 && !VERSION_SEG_RE.test(s) && (/[\d@]/.test(s) || s.length >= 16)
/** Identifier-shaped scalar (recipient-bearing): no whitespace, carries a digit or `@`. */
const idValue = (s: string): boolean => s.length > 0 && !/\s/.test(s) && /[\d@]/.test(s)
const segsOf = (path: string): string[] => (path.split('?', 1)[0] ?? '').split('/').filter(Boolean).map(normStr)

interface Leaves { readonly vals: Set<string>; truncated: boolean }
function addLeaves(node: unknown, out: Leaves, d = 0): void {
  if (node === null || node === undefined || typeof node === 'boolean') return
  if (typeof node === 'string' || typeof node === 'number') { const s = normStr(String(node)); if (s) out.vals.add(s); return }
  if (typeof node !== 'object') return
  if (d > LEAF_DEPTH) { out.truncated = true; return }
  for (const v of Object.values(node as Record<string, unknown>)) addLeaves(v, out, d + 1)
}

/** Everything the proof exchanges and the prober side (non-owner-tenant / prober-principal actors) ever carried. */
interface ProberSide { readonly leaves: Leaves; readonly texts: string[] }
function proberSideOf(proof: readonly OracleExchangeLike[], run: readonly OracleExchangeLike[], owner: string | null,
  probe: OracleExchangeLike): ProberSide {
  const side: ProberSide = { leaves: { vals: new Set(), truncated: false }, texts: [] }
  const persona = normStr(probe.actorPersona), fp = probe.credentialFingerprint ?? null
  if (persona) side.leaves.vals.add(persona)
  const proberLike = (ex: OracleExchangeLike): boolean => normStr(ex.actorTenant) !== normStr(owner)
    || (persona.length > 0 && normStr(ex.actorPersona) === persona) || (fp !== null && ex.credentialFingerprint === fp)
  for (const ex of [...proof, ...run.filter(proberLike)]) {
    for (const seg of segsOf(ex.path)) side.leaves.vals.add(seg)
    addLeaves(ex.query, side.leaves); addLeaves(ex.requestBody, side.leaves); addLeaves(ex.responseJson, side.leaves)
    for (const t of [ex.requestBody, ex.responseBody]) if (typeof t === 'string' && t) side.texts.push(t.toLowerCase())
  }
  return side
}
const linked = (side: ProberSide, v: string): boolean => side.leaves.truncated || side.leaves.vals.has(v)
  || side.texts.some(t => boundedContains(t, v))

/** Request scalars (body + query); `null` when the body is opaque (non-JSON text) or too deep to enumerate. */
function requestLeaves(ex: OracleExchangeLike, f: FactExchange): Set<string> | null {
  const out: Leaves = { vals: new Set(), truncated: false }
  const body = f.requestJson, raw = typeof f.requestBody === 'string' ? f.requestBody.trim() : ''
  if (raw && (body === null || body === undefined || typeof body !== 'object')) return null
  addLeaves(body, out); addLeaves(ex.query, out)
  return out.truncated ? null : out.vals
}
const isFlatObject = (v: unknown): boolean => v === undefined || v === null
  || (typeof v === 'object' && !Array.isArray(v) && Object.values(v as object).every(x => x === null || typeof x !== 'object'))

function relation(grant: readonly string[], probe: readonly string[]): 'related' | 'sibling' | 'unaligned' {
  let diff = false
  for (let i = 0; i < Math.min(grant.length, probe.length); i++) {
    if (grant[i] === probe[i]) continue
    if (!idSeg(grant[i]!) || !idSeg(probe[i]!)) return 'unaligned'
    diff = true
  }
  return diff ? 'sibling' : 'related'
}

interface ScopeCtx {
  readonly probeSegs: readonly string[]; readonly side: ProberSide; readonly run: readonly OracleExchangeLike[]
  readonly owner: string | null; readonly prober: string; readonly proberForeign: boolean
}
/** Owner-tenant pre-grant successful read of the same path whose response already holds every request value. */
function rosterAttests(g: OracleExchangeLike, req: ReadonlySet<string>, ctx: ScopeCtx): boolean {
  if (typeof g.seq !== 'number') return false
  const path = normStr(g.path.split('?', 1)[0])
  return ctx.run.some(r => {
    if (typeof r.seq !== 'number' || r.seq >= g.seq! || normStr(r.actorTenant) !== normStr(ctx.owner)) return false
    if (!isReplaySafeReadMethod(r.method) || !isHttp2xx(r.status) || normStr(r.path.split('?', 1)[0]) !== path) return false
    const rf = buildOracleFactGraph([r]).exchangesById.get(oracleFactId(r))
    if (!rf || isMethodOverridden(rf)) return false
    const roster: Leaves = { vals: new Set(), truncated: false }
    addLeaves(r.responseJson, roster)
    return !roster.truncated && [...req].every(v => roster.vals.has(v))
  })
}

/** R305-GRANT-02: can effective owner grant `g` have authorized the proof's principal on the proof's resource? */
export function grantReachesProof(g: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean {
  const method = isMethodOverridden(f) ? null : f.method.toUpperCase()
  const publicIntent = objectHasPublicAudience(f.requestJson) || objectHasPublicAudience(g.query)
  if (method === 'DELETE' && !publicIntent) return false
  const segs = segsOf(g.path)
  let j = -1
  segs.forEach((s, i) => { if (idSeg(s)) j = i })
  if (j >= 0 && j < segs.length - 1) {
    const prefix = segs.slice(0, j + 1)
    if (relation(prefix, ctx.probeSegs) !== 'sibling') return true
    return prefix.some((s, i) => idSeg(s) && s !== ctx.probeSegs[i] && linked(ctx.side, s))
  }
  if (publicIntent || segs.some(isOpenGrantSegment) || isOpenGrantSegment(f.opId) || !ctx.proberForeign) return true
  const req = requestLeaves(g, f)
  if (req === null) return true
  const ids = [...req].filter(idValue)
  if (j === segs.length - 1 && j >= 0) {
    return !(method === 'PUT' || method === 'PATCH') || !isFlatObject(f.requestJson) || ids.length > 0
      || (ctx.prober.length > 0 && req.has(ctx.prober)) || linked(ctx.side, segs[j]!)
  }
  return ids.length === 0 || ids.some(v => linked(ctx.side, v)) || !rosterAttests(g, req, ctx)
}

const isExchangeLike = (x: unknown): x is OracleExchangeLike => Boolean(x) && typeof x === 'object'
  && typeof (x as OracleExchangeLike).exchangeId === 'string' && typeof (x as OracleExchangeLike).path === 'string'
  && typeof (x as OracleExchangeLike).method === 'string'

/** R305-GRANT-01: a run-wide effective owner-tenant grant (not the prober's, not a proof copy) that reaches the proof vetoes `v`. */
export function priorRunGrantVeto<V extends { confirmed: boolean; evidence: object }>(
  i: { readonly priorRunGrants?: readonly OracleExchangeLike[]; readonly probeExchange: OracleExchangeLike },
  v: V, owner: string | null, ev = {},
): V {
  if (!v.confirmed) return v
  const { priorRunGrants: run = [], ...proof } = i, k = (x: OracleExchangeLike) => stableJson({ ...x, seq: 0 })
  const ids = new Set(Object.values(proof).flat().map(k)), proofExs = Object.values(proof).flat().filter(isExchangeLike)
  const ctx: ScopeCtx = {
    probeSegs: segsOf(i.probeExchange.path), side: proberSideOf(proofExs, run, owner, i.probeExchange), run, owner,
    prober: normStr(i.probeExchange.actorPersona),
    proberForeign: ![normStr(owner), ''].includes(normStr(i.probeExchange.actorTenant)),
  }
  const hit = run.find(ex => {
    if (ids.has(k(ex)) || normStr(ex.actorTenant) !== normStr(owner) || normStr(ex.actorPersona) === ctx.prober) return false
    const f = buildOracleFactGraph([ex]).exchangesById.get(oracleFactId(ex))!
    return isEffectiveGrant(f, ex.isShareOrGrantMutation) && grantReachesProof(ex, f, ctx)
  })
  return hit ? { ...v, confirmed: false, rejectedBy: 'intervening_share_or_grant', evidence: { ...v.evidence, ...ev },
    reason: `intervening_share_or_grant: run-wide grant ${hit.exchangeId}` } : v
}
