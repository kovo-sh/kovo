/**
 * UNBLOCK-BIG-4 A: the inert run-wide / pre-anchor grant hops `outsideGrantVetoes` clears, plus the unreferenced role-shell
 * create. Pure, sync, zero-I/O: every body, query and order read goes through the caller's sealed `ScopeCustody`.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { OracleExchangeLike as Ex } from '../fact-graph/oracle-fact-adapter.ts'
import { detectShareOrGrantSignals, hasShareOrGrantInput } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import * as SH from './tenancy-grant-scope-helpers.ts'
import { inertRunHop, proberIdSighting } from './tenancy-grant-seat-bounce.ts'
import * as TPR from './tenancy-third-party-reach.ts'
import * as VH from './tenancy-visibility-helpers.ts'
import { normStr } from './tenant-identity.ts'

type Ctx = SH.ScopeCtx
/** `grantRedeemed` of the prior-grant scope: did the prober side use grant `g`'s minted handles? */
type Redeemed = (g: Ex, segs: readonly string[], r: ReadonlySet<string>, ctx: Ctx) => boolean
const plainObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
/** A record-id key (`id`, `roleId`, `resource_ids`, `uuid`): an `id` token or a victim-id key. */
const idKey = (k: string): boolean => {
  const t = VH.splitKeyTokens(k)
  return t.some(x => x === 'id' || x === 'ids') || VH.VICTIM_ID_KEYS.has(t.join(''))
}
/** A share / audience / visibility / record-id key: never part of a bare role shell. */
const grantKey = (f: FactExchange, k: string): boolean =>
  k.length === 0 ||
  TPR.isGrantRouteWord(f, k) ||
  VH.keyHasPublicHead(k) ||
  idKey(k) ||
  VH.visibilityKeyPolarity(k, undefined) !== null
/** A plain non-empty name string: no public / wildcard / boolean-like / all-digits / mailbox spelling. */
const plainName = (v: unknown): v is string =>
  typeof v === 'string' &&
  normStr(v).length > 0 &&
  !VH.publicishScalar(v) &&
  !v.includes('*') &&
  ![VH.BOOLEAN_LIKE_TRUE, VH.BOOLEAN_LIKE_FALSE].some(b => b.has(normStr(v))) &&
  !SH.allDigits(v.trim()) &&
  !SH.mailbox(v.trim())
/** Record-id values of a created record (nested objects too, never arrays); `false` past the walk depth (fail closed). */
function mintedIds(n: unknown, out: Set<string>, d = 0): boolean {
  if (d > 4) return false
  for (const [k, v] of plainObj(n) ? Object.entries(n) : []) {
    if (plainObj(v) && !mintedIds(v, out, d + 1)) return false
    const s = typeof v === 'string' || typeof v === 'number' ? normStr(String(v)) : ''
    if (idKey(k) && s) out.add(s)
  }
  return true
}

/**
 * Collection-level `POST` `g` (fact `f`) creates an unreferenced role shell (`POST /api/v1/roles {"name":"auditor"} ->
 * 201 {"id": 12}`). ALL must hold: an `inertActor`; a plain REST `POST` with no query on the probe's mount prefix plus
 * exactly ONE whole share-path collection segment (no id, sub-resource, action or open grant segment); a complete
 * uniquely-keyed flat JSON object of plain name strings only (no share / audience / visibility / record-id key, no share
 * signal); an inert `2xx` with a complete unique JSON response minting >= 1 record id; no identity overlap or prober-id
 * sighting; NO other probe / proof / run exchange carrying a minted id or request value (`carriedElsewhere`); and an
 * unredeemed grant. A role nobody holds or names seats no one; anything else keeps the veto path.
 */
export function inertEmptyRoleCreate(g: Ex, f: FactExchange, ctx: Ctx, used: Redeemed): boolean {
  const segs = SH.segsOf(g.path),
    mount = segs.slice(0, -1),
    last = segs.at(-1) ?? ''
  const body = ctx.cv.request(g)
  if (
    !TPR.inertActor(g, ctx) ||
    f.transport !== 'rest' ||
    f.method.toUpperCase() !== 'POST' ||
    VH.isMethodOverridden(f) ||
    [g.path, f.pathAndQuery].some(p => p.includes('?')) ||
    ctx.cv.query(g)?.length !== 0 ||
    VH.ambiguousTarget(g.path) ||
    !g.path.startsWith('/') ||
    !TPR.canonSegments(g.path.slice(1).split('/')) ||
    SH.segsOf(f.pathAndQuery).join('/') !== segs.join('/') ||
    mount.length >= ctx.probeSegs.length ||
    !mount.every((s, i) => s === ctx.probeSegs[i] && !SH.idSeg(s) && !TPR.isGrantRouteWord(f, s)) ||
    !TPR.sharePathSegment(f, last) ||
    VH.safeReadGrantVerb(f, last) ||
    body.kind !== 'wire' ||
    SH.opaqueRequest(body) ||
    !TPR.inertSuccess(f) ||
    detectShareOrGrantSignals(f).some(s => s !== 'path_share_grant')
  )
    return false
  const req = parseWireJsonText(body.text)
  if (req.kind !== 'unique' || !plainObj(req.value)) return false
  const entries = Object.entries(req.value),
    sent = { pathAndQuery: f.pathAndQuery, requestJson: req.value, requestBody: body.text }
  if (entries.length === 0 || hasShareOrGrantInput(sent)) return false
  if (entries.some(([k, v]) => grantKey(f, k) || !plainName(v))) return false
  const json = TPR.completeUniqueJson(g, f, ctx.cv),
    res = json === null ? null : parseWireJsonText(json)
  if (json === null || res?.kind !== 'unique') return false
  if (TPR.identityOverlap(g, f, json, ctx, TPR.sharedVictimMount(g, ctx))) return false
  const values = entries.map(([, v]) => normStr(String(v))),
    minted = new Set<string>()
  if (!mintedIds(res.value, minted)) return false
  for (const v of values) minted.delete(v)
  const r = SH.grantLeaves(g, ctx.cv),
    needles = [...minted, ...values]
  if (minted.size === 0 || r === null) return false
  // The prober side drops `g` alone (a third-tenant `g` is prober-like: its own body must not sight itself).
  const exs = [...ctx.proof, ...ctx.proberLike].filter(y => y !== g),
    side = SH.sideOf(exs, ctx.cv, [ctx.prober]),
    sighted = proberIdSighting([ctx.proofSide, side], exs, ctx.cv),
    // Identity non-overlap: a value naming the reader's persona OR tenant seats the reader (never an inert shell).
    seatsReader = (v: string) =>
      [ctx.prober, ctx.proberTenant].some(p => p.length > 0 && boundedContains(v, p))
  if (needles.some(v => sighted(v) || seatsReader(v))) return false
  return !TPR.carriedElsewhere(g, needles, ctx) && !used(g, segs, r, ctx)
}

/** The one inert-hop exemption `outsideGrantVetoes` reads before the owner / third-tenant reach split. */
export const inertOutsideHop = (g: Ex, f: FactExchange, ctx: Ctx, redeemed: Redeemed): boolean =>
  inertRunHop(g, f, ctx) ||
  TPR.inertGrantObjectRead(g, f, ctx) ||
  TPR.ambientEmptyListing(g, f, ctx) ||
  inertEmptyRoleCreate(g, f, ctx, redeemed)
