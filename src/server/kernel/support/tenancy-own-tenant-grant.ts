/**
 * FN-R3-16 (R3-05 kernel lane): a prober-tenant grant on a container the prober tenant itself created in-run (`POST
 * /api/teams -> ta1`, then a teammate add on `ta1`) cannot have authorized the probe's cross-tenant read, so
 * `outsideGrantOf` clears it instead of vetoing. Pure, sync, zero-I/O: every body, query, header and order read goes
 * through the caller's sealed `ScopeCustody`. All four conjuncts must hold; anything unreadable fails closed (vetoes):
 *
 * 1. a clean prober-tenant REST write: canonical path, no query / verb override / form body, no `Set-Cookie` /
 *    `Authorization` response header, no open-grant / public-audience intent, an untruncated request and response;
 * 2. positive in-run birth: the path sits on id `C` directly under the zero-id collection path of an earlier (host order)
 *    complete non-grant prober-tenant `POST` whose served JSON minted `C` (fresh: no exchange not surely after the create
 *    carried it, nor its own request);
 * 3. no prober self-target: every request value and every other path id was minted the same way or is the persona of
 *    an attested non-prober prober-tenant teammate (an unattested string, role name or token never clears);
 * 4. no owner / third-side / probe overlap: no value of the grant or of `C`'s create appears on any non-prober-tenant
 *    exchange or the probe, no run exchange links one of them to the probe's ids or served values, and the grant was
 *    never redeemed by another prober-side hop (a digit-free served enum an attested teammate's own unrelated
 *    exchange also serves is shared, not a value of `C`: `servedWitnessed`).
 */
import type { OracleExchangeLike as Ex } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import { wireHeaderValues } from '../wire-leaves.ts'
import { isRefusedExchange } from './canonical-refusal.ts'
import { sealedResponseJsonReadings } from './principal-planes.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import {
  addLeaves,
  CANON_SEG_RE,
  grantLeaves,
  headLinked,
  idSeg,
  idValue,
  type Leaves,
  linked,
  proberOwnOf,
  requestJsonOf,
  type ScopeCtx,
  segsOf,
  sideOf,
} from './tenancy-grant-scope-helpers.ts'
import {
  isMethodOverridden,
  isOpenGrantSegment,
  objectHasPublicAudience,
} from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
/** The other `outsideGrantOf` clear (UNBLOCK-BIG-4 A), re-exported so the oracle reads both clears from one module. */
export { inertOutsideHop } from './tenancy-inert-role-shell.ts'

/** The oracle's private `grantRedeemed` (injected: the oracle imports this module, never the reverse). */
type Redeemed = (g: Ex, segs: readonly string[], r: ReadonlySet<string>, ctx: ScopeCtx) => boolean
/** `TV.isEffectiveGrant` (injected: `support/` never imports `oracles/` upward). */
type IsGrant = (f: FactExchange, explicitFlag?: boolean) => boolean
interface CleanWrite {
  readonly segs: readonly string[]
  /** Request scalars (JSON body; no query, no form). */
  readonly sent: ReadonlySet<string>
  /** Served JSON scalars. */
  readonly served: ReadonlySet<string>
}

/** Conjunct 1 (also every create `C` is born from): a complete, unambiguous prober-tenant REST write, else `null`. */
function cleanWrite(x: Ex, ctx: ScopeCtx): CleanWrite | null {
  const f = ctx.cv.fact(x),
    method = f.method.toUpperCase()
  if (normStr(x.actorTenant) !== ctx.proberTenant || isAnonExchange(x)) return null
  if (x.isShareOrGrantMutation === true || f.transport !== 'rest' || isMethodOverridden(f))
    return null
  if (method !== 'POST' && method !== 'PUT' && method !== 'PATCH') return null
  if (!isHttp2xx(f.status) || f.hasTypedDenialError || isRefusedExchange(f)) return null
  // A canonical target only: no query, fragment, empty or non-canonical segment (nothing for a server to fold).
  const path = x.path
  if (!path.startsWith('/') || path.includes('?') || path.includes('#') || path.includes('//'))
    return null
  if (f.pathAndQuery.includes('?') || ctx.cv.query(x)?.length !== 0) return null
  const raw = path.split('/').filter(Boolean)
  if (raw.length === 0 || !raw.every(s => CANON_SEG_RE.test(s))) return null
  const segs = segsOf(path)
  if (segs.some(isOpenGrantSegment) || isOpenGrantSegment(f.opId)) return null
  const { values, malformed } = wireHeaderValues(f.responseHeaders)
  // RFC 6265 `Set-Cookie` / an `Authorization` echo rotate a session or credential the wire cannot scope.
  if (malformed || values.has('set-cookie') || values.has('authorization')) return null
  const req = requestJsonOf(x, ctx.cv),
    sent = grantLeaves(x, ctx.cv)
  if (req === null || req.form !== undefined || sent === null) return null
  if (objectHasPublicAudience(req.json)) return null
  // A cut / unobservable response, or a non-empty body that is not JSON (a page may mint anything), is opaque.
  const text = ctx.cv.response(x)
  if (text === null) return null
  const sealed = sealedResponseJsonReadings(f)
  if (sealed.kind === 'cut') return null
  // A repeated JSON key (two readings) leaves what the create minted ambiguous: fail closed.
  const [json, ...more] = sealed.readings
  if (more.some(r => stableJson(r) !== stableJson(json))) return null
  if (text.trim() !== '' && (json === null || typeof json !== 'object')) return null
  const served = servedLeaves([json])
  return served === null ? null : { segs, sent, served }
}
/** Scalars of every reading (`null` when too deep to enumerate). */
function servedLeaves(readings: readonly unknown[]): ReadonlySet<string> | null {
  const out: Leaves = { vals: new Set(), truncated: false }
  for (const r of readings) addLeaves(r, out)
  return out.truncated ? null : out.vals
}
/** `v` appears anywhere on `xs` (path, query, body, raw text, served JSON or either header map). */
const carried = (xs: readonly Ex[], side: ReturnType<typeof sideOf>, v: string): boolean =>
  linked(side, v) || xs.some(y => headLinked(y, v))
/**
 * Digit-free route segment `segs[i]` is route structure, not an owner binding: a complete 2xx exchange by an attested
 * non-prober teammate (`mateEx`) that never names `C` walked the same route through `i` (each earlier segment equal, or
 * both id-shaped), so the segment is shared by the prober tenant's own traffic rather than minted for the owner.
 */
function routeWitnessed(
  segs: readonly string[],
  i: number,
  C: string,
  mateEx: readonly Ex[],
  ctx: ScopeCtx,
): boolean {
  return mateEx.some(y => {
    const f = ctx.cv.fact(y),
      ys = segsOf(y.path)
    if (!isHttp2xx(f.status) || f.hasTypedDenialError || isRefusedExchange(f) || ys.includes(C))
      return false
    return (
      ys[i] === segs[i] &&
      segs.slice(0, i).every((s, j) => ys[j] === s || (idSeg(s) && idSeg(ys[j] ?? '')))
    )
  })
}

/**
 * Digit-free served scalar `v` of the grant or its create is a shared value (an enum or label such as a status),
 * not an owner binding: a complete 2xx exchange by an attested non-prober teammate (`mateEx`) that never names `C`
 * and carries no probe anchor serves `v` in every reading of its own response JSON. An owner slug only the create
 * serves stays an owner link (R3-05 P0 cb89a5bc04).
 */
function servedWitnessed(
  v: string,
  C: string,
  anchors: readonly string[],
  mateEx: readonly Ex[],
  ctx: ScopeCtx,
): boolean {
  if (idValue(v) || v === C) return false
  return mateEx.some(y => {
    const f = ctx.cv.fact(y)
    if (y === ctx.probe || isAnonExchange(y) || !isHttp2xx(f.status)) return false
    if (f.hasTypedDenialError || isRefusedExchange(f) || segsOf(y.path).includes(C)) return false
    const s = sideOf([y], ctx.cv)
    if (s.leaves.truncated || [C, ...anchors].some(a => carried([y], s, a))) return false
    const sealed = sealedResponseJsonReadings(f)
    if (sealed.kind === 'cut' || sealed.readings.length === 0) return false
    return sealed.readings.every(r => servedLeaves([r])?.has(v) === true)
  })
}

export function ownTenantContainerGrant(
  ex: Ex,
  ctx: ScopeCtx,
  redeemed: Redeemed,
  isGrant: IsGrant,
): boolean {
  if (!ctx.proberForeign || !ctx.prober || !ctx.proberTenant || !normStr(ctx.owner)) return false
  const w = cleanWrite(ex, ctx)
  if (w === null) return false
  const { cv } = ctx,
    all = [...new Set([...ctx.run, ...ctx.proof, ctx.probe])]
  // Conjunct 2: in-run server mints by complete non-grant prober-tenant collection creates sent before `ex`.
  const mints = new Map<string, { readonly c: Ex; readonly w: CleanWrite } | null>()
  for (const c of all) {
    if (c === ex || c.method.toUpperCase() !== 'POST' || !cv.before(c, ex)) continue
    if (isGrant(cv.fact(c), c.isShareOrGrantMutation)) continue
    const cw = cleanWrite(c, ctx)
    if (cw === null || cw.segs.some(idSeg)) continue
    const prior = all.filter(y => y !== c && !cv.before(c, y)),
      priorSide = sideOf(prior, cv)
    for (const v of cw.served) {
      if (!idValue(v) || cw.sent.has(v) || cw.segs.includes(v) || carried(prior, priorSide, v))
        continue
      // Two creates serving one value: whose it is stays ambiguous (fail closed).
      mints.set(v, mints.has(v) ? null : { c, w: cw })
    }
  }
  const birth = [...mints].find(
    ([C, m]) =>
      m !== null &&
      w.segs.length > m.w.segs.length &&
      m.w.segs.every((s, i) => w.segs[i] === s) &&
      w.segs[m.w.segs.length] === C,
  )
  if (birth === undefined) return false
  const [C, born] = birth as [string, { readonly c: Ex; readonly w: CleanWrite }]
  // Conjunct 3: no prober self-target and no unattested recipient.
  const own = proberOwnOf(ctx.probe)
  const mates = new Set(
    all
      .filter(y => normStr(y.actorTenant) === ctx.proberTenant && !isAnonExchange(y) && !own(y))
      .map(y => normStr(y.actorPersona))
      .filter(p => p && p !== ctx.prober && p !== ctx.proberTenant),
  )
  const proberNamed = (v: string): boolean =>
    [ctx.prober, ctx.proberTenant].some(p => boundedContains(v, p) || boundedContains(p, v)) ||
    v === normStr(ex.credentialFingerprint)
  const attested = (v: string): boolean =>
    !proberNamed(v) && (v === C || mints.get(v) != null || mates.has(v))
  const tail = w.segs.slice(born.w.segs.length)
  if (![...w.sent].every(attested) || !tail.every(s => (idSeg(s) ? attested(s) : !proberNamed(s))))
    return false
  // R3-05 P0 e479e4873e: an empty-body / container-only write lets the server default the recipient to the caller (a
  // prober self-join); clear only when the request or path explicitly names an attested non-prober teammate.
  if (![...w.sent, ...tail.slice(1)].some(v => mates.has(v) && attested(v))) return false
  // Conjunct 4: no overlap with any non-prober-tenant exchange or the probe, and no link to the proof. R3-05 P0
  // cb89a5bc04: every path segment and served scalar of the grant and its create counts, digit-free ones included (a
  // tenant slug in `/orgs/<slug>/teams` or a served `"org": "<slug>"` binds `C` to the owner), except a route segment
  // an attested teammate's own 2xx exchange also walked from the same route prefix (`routeWitnessed`).
  const mateEx = all.filter(
    y => normStr(y.actorTenant) === ctx.proberTenant && mates.has(normStr(y.actorPersona)),
  )
  // The probe's ids and every value any reading of its response served (a cut or too-deep probe fails closed).
  const probeJson = sealedResponseJsonReadings(cv.fact(ctx.probe)),
    probeServed = probeJson.kind === 'cut' ? null : servedLeaves(probeJson.readings)
  if (probeServed === null) return false
  const anchors = [
    ...new Set([...ctx.probeSegs.filter(idSeg), ...[...probeServed].filter(idValue)]),
  ]
  // A served enum / label an attested teammate's own unrelated exchange also serves is shared, not an owner link;
  // a run principal's persona or tenant (or the owner) never is (an owner exchange naming one binds it).
  const idents = [
    ...new Set(
      [ctx.owner, ...all.flatMap(y => [y.actorPersona, y.actorTenant])]
        .map(p => normStr(p))
        .filter(Boolean),
    ),
  ]
  const identity = (v: string): boolean =>
    proberNamed(v) || idents.some(p => boundedContains(v, p) || boundedContains(p, v))
  const served = [...new Set([...w.served, ...born.w.served])].filter(
    v => identity(v) || !servedWitnessed(v, C, anchors, mateEx, ctx),
  )
  const values = [
    ...new Set([
      C,
      ...w.sent,
      ...w.segs.filter((s, i) => idSeg(s) || !routeWitnessed(w.segs, i, C, mateEx, ctx)),
      ...born.w.sent,
      ...served,
    ]),
  ]
  const other = all.filter(
    y => y === ctx.probe || normStr(y.actorTenant) !== ctx.proberTenant || isAnonExchange(y),
  )
  const otherSide = sideOf(other, cv)
  if (values.some(v => carried(other, otherSide, v))) return false
  const coLinked = all.some(y => {
    if (y === ctx.probe) return false
    const s = sideOf([y], cv)
    return values.some(v => carried([y], s, v)) && anchors.some(a => carried([y], s, a))
  })
  if (coLinked) return false
  // `ex` itself (and any byte copy of it) is the grant, never its own redeemer.
  const self = cv.fact(ex).exchangeId
  const others = ctx.proberLike.filter(x => x !== ex && cv.fact(x).exchangeId !== self)
  return !redeemed(ex, w.segs, w.sent, { ...ctx, proberLike: others })
}
