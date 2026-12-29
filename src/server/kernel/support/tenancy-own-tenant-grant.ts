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
 * 3. no prober self-target: every request value and every other path id is `C` or the persona of an attested non-prober
 *    prober-tenant teammate (an unattested string, role name, token, flag or null never clears), the server confirms that
 *    teammate as the recipient and serves no unattested value, and the prober was not refused the probe before the grant;
 * 4. no owner / third-side / probe overlap: no value of the grant or of `C`'s create (path, body, served JSON, member
 *    names, headers, hosts) appears on any non-prober-tenant exchange or the probe, no run exchange links one of them to
 *    the probe's ids or served values, and the grant was never redeemed by another prober-side hop.
 */
import type { OracleExchangeLike as Ex } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { isTransportResponseHeaderKey } from '../fact-graph/transport-response-headers.ts'
import { isNonTransportRequestHeader } from '../../core/http/rfc-transport-headers.ts'
import { stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import { wireHeaderValues } from '../wire-leaves.ts'
import { isRefusedExchange } from './canonical-refusal.ts'
import { sealedResponseJsonReadings } from './principal-planes.ts'
import { boundedContains } from './bounded-contains.ts'
import {
  addLeaves,
  CANON_SEG_RE,
  grantLeaves,
  headLinked,
  idSeg,
  idValue,
  keysOf,
  type Leaves,
  linked,
  percentDecode,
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
  /** Member names of the request and served JSON. */
  readonly names: ReadonlySet<string>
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
  const served = servedLeaves([json]),
    names = keysOf([req.json, json], [])
  if (served === null || names === null) return null
  return { segs, sent, served, names: new Set(names.map(normStr)) }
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
/** Every leaf is a non-empty string or number: a flag, `null` or empty member may select the caller, and attests nothing. */
const scalarFieldsOnly = (node: unknown, root = true): boolean =>
  typeof node === 'object' && node !== null
    ? (root || Object.keys(node).length > 0) &&
      Object.values(node).every(v => scalarFieldsOnly(v, false))
    : typeof node === 'number' || (typeof node === 'string' && normStr(node) !== '') || root
/** `raw` percent-decoded until stable: a cookie library encodes a value its writer already encoded. */
function decodeFully(raw: string): string {
  let text = raw
  for (let next = percentDecode(text); next !== text; next = percentDecode(text)) text = next
  return text
}
/**
 * R3-05 review: `sideOf` that also reads application headers decoded. An encoded cookie (`ctx=%7B%22org%22…`) hides its
 * slug behind the bounded-match id characters of the escape, so two sides sending the same cookie never matched.
 */
function decodedSideOf(xs: readonly Ex[], ctx: ScopeCtx): ReturnType<typeof sideOf> {
  const side = sideOf(xs, ctx.cv)
  for (const y of xs) {
    const f = ctx.cv.fact(y)
    const heads = [
      ...[...wireHeaderValues(f.requestHeaders).values].filter(h =>
        isNonTransportRequestHeader(h[0]),
      ),
      ...[...wireHeaderValues(f.responseHeaders).values].filter(
        h => !isTransportResponseHeaderKey(h[0]),
      ),
    ]
    for (const raw of heads.flatMap(h => h[1])) {
      const text = decodeFully(raw)
      if (text !== raw) side.texts.push(normStr(text))
    }
  }
  return side
}
/** The authority a request selected: its `Host` header (RFC 9110 §7.2), else its origin's. */
const authorityOf = (f: FactExchange): string =>
  normStr(wireHeaderValues(f.requestHeaders).values.get('host')?.[0] ?? f.origin.split('//').at(-1))
/** The authority of a request's `Origin` header (RFC 6454 §7), `''` when it sent none. */
const callerAuthorityOf = (f: FactExchange): string =>
  normStr(wireHeaderValues(f.requestHeaders).values.get('origin')?.[0]?.split('//').at(-1))
/**
 * R3-05 review: a tenant subdomain is a header binding too, as the target host or as the `Origin` a shared API host reads.
 * A write naming an authority the owner side also uses, or one whose label the owner side carries, binds `C` to the
 * owner, unless every exchange naming an authority names that same one (a single-host deployment).
 */
function hostReachesOwner(
  x: Ex,
  all: readonly Ex[],
  other: readonly Ex[],
  otherSide: ReturnType<typeof sideOf>,
  ctx: ScopeCtx,
): boolean {
  return [authorityOf, callerAuthorityOf].some(read => {
    const of = (y: Ex): string => read(ctx.cv.fact(y)),
      host = of(x)
    if (host === '' || all.every(y => ['', host].includes(of(y)))) return false
    const labels = (host.split(':')[0] ?? '').split('.').filter(Boolean)
    return (
      other.some(y => of(y) === host) ||
      // A label every authority of the run shares (`app`, `test`) names no tenant.
      labels.some(
        l =>
          !all.every(y => of(y) === '' || boundedContains(of(y), l)) &&
          carried(other, otherSide, l),
      )
    )
  })
}
/** One application header value and the values it spells (`name=` labels, the own origin and JSON literals name nothing). */
function headerValueTokens(name: string, raw: string, origin: string): string[] {
  const decoded = decodeFully(raw),
    // @syntactic-regex: wire-grammar RFC 9110 §5.6.6 / RFC 3986 §3.4 — value delimiters
    delimiters = /[^\w@.=-]+/
  const spelled = (text: string): string[] =>
    text.split(delimiters).flatMap(p => {
      const [label = '', ...rest] = p.split('=')
      // Base64 padding (`<value>=`) labels nothing.
      return rest.some(Boolean) ? rest : [label]
    })
  // R3-05 review: a structured cookie value (`ctx={"org":"<slug>"}`, `ctx=<slug>|member`) spells values like any header.
  const pairs = name === 'cookie' ? decoded.split(';').map(c => c.slice(c.indexOf('=') + 1)) : []
  const values =
    name === 'cookie'
      ? [...pairs, ...pairs.flatMap(spelled)]
      : spelled(decoded.replaceAll(origin || ' ', ' '))
  return [decoded, ...values]
    .map(normStr)
    .filter(v => v !== '' && v !== 'true' && v !== 'false' && v !== 'null')
}
/**
 * R3-05 P0 14dbdd722d: an application header of the grant or its create (`X-Org: <slug>`, a tenant cookie, a `Location`
 * under the owner's slug) binds `C` to the owner like a path or body value does. `own` holds the write's path segments: a
 * URL-shaped value repeats them, and the path rule compares them. A response pair served identically on every
 * exchange of the owner, the prober tenant and an anonymous caller is a deployment constant: it binds only when the owner
 * side carries its value outside its response headers. An unrelated tenant's hop may lack the header (a proxy or a
 * bodiless answer), but one serving another value shows the header varies by caller.
 */
function headersReachOwner(
  x: Ex,
  own: readonly string[],
  all: readonly Ex[],
  other: readonly Ex[],
  otherSide: ReturnType<typeof sideOf>,
  ctx: ScopeCtx,
): boolean {
  const f = ctx.cv.fact(x),
    sent = wireHeaderValues(f.requestHeaders),
    got = wireHeaderValues(f.responseHeaders)
  if (sent.malformed || got.malformed) return true
  const served = all.map(y => ({
    unrelated:
      !isAnonExchange(y) &&
      ![ctx.proberTenant, normStr(ctx.owner), ''].includes(normStr(y.actorTenant)),
    heads: wireHeaderValues(ctx.cv.fact(y).responseHeaders),
  }))
  const constant = (name: string, raw: string): boolean =>
    all.some(isAnonExchange) &&
    served.every(({ unrelated, heads }) => {
      const got = heads.values.get(name)
      return (
        !heads.malformed && (got === undefined ? unrelated : stableJson(got) === stableJson([raw]))
      )
    })
  const tokens = (name: string, raw: string): string[] =>
    headerValueTokens(name, raw, f.origin).filter(v => !raw.includes('/') || !own.includes(v))
  const requestSide = other.map(y => ({ ...y, responseHeaders: {} }))
  return (
    [...sent.values].some(
      ([name, raws]) =>
        // `Authorization` is the persona's host-attested credential; `Sec-*` is set by the user agent (Fetch §2.2.2).
        isNonTransportRequestHeader(name) &&
        name !== 'authorization' &&
        !name.startsWith('sec-') &&
        raws.some(raw => tokens(name, raw).some(v => carried(other, otherSide, v))),
    ) ||
    [...got.values].some(
      ([name, raws]) =>
        !isTransportResponseHeaderKey(name) &&
        raws.some(raw => {
          const on = constant(name, raw) ? requestSide : other
          return tokens(name, raw).some(v => carried(on, otherSide, v))
        }),
    )
  )
}
/**
 * R3-05 P0 373eb07f73: `s` is a data value of the owner side (a body, query or application header names it), so a route
 * segment spelling it is an owner binding however many teammates walked the same route. Unreadable evidence is data.
 */
function servedAsData(
  s: string,
  other: readonly Ex[],
  otherSide: ReturnType<typeof sideOf>,
  ctx: ScopeCtx,
): boolean {
  if (otherSide.leaves.truncated || otherSide.texts.some(t => boundedContains(t, s))) return true
  return other.some(y => {
    const f = ctx.cv.fact(y),
      json = sealedResponseJsonReadings(f),
      leaves = json.kind === 'cut' ? null : servedLeaves(json.readings),
      sent = grantLeaves(y, ctx.cv)
    if (leaves === null || leaves.has(s) || sent?.has(s)) return true
    const [req, res] = [wireHeaderValues(f.requestHeaders), wireHeaderValues(f.responseHeaders)]
    const names = ([name, raws]: [string, string[]]): boolean =>
      raws.some(raw => headerValueTokens(name, raw, f.origin).includes(s))
    return (
      req.malformed ||
      res.malformed ||
      [...req.values].some(h => isNonTransportRequestHeader(h[0]) && names(h)) ||
      [...res.values].some(h => !isTransportResponseHeaderKey(h[0]) && names(h))
    )
  })
}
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
      priorSide = decodedSideOf(prior, ctx)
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
  // Another value a create minted never attests: a create also serves its caller's own id (`created_by`).
  const attested = (v: string): boolean => !proberNamed(v) && (v === C || mates.has(v))
  const tail = w.segs.slice(born.w.segs.length)
  if (![...w.sent].every(attested) || !tail.every(s => (idSeg(s) ? attested(s) : !proberNamed(s))))
    return false
  // R3-05 P0 e479e4873e: an empty-body / container-only write lets the server default the recipient to the caller (a
  // prober self-join); clear only when the request or path explicitly names an attested non-prober teammate.
  if (![...w.sent, ...tail.slice(1)].some(v => mates.has(v) && attested(v))) return false
  // R3-05 P0 9dda562ac4: a flag, `null` or empty member beside the teammate is an unattested request field.
  const json = requestJsonOf(ex, cv)?.json,
    keys = keysOf(json, [])
  if (!scalarFieldsOnly(json) || keys === null) return false
  if (keys.some(k => boundedContains(normStr(k), ctx.prober))) return false
  // R3-05 P0 9050c3129f: naming a teammate (an inviter) never proves who was seated. The response or the path must name
  // the teammate, and every served value must be `C`, a teammate or the prober tenant.
  if (![...w.served, ...tail.slice(1)].some(v => mates.has(v) && attested(v))) return false
  if (![...w.served].every(v => v === ctx.proberTenant || attested(v))) return false
  // R3-05 review: a served member name can hold the seat (`{"seats":{"<persona>":true}}`) that no served value shows.
  const answer = sealedResponseJsonReadings(cv.fact(ex)),
    seats = answer.kind === 'cut' ? null : keysOf(answer.readings[0], [])
  if (seats === null) return false
  if (seats.map(normStr).some(k => boundedContains(k, ctx.prober) || (idValue(k) && !attested(k))))
    return false
  // The prober was refused the probe's target and is served it only after this write: the write may be what entitled it.
  const refusedBefore = all.some(y => {
    if (y === ctx.probe || y === ex || !own(y) || cv.before(ex, y)) return false
    const f = cv.fact(y)
    return (
      (!isHttp2xx(f.status) || f.hasTypedDenialError || isRefusedExchange(f)) &&
      stableJson(segsOf(y.path)) === stableJson(ctx.probeSegs)
    )
  })
  if (refusedBefore) return false
  // Conjunct 4: no overlap with any non-prober-tenant exchange or the probe, and no link to the proof. R3-05 P0
  // cb89a5bc04: every path segment and served scalar of the grant and its create counts, digit-free ones included (a
  // tenant slug in `/orgs/<slug>/teams` or a served `"org": "<slug>"` binds `C` to the owner), except a route segment
  // an attested teammate's own 2xx exchange also walked from the same route prefix (`routeWitnessed`) and the owner side
  // never serves as data (`servedAsData`).
  const mateEx = all.filter(
    y => normStr(y.actorTenant) === ctx.proberTenant && mates.has(normStr(y.actorPersona)),
  )
  const other = all.filter(
    y => y === ctx.probe || normStr(y.actorTenant) !== ctx.proberTenant || isAnonExchange(y),
  )
  const otherSide = decodedSideOf(other, ctx)
  const values = [
    ...new Set([
      C,
      ...w.sent,
      ...w.segs.filter(
        (s, i) =>
          idSeg(s) ||
          !routeWitnessed(w.segs, i, C, mateEx, ctx) ||
          servedAsData(s, other, otherSide, ctx),
      ),
      ...w.served,
      ...born.w.sent,
      ...born.w.served,
    ]),
  ]
  if (values.some(v => carried(other, otherSide, v))) return false
  // R3-05 review: a member name (`{"access":{"<slug>":"write"}}`) binds like a value. Schema names recur as names on
  // every side, so only a name the owner side spells as a value or a path segment counts.
  if ([w, born.w].some(x => [...x.names].some(k => otherSide.leaves.vals.has(k)))) return false
  if ([ex, born.c].some(x => headersReachOwner(x, w.segs, all, other, otherSide, ctx))) return false
  if ([ex, born.c].some(x => hostReachesOwner(x, all, other, otherSide, ctx))) return false
  // The probe's ids and every value any reading of its response served (a cut or too-deep probe fails closed).
  const probeJson = sealedResponseJsonReadings(cv.fact(ctx.probe)),
    probeServed = probeJson.kind === 'cut' ? null : servedLeaves(probeJson.readings)
  if (probeServed === null) return false
  const anchors = [
    ...new Set([...ctx.probeSegs.filter(idSeg), ...[...probeServed].filter(idValue)]),
  ]
  const coLinked = all.some(y => {
    if (y === ctx.probe) return false
    const s = decodedSideOf([y], ctx)
    return values.some(v => carried([y], s, v)) && anchors.some(a => carried([y], s, a))
  })
  if (coLinked) return false
  // `ex` itself (and any byte copy of it) is the grant, never its own redeemer.
  const self = cv.fact(ex).exchangeId
  const others = ctx.proberLike.filter(x => x !== ex && cv.fact(x).exchangeId !== self)
  return !redeemed(ex, w.segs, w.sent, { ...ctx, proberLike: others })
}
