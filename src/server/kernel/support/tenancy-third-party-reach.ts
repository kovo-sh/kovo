/**
 * EP-W1 M5 (`DECISION: EP-PROBE-ISO: a`): third-party reach of a run-wide effective grant, plus the stamped post-window
 * cutoff of the run-wide grant scan. Pure, sync, zero-I/O kernel support: every body, query and order read goes through
 * the caller's sealed `ScopeCustody`.
 *
 * A named third tenant's grant hop (neither the proof owner's nor the foreign prober's tenant) used to veto every proof
 * unless it provisioned a fresh seat. `thirdPartyReachOf` keeps that veto (`reaches`) for everything except a plain REST
 * read the whole run shows cannot have handed the prober anything (`unreaching_safe_read`): an exploratory
 * `GET /roles/<id>/permissions` by an unrelated tenant reads, it grants nothing.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { parseWireJsonText, spelledJsonReading } from '../../core/json/wire-json.ts'
import {
  assessEnvelopeCompleteness,
  decodeRawWireJson,
  frameResponseWireBody,
} from '../evidence-view/wire-completeness.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import { decodeMultipartEnvelope } from '../../protocol/multipart-envelope.ts'
import {
  detectShareOrGrantSignals,
  hasShareOrGrantInput,
  isHttp2xx,
} from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { wireHeaderValues } from '../wire-leaves.ts'
import { unrelatedThirdPersonas } from './tenancy-grant-provenance.ts'
import { boundedContains } from './bounded-contains.ts'
import {
  addLeaves,
  allDigits,
  CANON_SEG_RE,
  headerTokens,
  idValue,
  keysOf,
  type Leaves,
  linked,
  opaqueRequest,
  percentDecode,
  proberOwnOf,
  requestJsonOf,
  type ScopeCtx,
  segsOf,
  type ScopeCustody,
  type Side,
  sideOf,
} from './tenancy-grant-scope-helpers.ts'
import {
  ACTION_SEG_RE,
  ambiguousTarget,
  CAPABILITY_FLOOR_CHARS,
  isMethodOverridden,
  isOpenGrantSegment,
  OPEN_GRANT_SEG_RE,
  safeReadGrantVerb,
} from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr, PUBLIC_TENANTS } from './tenant-identity.ts'
import { stableCanonicalJson } from './json-leaves.ts'
import { freshSeat, proberIdSighting } from './tenancy-grant-seat-bounce.ts'
import {
  foldedTexts,
  identityHeaders,
  identityToken,
  jsonStrings,
  type JsonStrings,
  sentPlanes,
  shortItemId,
} from './tenancy-handover-planes.ts'
import { handsNoCredential, onForeignFork } from './tenancy-foreign-fork.ts'
import {
  capabilityTokens,
  capabilityTokensLenient,
  isWireCapabilityToken,
} from './wire-capability-tokens.ts'
import { isWireIdentityValue } from './wire-identity-floor.ts'

export type { HostUniverseStamp } from './tenancy-foreign-fork.ts'

/** Every raw path segment is canonical (letters, digits, `_`, `-`: no percent-encoding, matrix or dot segment). */
export const canonSegments = (raw: readonly string[]): boolean =>
  raw.every(s => CANON_SEG_RE.test(s))
/** Route token delimiters (`?` / `#` too, so the fact-graph path scan below never stops before the last token). */
const ROUTE_TOKEN_SPLIT_RE = /[/_.:?#-]+/ // @syntactic-regex: route token delimiters
/**
 * R305-GUARD-AUDIT-R3: share / grant route word of a mutation or candidate grant hop, never of a safe read's own object:
 * an open grant token, or a member / role / permission / access token of the fact-graph share path vocabulary
 * (`path_share_grant`, per route token; Residual Heuristic (Debt): `SHARE_PATH_SEGS`), never a second kernel wordlist.
 */
export const isGrantRouteWord = (f: FactExchange, raw: string): boolean => {
  // P56-3B: in a safe read a whole segment naming the hop's own attested actor or tenant is one name (`member_a`), never
  // split into route words. A write proves no segment a name: the handle may spell the app's membership resource
  // (`PATCH /project_member/7`), or the write may seat its own sender (`PUT /orders/1/member_a/status`), so it always splits.
  // So does a safe read whose route or query carries an action verb (`GET /project_member/add/9`), and a handle whose last
  // token is itself a grant route word: a collection noun, whose read may redeem a link (`GET /project_member/<token>`).
  const read =
      isReplaySafeReadMethod(f.method) &&
      f.isReadOperation &&
      !isMethodOverridden(f) &&
      !safeReadGrantVerb(f, f.pathAndQuery.split('?', 1)[0] ?? ''),
    own = read ? [normStr(f.canonicalActor), normStr(f.tenant)] : []
  // @syntactic-regex: lexer `ROUTE_TOKEN_SPLIT_RE` — route token delimiters
  const tokens = (s: string): string => s.split(ROUTE_TOKEN_SPLIT_RE).join('/')
  const isName = (s: string): boolean =>
    own.includes(normStr(s)) &&
    !sharePathSegment(f, tokens(s).split('/').filter(Boolean).at(-1) ?? '')
  const words = raw
    .split('/')
    .filter(Boolean)
    .map(s => (isName(s) ? s : tokens(s)))
  return OPEN_GRANT_SEG_RE.test(raw) || sharePathSegment(f, words.join('/'))
}

/** Any `/`-separated segment of `segments` is a whole share-path vocabulary segment (`path_share_grant`). */
export function sharePathSegment(f: FactExchange, segments: string): boolean {
  return detectShareOrGrantSignals({
    ...f,
    transport: 'rest',
    pathAndQuery: `/${segments}`,
    requestJson: undefined,
    requestBody: null,
    responseJson: undefined,
    args: {},
  }).includes('path_share_grant')
}

/** Why a third-tenant grant hop may have reached the proof's principal (the veto stays). */
export type ThirdPartyReachVia =
  | 'not_third_tenant'
  | 'declared_grant'
  | 'not_plain_rest_read'
  | 'query_or_body'
  | 'non_canonical_target'
  | 'grant_verb_route'
  | 'unproven_route_shape'
  | 'unattested_capability'
  | 'status_or_headers'
  | 'incomplete_wire'
  | 'hands_over_value'
  | 'identity_overlap'
  | 'related_tenant'

/** EP-W1 M5: the one classification of an effective grant hop recorded by a non-owner, non-prober principal. */
export type ThirdPartyReach =
  | { readonly kind: 'unreaching_safe_read' }
  | { readonly kind: 'fresh_seat' }
  | { readonly kind: 'reaches'; readonly via: ThirdPartyReachVia }

const reaches = (via: ThirdPartyReachVia): ThirdPartyReach => ({ kind: 'reaches', via })

/**
 * Positive grant-object read shape (fail closed on everything else): a mount prefix that is a proper leading prefix of
 * the probe's own route, then one or more WHOLE share-path collection segments (`/roles`, never a token of a fused
 * `roles-approve`; the `isGrantRouteWord` vocabulary, no second wordlist), each optionally followed by ONE whole decimal
 * item id (`/api` + `/roles/1/permissions`). Any other segment (an unlisted action verb such as `/approve`, a fused verb +
 * id item such as `/approve-42`, a fused or non-grant collection, an alpha / hex / UUID handle) leaves the read unproven,
 * so the veto stays.
 */
function grantObjectReadShape(f: FactExchange, path: string, probePath: string): boolean {
  const segs = segsOf(path),
    mount = segsOf(probePath)
  const first = segs.findIndex(s => sharePathSegment(f, s))
  if (first < 0 || first >= mount.length || segs.slice(0, first).some((s, i) => s !== mount[i]))
    return false
  // Walk `(collection item?)+`: an item is consumed only right after a collection segment, and only as a WHOLE decimal
  // id (`42`): a fused verb + id segment (`approve-42`, `42-approve`, `approve42`) is no item, so the veto stays.
  let i = first
  while (i < segs.length) {
    if (!sharePathSegment(f, segs[i] ?? '')) return false
    const next = segs[i + 1]
    i += next !== undefined && allDigits(next) ? 2 : 1
  }
  return true
}

/** Identity-shaped capability runs of `texts` (zero regexes; normalized). Lenient: one more run only ever ties or links. */
function identityRuns(texts: readonly string[]): Set<string> {
  const out = new Set<string>()
  for (const t of texts)
    for (const v of capabilityTokensLenient(t)) if (identityToken(normStr(v))) out.add(normStr(v))
  return out
}

/**
 * DJ6-S3: the prober is a named principal the third-tenant reach can be judged against: a foreign tenant's, or a named
 * persona of the owner's own tenant (a same-tenant peer). An anonymous / tenantless prober never is (fail closed).
 */
const namedProber = (ctx: ScopeCtx): boolean =>
  ctx.proberForeign ||
  (ctx.proberTenant.length > 0 &&
    ctx.proberTenant === normStr(ctx.owner) &&
    ctx.prober.length > 0 &&
    !isAnonExchange(ctx.probe))

/** The named third tenant `x` acts for: not anonymous / public, not the owner's or prober's tenant, not the prober. */
function thirdTenantOf(x: OracleExchangeLike, ctx: ScopeCtx): string | null {
  const t = normStr(x.actorTenant)
  const third =
    namedProber(ctx) &&
    t.length > 0 &&
    normStr(x.actorPersona).length > 0 &&
    !isAnonExchange(x) &&
    !PUBLIC_TENANTS.has(t) &&
    t !== normStr(ctx.owner) &&
    t !== ctx.proberTenant &&
    !proberOwnOf(ctx.probe)(x)
  return third ? t : null
}

/** The complete, uniquely-keyed raw-wire JSON response of `x` (`null`: cut, lossy, bodiless, duplicate keys, not JSON). */
export function completeUniqueJson(
  x: OracleExchangeLike,
  f: FactExchange,
  cv: ScopeCustody,
): string | null {
  const text = cv.response(x)
  if (text === null || f.status === null) return null
  const body = frameResponseWireBody(
    text,
    undefined,
    {
      method: f.method.toUpperCase(),
      status: f.status,
      target: f.pathAndQuery,
      requestHeaders: Object.entries(f.requestHeaders),
      responseHeaders: Object.entries(f.responseHeaders),
    },
    false,
  )
  if (assessEnvelopeCompleteness(body).kind !== 'complete' || !decodeRawWireJson(body).ok)
    return null
  return parseWireJsonText(text).kind === 'unique' ? text : null
}

/** A `2xx` integer status whose response sets no session, credential or redirect (`Location` / `Refresh`). */
export function inertSuccess(f: FactExchange): boolean {
  const s = f.status,
    res = wireHeaderValues(f.responseHeaders)
  return (
    typeof s === 'number' &&
    Number.isInteger(s) &&
    s >= 200 &&
    s <= 299 &&
    !res.malformed &&
    !res.values.has('location') &&
    !res.values.has('refresh') &&
    !res.values.has('authorization') &&
    !res.values.has('set-cookie')
  )
}

/**
 * Any identity value `x` carries (path, response JSON, non-transport headers on both planes) the proof or the prober
 * carried, or any proof / prober identity value inside `x`: short decimals included, a cut or malformed side links.
 */
export function identityOverlap(
  x: OracleExchangeLike,
  f: FactExchange,
  json: string,
  ctx: ScopeCtx,
  skip: ReadonlySet<string>,
): boolean {
  const own = proberOwnOf(ctx.probe)
  const mine = [ctx.probe, ...ctx.proof, ...ctx.run].filter(
    y => y !== x && (own(y) || normStr(y.actorTenant) === ctx.proberTenant),
  )
  const seeds = [ctx.prober, ctx.proberTenant, normStr(ctx.probe.credentialFingerprint)]
  const sides = [ctx.proofSide, sideOf(mine, ctx.cv, seeds)]
  const reqHeads = identityHeaders(f.requestHeaders, 'request'),
    resHeads = identityHeaders(f.responseHeaders, 'response')
  if (reqHeads === null || resHeads === null) return true
  const texts = [x.path, f.pathAndQuery, json, ...reqHeads, ...resHeads]
  const carried = identityRuns(texts)
  const xSide: Side = {
    leaves: { vals: carried, truncated: false },
    texts: texts.map(t => t.toLowerCase()),
  }
  return (
    [...carried].some(v => !skip.has(v) && sides.some(s => linked(s, v))) ||
    sides.some(s =>
      [...s.leaves.vals].some(v => !skip.has(v) && identityToken(v) && linked(xSide, v)),
    )
  )
}

/**
 * FIX-P0-PMR-2F22D80B2010 target provenance, never a redemption route wordlist: `g` addresses a capability-shaped target
 * segment (the shared issued-capability floor, `isWireCapabilityToken`: an opaque token or a long decimal code such as
 * `48291375`) that no complete response served to `g`'s own persona surely before `g` was sent (sealed host order)
 * carried. The value reached the reader out of band (an invite / access / magic link), so the read may redeem it. A cut,
 * unordered, unstamped, later or other-persona response never attests. A sub-floor id (`/roles/1`) is enumerable, no
 * capability, so it never decides here, whatever the collection word.
 */
function unattestedTargetCapability(g: OracleExchangeLike, ctx: ScopeCtx): boolean {
  const caps = g.path.split('/').filter(s => isWireCapabilityToken(s, CAPABILITY_FLOOR_CHARS))
  if (caps.length === 0) return false
  const persona = normStr(g.actorPersona),
    tenant = normStr(g.actorTenant)
  const attested = new Set<string>()
  for (const y of new Set([...ctx.proof, ...ctx.run])) {
    if (y === g || normStr(y.actorPersona) !== persona || normStr(y.actorTenant) !== tenant)
      continue
    if (!ctx.cv.before(y, g)) continue
    const text = ctx.cv.response(y)
    if (text !== null) for (const v of capabilityTokens(text)) attested.add(v)
  }
  return caps.some(c => !attested.has(c))
}

/**
 * The request text of `f` as its sender chose it. In a multipart envelope framed by one declared boundary the
 * `Content-Disposition` field name is RFC 7578 grammar every upload sends, never an identity run; the boundary, field
 * names, every other part header value and every body still count. Any other or ambiguous text is read whole.
 */
function senderTexts(f: FactExchange, text: string): readonly string[] {
  const { values, malformed } = wireHeaderValues(f.requestHeaders),
    ct = values.get('content-type') ?? []
  const env = malformed || ct.length !== 1 ? null : decodeMultipartEnvelope(ct[0], text)
  if (env?.boundarySource !== 'header') return [text]
  const parts = env.parts.flatMap(p => [p.name ?? '', ...p.headerValues, p.rawBody])
  return [env.boundary, env.preamble, ...parts, env.epilogue]
}

/** One hop as `unrelatedThirdPersonas` reads it: request identity runs and response identity runs (`null` = blind). */
function relHopOf(y: OracleExchangeLike, ctx: ScopeCtx, who: string | null) {
  const f = ctx.cv.fact(y),
    body = ctx.cv.request(y),
    response = ctx.cv.response(y)
  const sent = identityHeaders(f.requestHeaders, 'request'),
    got = identityHeaders(f.responseHeaders, 'response')
  const blindReq = sent === null || opaqueRequest(body)
  const reqText = body.kind === 'wire' ? body.text : ''
  return {
    who,
    planes: blindReq
      ? null
      : {
          t: [...identityRuns([y.path, f.pathAndQuery, ...senderTexts(f, reqText), ...sent])],
          k: [],
        },
    got: got === null || response === null ? null : identityRuns([response, ...got]),
  }
}

/**
 * FIX-C10V13-P0-2 relatedness over the WHOLE run the kernel sees (proof pool + every run-wide hop, `x` included, never
 * only a pending / prior subset): owner-tenant hops are the victim side; the probe and every prober / unattributed hop
 * seed the related set; a third tenant joins it once any of its hops exchanges an identity run with it. DJ6-S3: a
 * same-tenant (peer) prober shares the owner's tenant, so no owner-tenant hop is set aside: every one seeds (stricter).
 */
function unrelatedThirdTenants(
  x: OracleExchangeLike,
  ctx: ScopeCtx,
  skip: ReadonlySet<string>,
): Set<string> {
  const owner = normStr(ctx.owner),
    own = proberOwnOf(ctx.probe)
  const all = [...new Set([ctx.probe, x, ...ctx.proof, ...ctx.run])]
  const hops = all.flatMap(y => {
    if (
      y !== ctx.probe &&
      ctx.proberForeign &&
      owner &&
      normStr(y.actorTenant) === owner &&
      !own(y)
    )
      return []
    return [relHopOf(y, ctx, y === ctx.probe ? null : thirdTenantOf(y, ctx))]
  })
  return unrelatedThirdPersonas(hops, skip)
}

/**
 * The leading route mount `g`, the probe and an owner-tenant proof hop all send at the same positions (`/api/v1`): a
 * static prefix every request on the mount carries, never an identity run tying a third tenant to the prober. A mount
 * only the prober side sends (its own tenant slug) is never shared with the victim, so it stays a tie (fail closed).
 */
export function sharedVictimMount(g: OracleExchangeLike, ctx: ScopeCtx): Set<string> {
  const owner = normStr(ctx.owner),
    gs = segsOf(g.path)
  let n = 0
  while (n < gs.length && n < ctx.probeSegs.length && gs[n] === ctx.probeSegs[n]) n += 1
  const mount = gs.slice(0, n)
  const victim = ctx.proof.filter(y => normStr(y.actorTenant) === owner).map(y => segsOf(y.path))
  // Segment `i` is skipped only when some victim hop sends the whole mount up to and including it.
  const shared = (i: number): boolean =>
    victim.some(v => mount.slice(0, i + 1).every((m, k) => v[k] === m))
  return new Set(mount.filter((_, i) => shared(i)).map(normStr))
}

/**
 * EP-W1 M5: can effective grant `g` (fact `f`), recorded by a principal outside the owner tenant, have reached the proof's
 * principal? `fresh_seat`: a named third tenant provisioned a principal the prober is not (`freshSeat`).
 * `unreaching_safe_read` needs ALL of: a named third tenant the full-run relatedness leaves unrelated to the prober; no
 * declared share / grant mutation flag; a plain REST `GET` / `HEAD` (no verb override) with no query and no body on a canonical target; a provably complete,
 * uniquely-keyed raw-wire JSON response; an integer `2xx` setting no session, credential or redirect header; no open
 * grant / publish / action verb on the route, operation or request; a positive grant-object read route (the probe's mount
 * prefix, then only whole grant collection segments each with at most one whole decimal item id); no capability-shaped
 * target segment of unattested provenance (`unattestedTargetCapability`: an out-of-band link the read may redeem); and no
 * identity value (short decimals included; the victim-shared mount / echoes aside) shared with the proof or the prober.
 */
export function thirdPartyReachOf(
  g: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
): ThirdPartyReach {
  if (freshSeat(g, f, ctx)) return { kind: 'fresh_seat' }
  const tenant = thirdTenantOf(g, ctx)
  if (tenant === null) return reaches('not_third_tenant')
  if (g.isShareOrGrantMutation === true) return reaches('declared_grant')
  const method = f.method.toUpperCase()
  if (f.transport !== 'rest' || (method !== 'GET' && method !== 'HEAD') || isMethodOverridden(f))
    return reaches('not_plain_rest_read')
  if (g.path.includes('?') || f.pathAndQuery.includes('?') || ctx.cv.query(g)?.length !== 0)
    return reaches('query_or_body')
  if (ctx.cv.request(g).kind !== 'none') return reaches('query_or_body')
  const raw = g.path.split('/').filter(Boolean)
  if (ambiguousTarget(g.path) || !canonSegments(raw)) return reaches('non_canonical_target')
  if ([g.path, f.pathAndQuery, f.opId].some(p => safeReadGrantVerb(f, p)))
    return reaches('grant_verb_route')
  if (![g.path, f.pathAndQuery].every(p => grantObjectReadShape(f, p, ctx.probe.path)))
    return reaches('unproven_route_shape')
  if (unattestedTargetCapability(g, ctx)) return reaches('unattested_capability')
  if (!inertSuccess(f)) return reaches('status_or_headers')
  const json = completeUniqueJson(g, f, ctx.cv)
  if (json === null) return reaches('incomplete_wire')
  // P35: a value the read displayed and the prober side then carried (any request plane) is a handover, identity-shaped
  // or not (`QwErTyUiOpAsDfG`); the mount / echo skip below must never be what clears it.
  if (handsOverValue(g, f, ctx)) return reaches('hands_over_value')
  // P35: the `nestedReadLinked` skip bedrock: the victim-shared mount (`/api/v1`) and victim-record echoes tie no one.
  const skip = new Set([...sharedVictimMount(g, ctx), ...victimRecordEcho(g, ctx)])
  if (identityOverlap(g, f, json, ctx, skip)) return reaches('identity_overlap')
  return unrelatedThirdTenants(g, ctx, skip).has(tenant)
    ? { kind: 'unreaching_safe_read' }
    : reaches('related_tenant')
}

/**
 * UNBLOCK-BIG-4 A: an attributed non-prober actor the inert ambient-listing / role-shell exemptions may clear: a named
 * persona of the owner's tenant (never the prober's tenant), or a named third tenant the full-run relatedness leaves
 * unrelated to the prober. Anonymous, public-tenant, prober-tenant, prober-persona and declared share / grant hops never do.
 */
export function inertActor(g: OracleExchangeLike, ctx: ScopeCtx): boolean {
  const t = normStr(g.actorTenant)
  if (
    g.isShareOrGrantMutation === true ||
    !namedProber(ctx) ||
    isAnonExchange(g) ||
    proberOwnOf(ctx.probe)(g) ||
    normStr(g.actorPersona).length === 0 ||
    t.length === 0 ||
    t === ctx.proberTenant ||
    PUBLIC_TENANTS.has(t)
  )
    return false
  if (t === normStr(ctx.owner)) return true
  // The victim-shared mount (`/api/v1`) is no tie (as `nestedReadLinked`); every other identity run relates.
  return (
    thirdTenantOf(g, ctx) === t && unrelatedThirdTenants(g, ctx, sharedVictimMount(g, ctx)).has(t)
  )
}

const asciiLetters = (s: string): boolean =>
  s.length > 0 && [...s].every(c => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
/** A `/v<digits>` API version segment (`v1`, `v12`). */
const versionSeg = (s: string): boolean => s.length > 1 && s[0] === 'v' && allDigits(s.slice(1))
/** A route segment carrying a grant word, open grant token or action verb (the `isGrantListing` route vocabulary). */
const grantSeg = (f: FactExchange, s: string): boolean =>
  isGrantRouteWord(f, s) || isOpenGrantSegment(s) || ACTION_SEG_RE.test(s)

/** A plain REST safe read whose route, operation and query carry no grant word, grant verb or share input. */
function nonGrantRead(y: OracleExchangeLike, ctx: ScopeCtx): boolean {
  const fy = ctx.cv.fact(y),
    m = fy.method.toUpperCase(),
    pathPart = fy.pathAndQuery.split('?', 1)[0] ?? ''
  return (
    y.isShareOrGrantMutation !== true &&
    fy.transport === 'rest' &&
    (m === 'GET' || m === 'HEAD') &&
    !isMethodOverridden(fy) &&
    !isGrantRouteWord(fy, pathPart) &&
    !isGrantRouteWord(fy, fy.opId) &&
    !safeReadGrantVerb(fy, pathPart)
  )
}

/**
 * UNBLOCK-BIG-4 A: run-wide / pre-anchor grant hop `g` (fact `f`) is an inert read of an EMPTY grant collection whose only
 * query is ambient traffic (`GET /api/v1/accounts/share?locale=en -> {"items": []}`). ALL must hold: an `inertActor`; a
 * plain REST `GET` / `HEAD` (no verb override) with no body; a canonical path (one `?` at most, the fact's path) with no id /
 * digit segment but `/v<n>`, a letters-only last segment and no grant segment before it; a complete uniquely-keyed JSON
 * response holding exactly one array, empty, and no nested object; an inert integer `2xx`; no identity overlap with the
 * proof / prober and no handed-over value; and EVERY query pair (unique keys, no grant word, no share input) attested
 * ambient: sent by a non-grant read of a named non-prober owner persona AND by the probe, or by non-grant reads of >= 2
 * distinct named non-prober tenants. An empty listing redeems and seats no one; anything else keeps the veto path.
 */
export function ambientEmptyListing(
  g: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
): boolean {
  const method = f.method.toUpperCase(),
    [path = '', , ...extra] = g.path.split('?'),
    [factPath = '', , ...factExtra] = f.pathAndQuery.split('?')
  const raw = path.split('/').filter(Boolean),
    segs = segsOf(path),
    last = segs.length - 1,
    query = ctx.cv.query(g)
  if (
    !inertActor(g, ctx) ||
    f.transport !== 'rest' ||
    (method !== 'GET' && method !== 'HEAD') ||
    isMethodOverridden(f) ||
    extra.length > 0 ||
    factExtra.length > 0 ||
    path !== factPath ||
    ambiguousTarget(g.path) ||
    !canonSegments(raw) ||
    !asciiLetters(segs[last] ?? '') ||
    !segs.every((s, i) => versionSeg(s) || (!idValue(s) && (i === last || !grantSeg(f, s)))) ||
    ctx.cv.request(g).kind !== 'none' ||
    query === null ||
    new Set(query.map(([k]) => k)).size !== query.length ||
    query.some(([k]) => k.length === 0 || grantSeg(f, k)) ||
    hasShareOrGrantInput({ pathAndQuery: f.pathAndQuery }) ||
    !inertSuccess(f)
  )
    return false
  const json = completeUniqueJson(g, f, ctx.cv),
    wj = json === null ? null : parseWireJsonText(json)
  if (json === null || wj?.kind !== 'unique') return false
  const v = wj.value,
    vals = Array.isArray(v) ? [v] : v !== null && typeof v === 'object' ? Object.values(v) : []
  const arrays = vals.filter(Array.isArray)
  if (arrays.length !== 1 || arrays[0]!.length !== 0) return false
  if (vals.some(x => x !== null && typeof x === 'object' && !Array.isArray(x))) return false
  const mount = sharedVictimMount(g, ctx)
  if (identityOverlap(g, f, json, ctx, mount) || handsOverValue(g, f, ctx)) return false
  const own = proberOwnOf(ctx.probe),
    owner = normStr(ctx.owner)
  const pool = [...new Set([...ctx.proof, ...ctx.run])].filter(y => y !== g && y !== ctx.probe)
  const sends = (y: OracleExchangeLike, k: string, val: string): boolean =>
    ctx.cv.query(y)?.some(([a, b]) => a === k && b === val) === true
  return query.every(([k, val]) => {
    const readers = pool.filter(
      y =>
        sends(y, k, val) &&
        nonGrantRead(y, ctx) &&
        !own(y) &&
        !isAnonExchange(y) &&
        normStr(y.actorPersona).length > 0 &&
        normStr(y.actorTenant) !== ctx.proberTenant,
    )
    const tenants = new Set(
      readers.map(y => normStr(y.actorTenant)).filter(t => t.length > 0 && !PUBLIC_TENANTS.has(t)),
    )
    const ownerRead = owner.length > 0 && readers.some(y => normStr(y.actorTenant) === owner)
    return (
      (ownerRead && sends(ctx.probe, k, val) && nonGrantRead(ctx.probe, ctx)) || tenants.size >= 2
    )
  })
}

/**
 * FIX-READONLY-GET-GRANT-VETO: run-wide / pre-anchor grant hop `g` (fact `f`) by a principal other than the prober is an
 * inert read of one grant OBJECT RECORD (`GET /api/v1/roles/1 -> 200`): no declared grant; a plain REST `GET` / `HEAD`
 * (no verb override) with no query and no body on a canonical target; no open grant / action verb; the positive
 * grant-object route shape (`grantObjectReadShape`: the probe's mount prefix, then only whole grant collection segments
 * with whole decimal ids), every id a canonical short decimal; a route ending in an item id, or an owner- or third-tenant nested
 * read (`/roles/4/permissions`) with a complete unique JSON response whose decimal ids are no proof- or prober-side value
 * (`nestedReadLinked`); an inert integer `2xx` (no session, credential or redirect header); and no handed-over value
 * (`handsOverValue`). A safe read mutates no grant, and an
 * enumerable id redeems no capability, so it cannot have authorized the prober. Anything else keeps the veto path.
 */
export function inertGrantObjectRead(
  g: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
): boolean {
  const method = f.method.toUpperCase(),
    segs = segsOf(g.path)
  return (
    g.isShareOrGrantMutation !== true &&
    f.transport === 'rest' &&
    (method === 'GET' || method === 'HEAD') &&
    !isMethodOverridden(f) &&
    !g.path.includes('?') &&
    !f.pathAndQuery.includes('?') &&
    ctx.cv.query(g)?.length === 0 &&
    ctx.cv.request(g).kind === 'none' &&
    !ambiguousTarget(g.path) &&
    canonSegments(g.path.split('/').filter(Boolean)) &&
    ![g.path, f.pathAndQuery, f.opId].some(p => safeReadGrantVerb(f, p)) &&
    [g.path, f.pathAndQuery].every(p => grantObjectReadShape(f, p, ctx.probe.path)) &&
    segs.every(s => !allDigits(s) || shortItemId(s)) &&
    inertSuccess(f) &&
    !handsOverValue(g, f, ctx) &&
    (shortItemId(segs.at(-1) ?? '') || !nestedReadLinked(g, f, ctx))
  )
}

/**
 * FIX-NESTED-GRANT-OBJECT-READ: a nested grant-object read (`GET /api/v1/roles/4/permissions`, the route ends in a
 * collection segment) stays linked to the proof unless ALL hold: a foreign prober; an attributed owner-tenant or named
 * third-tenant reader (`thirdTenantOf`) that is not the prober's own principal (an anonymous, public-tenant or
 * prober-tenant reader keeps the M5 `thirdPartyReachOf` path; a third tenant clears only when the M5 full-run
 * relatedness leaves it unrelated to the prober, under the same `handsOverValue` and short-id guards); a complete, uniquely-keyed JSON
 * response (a token may hide past a cut); and no decimal segment
 * of the route (`4`; mount segments included) that is a proof-side or prober-side value: a read
 * naming the prober's own id (`/roles/7/permissions` after the prober's `/me -> {"id": 7}`) keeps the veto. A truncated
 * side links everything (fail closed).
 */
function nestedReadLinked(g: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean {
  const owner = normStr(ctx.owner)
  if (
    !ctx.proberForeign ||
    owner.length === 0 ||
    (normStr(g.actorTenant) !== owner && thirdTenantOf(g, ctx) === null) ||
    normStr(g.actorPersona).length === 0 ||
    isAnonExchange(g) ||
    proberOwnOf(ctx.probe)(g) ||
    completeUniqueJson(g, f, ctx.cv) === null
  )
    return true
  // An owner-tenant reader is never prober-like, so `ctx.proberSide` never holds its own ids. A third tenant must also
  // be unrelated to the prober over the full run (the M5 relatedness `thirdPartyReachOf` applies, minus only the mount
  // the victim shares: a persona that carried an id the prober carried is related, so its read keeps vetoing). It IS
  // folded into the prober side: its own route must not link itself, so its side drops `g` alone (every other hop,
  // the same third tenant's included, stays in).
  const third = normStr(g.actorTenant) !== owner
  // P28-K1: a route id that is only an echo of the victim's own record (`victimRecordEcho`) ties no one either.
  const echo = victimRecordEcho(g, ctx)
  if (
    third &&
    !unrelatedThirdTenants(g, ctx, new Set([...sharedVictimMount(g, ctx), ...echo])).has(
      normStr(g.actorTenant),
    )
  )
    return true
  // P46: the read reached only a fork no proof hop touched, so its route id names no state the proof reads.
  if (onForeignFork(g, [ctx.probe, ...ctx.proof])) return false
  const run = new Set(ctx.run.filter(y => y !== g))
  // `ctx.proberSide` reads exactly `ctx.proof` + `ctx.proberLike`; a third tenant's side drops `g` alone.
  const exs = [...ctx.proof, ...(third ? ctx.proberLike.filter(y => run.has(y)) : ctx.proberLike)]
  const proberSide = third ? sideOf(exs, ctx.cv, [ctx.prober]) : ctx.proberSide
  // c60-0a3c5e5a90: a route id links on EVERY plane either side carries it (`proberIdSighting`): a whole parsed scalar, an
  // unparsed key / non-JSON text, or a whole token of a path-shaped run inside a JSON string (`role_url`, a HAL `href`);
  // a digit in JSON prose or a timestamp never links. A cut side links everything.
  const sighted = proberIdSighting([ctx.proofSide, proberSide], exs, ctx.cv)
  return segsOf(g.path).some(s => allDigits(s) && !echo.has(s) && sighted(s))
}

/**
 * P48: run-wide grant hop `g` (or a write whose unread body may carry a grant) changed state on a foreign fork only
 * (`onForeignFork`): an integer `2xx` that set no credential, and no value it displayed, nor any another principal than the
 * prober readably sent (an owner-chosen code), rides a prober-side request (`handsOverValue`). A relayed value keeps the veto.
 */
export function foreignForkStateOnly(
  g: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
): boolean {
  if (!onForeignFork(g, [ctx.probe, ...ctx.proof])) return false
  if (!Number.isInteger(f.status) || !isHttp2xx(f.status) || !handsNoCredential(f)) return false
  const req = requestJsonOf(g, ctx.cv),
    query = ctx.cv.query(g),
    sent: Leaves = { vals: new Set(), truncated: false }
  if (query === null) return false
  if (!proberOwnOf(ctx.probe)(g))
    for (const v of [f.args, req?.json, ...[...query, ...(req?.form ?? [])].flat()])
      addLeaves(v, sent)
  return !sent.truncated && !handsOverValue(g, f, ctx, [...sent.vals])
}

/** The whitespace-free runs of `t` (`String.prototype.trim` whitespace separates; zero regexes). */
function whitespaceRuns(t: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const c of t)
    if (c.trim() === '') {
      if (cur) out.push(cur)
      cur = ''
    } else cur += c
  if (cur) out.push(cur)
  return out
}

/** `t` without its WHOLE raw path segments in `ids` (the query kept verbatim). */
function withoutIdSegments(t: string, ids: ReadonlySet<string>): string {
  const [path = '', ...query] = t.split('?'),
    kept = path.split('/').filter(s => !ids.has(s))
  return [kept.join('/'), ...query].join('?')
}

/**
 * P28-K1: the short decimal route ids of nested read `g` that only echo the victim's own record, never a prober-side
 * identity: a whole scalar leaf of the owner tenant's proof hops (the seeded record: `"productId": 1`) that every other
 * non-owner hop of the run (`g` aside) carries at most in a record body the owner tenant was served too: a plain `GET`
 * / `HEAD` whose complete, uniquely-keyed JSON response is byte-identical (wire text and parsed reading) to an
 * owner-tenant read of the same target (the probe and every earlier round's read of a victim record; P35: a hop sending
 * exactly the owner-served probe target, no other, carries nothing on its path id segments). A personalized body differs.
 * `/roles/1/permissions` beside that record is a coincidental collision. Any request plane (an off-target path
 * included; raw text and every parsed JSON / query / form scalar, as `sideOf` reads it), any response header, any other
 * response, a blind request, a cut response / header plane, an undecodable query / form or a cut owner side keeps the
 * id linked (fail closed: an empty set).
 */
function victimRecordEcho(g: OracleExchangeLike, ctx: ScopeCtx): ReadonlySet<string> {
  const owner = normStr(ctx.owner),
    own = proberOwnOf(ctx.probe)
  const victimHop = (y: OracleExchangeLike): boolean =>
    owner.length > 0 && normStr(y.actorTenant) === owner && !own(y)
  const victim = sideOf(ctx.proof.filter(victimHop), ctx.cv)
  const ids = new Set(segsOf(g.path).filter(s => shortItemId(s) && victim.leaves.vals.has(s)))
  // The prober side is seeded with the prober persona (`scopeCtx`): that value is a prober identity, never an echo.
  ids.delete(ctx.prober)
  if (victim.leaves.truncated || ids.size === 0) return new Set()
  const all = [...new Set([ctx.probe, ...ctx.proof, ...ctx.run])].filter(y => y !== g)
  /** `y`'s plain-read record key (`null`: no plain `GET` / `HEAD` with a complete unique JSON body). */
  const recordOf = (y: OracleExchangeLike): string | null => {
    const fy = ctx.cv.fact(y),
      m = fy.method.toUpperCase()
    if ((m !== 'GET' && m !== 'HEAD') || isMethodOverridden(fy)) return null
    // The parsed reading is key-sorted (`stableCanonicalJson`): a capsule's object key order never flips the match; a
    // reading past the depth ceiling has no key (fail closed: not owner-served).
    const text = completeUniqueJson(y, fy, ctx.cv),
      reading = stableCanonicalJson(y.responseJson)
    return text === null || reading === null
      ? null
      : JSON.stringify([m, fy.pathAndQuery, text, reading])
  }
  // P35: only the probe's own exact target (method, raw path, fact target), and only when an owner read was served on it.
  const targetOf = (y: OracleExchangeLike, fy = ctx.cv.fact(y)): string =>
    JSON.stringify([fy.method.toUpperCase(), y.path, fy.pathAndQuery])
  const reads = all.filter(o => victimHop(o) && recordOf(o) !== null)
  const ownerServed = new Set(reads.map(o => recordOf(o))),
    probeTarget = targetOf(ctx.probe)
  const victimTarget = reads.some(o => targetOf(o) === probeTarget) ? probeTarget : null
  for (const y of all) {
    if (victimHop(y)) continue
    const fy = ctx.cv.fact(y),
      req = requestJsonOf(y, ctx.cv),
      query = ctx.cv.query(y),
      response = ctx.cv.response(y)
    const sent = identityHeaders(fy.requestHeaders, 'request'),
      got = identityHeaders(fy.responseHeaders, 'response')
    if (sent === null || got === null || response === null || req === null || query === null)
      return new Set()
    const key = recordOf(y),
      served = key !== null && ownerServed.has(key)
    // P35: a hop sending exactly the owner-served probe target (the probe, its anon control) names the owner's record on
    // its WHOLE raw path id segments; its query, headers, request and (unless served) response still count.
    const onTarget = victimTarget !== null && targetOf(y, fy) === victimTarget
    const texts = [y.path, fy.pathAndQuery].map(t => (onTarget ? withoutIdSegments(t, ids) : t))
    texts.push(req.text, ...sent, ...got)
    // R3-05 P0 5c0bea370186: the request plane is read like `sideOf` reads it (the prober-side sighting): every parsed
    // JSON / query / form scalar too, so a numeral spelled off canon (`1e0`, `10e-1`) that parses to the short id links.
    const leaves: Leaves = { vals: new Set(), truncated: false }
    addLeaves(req.json, leaves)
    for (const [, v] of [...query, ...(req.form ?? [])]) addLeaves(v, leaves)
    const nodes: unknown[] = [req.json]
    if (!served) {
      texts.push(response)
      addLeaves(y.responseJson, leaves)
      addLeaves(fy.responseJson, leaves)
      nodes.push(y.responseJson, fy.responseJson)
    }
    if (leaves.truncated) return new Set()
    // R3-05 review (5c0bea370186): the sighting's other parsed planes too (`proberIdSighting`): every parsed JSON object
    // key and every path-shaped whitespace run of a parsed string leaf, so a `\u`-escaped key or path (`"\u0031"`,
    // `"/roles/\u0031"`) that parses to the id links like its raw spelling. A too-deep key walk fails closed.
    const keys: string[] = []
    if (nodes.some(n => keysOf(n, keys) === null)) return new Set()
    texts.push(...keys)
    for (const leaf of leaves.vals)
      for (const r of whitespaceRuns(leaf)) if (r.includes('/')) texts.push(r)
    const runs = identityRuns(texts),
      lower = texts.flatMap(t => [t.toLowerCase(), percentDecode(t).toLowerCase()])
    for (const s of ids)
      if (leaves.vals.has(s) || runs.has(s) || lower.some(t => boundedContains(t, s))) ids.delete(s)
  }
  return ids
}

/**
 * P41-S5: the hops that can carry a value `g` displayed to the prober: the probe, the prober's own principal, its tenant,
 * anonymous / tenantless / public hops and every hop of a third tenant the full run relates to the prober (`g`'s own
 * issuer persona included). `g` itself, `g`'s issuer persona outside a named third tenant, the owner tenant's victim
 * hops (foreign prober) and unrelated third tenants act for no one the proof reads. An anonymous / tenantless prober keeps every hop (fail closed).
 */
function handoverCarriers(g: OracleExchangeLike, ctx: ScopeCtx): OracleExchangeLike[] {
  const all = [...new Set([ctx.probe, ...ctx.proof, ...ctx.proberLike])].filter(y => y !== g)
  if (!namedProber(ctx)) return all
  const own = proberOwnOf(ctx.probe),
    owner = normStr(ctx.owner),
    persona = normStr(g.actorPersona)
  const issuer = (y: OracleExchangeLike): boolean =>
    persona.length > 0 &&
    !isAnonExchange(g) &&
    normStr(y.actorPersona) === persona &&
    normStr(y.actorTenant) === normStr(g.actorTenant)
  let unrelated: ReadonlySet<string> | undefined
  return all.filter(y => {
    const t = normStr(y.actorTenant)
    if (y === ctx.probe || own(y) || t === ctx.proberTenant || isAnonExchange(y)) return true
    const third = thirdTenantOf(y, ctx)
    if (third === null) return !issuer(y) && (owner.length === 0 || t !== owner)
    unrelated ??= unrelatedThirdTenants(
      g,
      ctx,
      new Set([...sharedVictimMount(g, ctx), ...victimRecordEcho(g, ctx)]),
    )
    return !unrelated.has(third)
  })
}

/** A credential-free hop of an explicitly anonymous actor (a named hop with no known tenant is unattributed, never this). */
const attestedAnon = (y: OracleExchangeLike, f: FactExchange): boolean =>
  [y.actorPersona, y.actorTenant, y.actorRole].every(v => PUBLIC_TENANTS.has(normStr(v))) &&
  f.isAnonymous &&
  !normStr(y.credentialFingerprint)

/** `capabilityTokens` (no guess) or `capabilityTokensLenient` (every reading past a broken escape). */
type TokenReader = typeof capabilityTokens

/**
 * P46: the exact-case wire runs the prober's own principal or an anonymous actor already held before read `g` was sent, so
 * `g` cannot have handed them over. Only non-grant REST safe reads that surely completed before `g` on the run-wide host
 * axis (both stamped) count: every run their complete response served, and every run their target sent unless it is
 * capability-shaped (a sent code may be a redemption, so it must have been received). Request headers never count.
 * `read`: a guess past a broken escape shows a value was held only in the scan that guesses what `g` displayed too.
 */
function heldBefore(g: OracleExchangeLike, ctx: ScopeCtx, read: TokenReader): ReadonlySet<string> {
  const held = new Set<string>()
  if (ctx.cv.fact(g).hostOrder === null) return held
  const own = proberOwnOf(ctx.probe)
  for (const y of new Set([ctx.probe, ...ctx.proof, ...ctx.run])) {
    const fy = ctx.cv.fact(y)
    if (y === g || fy.hostOrder === null || !(own(y) || attestedAnon(y, fy))) continue
    if (!nonGrantRead(y, ctx) || detectShareOrGrantSignals(fy).length > 0) continue
    if (!ctx.cv.before(y, g)) continue
    // `includes(v)`: both readers also yield case-folded percent-decodings, never an exact wire spelling.
    const runs = (t: string): string[] => {
      const spelled = read === capabilityTokens ? [t] : [t, percentDecode(t)]
      return read(t).filter(v => spelled.some(s => s.includes(v)))
    }
    for (const v of [y.path, fy.pathAndQuery].flatMap(runs))
      if (!isWireCapabilityToken(v, CAPABILITY_FLOOR_CHARS)) held.add(v)
    for (const v of runs(ctx.cv.response(y) ?? '')) held.add(v)
  }
  return held
}

/**
 * R3-05 P0 6d7b788f41: `y` may have redeemed a value it carried, however early the prober held it: anything but a plain
 * non-grant REST safe read with no body and no share / grant signal, whose response sets no session, credential or redirect
 * (as `inertSuccess`: a followed magic link answers `302` + `Location` and may set no cookie).
 */
function mayRedeem(y: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean {
  const res = wireHeaderValues(f.responseHeaders)
  return (
    !nonGrantRead(y, ctx) ||
    ctx.cv.request(y).kind !== 'none' ||
    detectShareOrGrantSignals(f).length > 0 ||
    res.malformed ||
    ['set-cookie', 'location', 'refresh', ...CREDENTIAL_HEADERS].some(h => res.values.has(h))
  )
}

/** A foreign-fork REST write answered `2xx`: with an unread body, the run-wide scan reads it as a grant of its own. */
const landedForkWrite = (y: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean =>
  f.transport === 'rest' &&
  !isReplaySafeReadMethod(f.method) &&
  isHttp2xx(f.status) &&
  onForeignFork(y, [ctx.probe, ...ctx.proof])

/**
 * Every value `g` displayed that a later hop may present, in its exact wire spelling (`null`: a cut response, a malformed
 * header plane, a too-deep body or a number with no wire spelling: fail closed). `forkSent`: values `g` itself sent.
 */
function shownValues(
  g: OracleExchangeLike,
  f: FactExchange,
  cv: ScopeCustody,
  forkSent: readonly string[] | null,
  read: TokenReader,
): ReadonlySet<string> | null {
  const body = cv.response(g),
    shown = identityHeaders(f.responseHeaders, 'response')
  if (body === null || shown === null) return null
  // A `lossy` body (kept only pre-parsed) reads as `''`: its pre-parsed JSON readings count too. A too-deep walk fails closed.
  const wj = parseWireJsonText(body)
  const readings: unknown[] = [g.responseJson, f.responseJson]
  if (wj.kind === 'unique') readings.push(wj.value)
  else if (wj.kind === 'duplicate_key') readings.push(wj.firstWins, wj.lastWins)
  const leaves: Leaves = { vals: new Set(), truncated: false }
  for (const j of readings) addLeaves(j, leaves)
  if (leaves.truncated) return null
  const json: JsonStrings = {
    vals: [],
    keys: [],
    inexact: [],
    wireNumbers: new Set(),
    unread: false,
  }
  for (const j of readings) jsonStrings(j, json, 'decoded')
  if (wj.kind === 'unique') jsonStrings(spelledJsonReading(wj), json, 'wire')
  // QA lossy-identity-keys: a decoded number the double may have folded (`12345678901234567890123`) counts only by its
  // wire spelling; with no wire numeral of that value (a lossy / duplicate-key body) it fails closed.
  if (json.unread || json.inexact.some(n => !json.wireNumbers.has(n))) return null
  // Exact wire spellings (matched case-folded below, compared exact-case with `heldBefore`).
  const handed = new Set(
    json.keys.flatMap(read).filter(v => {
      const n = normStr(v)
      return identityToken(n) && !shortItemId(n)
    }),
  )
  // R3-05 review: a digit-free run under 16 chars is still a capability whatever its case (`QwErTyUiOpAsDfG`, a lower-case
  // invite code `xkqvbnmwzr`): EVERY value / header run at the shared issued-capability floor counts. A word and a code
  // are indistinguishable on the wire, so the ambiguity fails closed (FIX-INERT-READ-LOWERCASE-CODE).
  for (const t of [...json.vals, ...shown, wj.kind === 'invalid_or_truncated' ? body : ''])
    for (const v of read(t)) {
      const n = normStr(v)
      if (!shortItemId(n) && (identityToken(n) || n.length >= CAPABILITY_FLOOR_CHARS)) handed.add(v)
    }
  for (const v of (forkSent ?? []).flatMap(read))
    if (identityToken(normStr(v)) && !shortItemId(normStr(v))) handed.add(v)
  return handed
}

/**
 * FIX-INERT-READ-CAPABILITY-HANDOVER (R3-05 P0): read `g` displayed a value a `handoverCarriers` hop then carried on
 * ANY request plane (path, query, body, every non-transport header: credential headers and `Bearer` included). Every
 * identity run of `g`'s JSON leaf values (pre-parsed readings included; numbers by their exact wire spelling, never the
 * folded double; never raw JSON punctuation such as the `:1` of `"id":1`), object keys, non-transport headers, or a
 * non-JSON body counts except a canonical short decimal id
 * (the enumerable id the inert-read exemption rests on), so an opaque access token or long code a read hands over keeps
 * the veto whoever issued it, unless the prober side held that exact run before `g` (`heldBefore`) AND no hop that carried it
 * could have redeemed it (`mayRedeem`; a proof hop's query, headers and body may authorize that very hop, so only its path
 * counts as inert): holding a code first never proves its later redemption granted nothing. A cut response, a malformed
 * header plane or a lossy / unobserved request fails closed.
 *
 * `forkSent` (P48, `foreignForkStateOnly` only; else `null`): the values `g` itself sent count as handed over too, and
 * another foreign-fork write with an unread body is read by its visible planes: the run scan judges that write as a
 * grant of its own (`isShareOrGrantFact`: an unreadable body may carry one), so a value it relays on keeps its veto.
 *
 * P49: a carrier that is a plain read on a foreign fork (`foreignForkRead`: `GET /transactions` beside a displayed word
 * `Transactions`) changed nothing the proof reads, so it hands `g`'s value on only through what it was itself shown. The
 * scan follows those displayed values, fork read by fork read, and vetoes once one rides any other carrier or reaches the
 * owner side of the round (`relayedToOwner`: the owner may have addressed the record to what the read displayed).
 *
 * Two scans, each with one reader for what was displayed and what was held: the strict one, where no guess lifts a veto,
 * then one that reads past a broken escape on both sides, so a link the prober was shown first (`/news/50%off/a%3Ab` in a
 * page footer) hands it nothing new when `g` shows that link again.
 */
function handsOverValue(
  g: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
  forkSent: readonly string[] | null = null,
): boolean {
  return [capabilityTokens, capabilityTokensLenient].some(read =>
    handsOverRead(g, f, ctx, forkSent, read),
  )
}
function handsOverRead(
  g: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
  forkSent: readonly string[] | null,
  read: TokenReader,
): boolean {
  const first = shownValues(g, f, ctx.cv, forkSent, read)
  if (first === null) return true
  const seen = new Set([g]),
    pending = [{ from: g, values: first }]
  // An array iterates members added while it is walked; `seen` admits each hop once.
  for (const { from, values } of pending) {
    // The oracle judges what `g` itself displayed against the owner side (`shownValueReachesOwner`); a relay's is judged here.
    if (from !== g && relayedToOwner(values, from, ctx, read)) return true
    if (values.size === 0) continue
    const carriers = handoverCarriers(from, ctx),
      reads = carriers.filter(y => foreignForkRead(y, ctx))
    const others = carriers.filter(y => !reads.includes(y))
    if (rides(values, from, others, ctx, forkSent !== null, read)) return true
    for (const y of reads) {
      if (seen.has(y) || !rides(values, from, [y], ctx, false, read)) continue
      seen.add(y)
      const shown = shownValues(y, ctx.cv.fact(y), ctx.cv, null, read)
      // A read the host cannot read back, or whose request it cannot enumerate, may have handed anything on.
      if (shown === null || sentPlanes(y, ctx.cv.fact(y), ctx.cv, false) === null) return true
      pending.push({ from: y, values: shown })
    }
  }
  return false
}

/**
 * P49: `y` only read, and only on a lab fork no proof hop touched: a plain non-grant safe read with no body whose response
 * set no session, credential or redirect (`mayRedeem`). A write, a grant route or an unattested universe never is.
 */
const foreignForkRead = (y: OracleExchangeLike, ctx: ScopeCtx): boolean =>
  onForeignFork(y, [ctx.probe, ...ctx.proof]) && !mayRedeem(y, ctx.cv.fact(y), ctx)

/** A wall-clock hour (`2026-12-25T10`), the run a `:` cuts off a timestamp: it names no one. */
function clockHour(v: string): boolean {
  const at = Date.parse(`${v}:00Z`)
  return !Number.isNaN(at) && new Date(at).toISOString().slice(0, 13) === v.toUpperCase()
}

/**
 * R3-05 P0 10c87e2c54: one of `values`, displayed by the foreign-fork read `from`, reaches the owner side of the round: any
 * request plane of an owner write that may have shaped it, or, for an identity-shaped value, the response of such a write or
 * of an owner read in the settling proof (the app may do the addressing itself). `handoverCarriers` never holds these hops.
 * Digit runs of 1-3 chars, clock hours and a header the app serves an anonymous caller verbatim name no one; an unreadable
 * plane fails closed.
 * R3-05 review: `shownValues` drops a letters-only member name under 16 chars (`{"teams":{"greenfield-ops":"member"}}`), which
 * may key a map by slug as well as spell the app's schema. It counts once the other side shows it as a whole VALUE, which
 * a schema name is not; a name on both sides stays ambiguous. A transport request header (`Host`) counts for an id.
 */
function relayedToOwner(
  values: ReadonlySet<string>,
  from: OracleExchangeLike,
  ctx: ScopeCtx,
  read: TokenReader,
): boolean {
  const { cv } = ctx,
    round = [ctx.probe, ...ctx.proof],
    all = [...new Set([...ctx.proof, ...ctx.run])],
    own = proberOwnOf(ctx.probe)
  const writes = (y: OracleExchangeLike): boolean =>
    !cv.fact(y).isReadOperation || isMethodOverridden(cv.fact(y))
  const hops = all.filter(
    y =>
      normStr(y.actorTenant) === normStr(ctx.owner) &&
      !own(y) &&
      (writes(y) || ctx.proof.includes(y)) &&
      !onForeignFork(y, round) &&
      !cv.before(ctx.probe, y),
  )
  const naming = [...values].filter(v => !(allDigits(v) && v.length <= 3) && !clockHour(v))
  const shown = shownMembers(from, cv)
  if (shown === null) return true
  const slugs = [...shown.names].filter(n => n.length >= CAPABILITY_FLOOR_CHARS)
  if (naming.length === 0 && slugs.length === 0) return false
  if (rides(new Set(naming), from, hops.filter(writes), ctx, false, read)) return true
  const issued = naming.filter(isWireIdentityValue).map(normStr),
    ids = issued.filter(identityToken)
  for (const y of hops.filter(writes)) {
    const sent = sentScalars(y, ctx),
      heads = headerTokens(cv.fact(y).requestHeaders)
    if (sent === null || heads === null || slugs.some(n => sent.has(n))) return true
    if (heads.some(t => ids.some(v => boundedContains(t, v)))) return true
  }
  const issuedNames = slugs.filter(isWireIdentityValue)
  if (issued.length === 0 && issuedNames.length === 0) return false
  const pair = ([k, v]: readonly [string, string]): string => `${normStr(k)}:${v.trim()}`
  const common = new Set(
    all
      .filter(x => isAnonExchange(x) && cv.fact(x).isAnonymous)
      .flatMap(x => Object.entries(cv.fact(x).responseHeaders).map(pair)),
  )
  return hops.some(y => {
    const fy = cv.fact(y),
      kept = Object.entries(fy.responseHeaders).filter(e => !common.has(pair(e)))
    const shownFact = { ...fy, responseHeaders: Object.fromEntries(kept) },
      served = shownValues(y, shownFact, cv, null, read),
      members = shownMembers(y, cv)
    if (served === null || members === null) return true
    return (
      foldedTexts([...served]).some(t => issued.some(v => boundedContains(t, v))) ||
      issuedNames.some(n => members.vals.has(n)) ||
      issued.some(v => members.names.has(v))
    )
  })
}

/** Every whole JSON member name and scalar leaf of `y`'s response, in every reading (`null`: too deep, fail closed). */
function shownMembers(
  y: OracleExchangeLike,
  cv: ScopeCustody,
): { readonly names: ReadonlySet<string>; readonly vals: ReadonlySet<string> } | null {
  const wj = parseWireJsonText(cv.response(y) ?? ''),
    readings: unknown[] = [y.responseJson, cv.fact(y).responseJson],
    leaves: Leaves = { vals: new Set(), truncated: false },
    keys: string[] = []
  if (wj.kind === 'unique') readings.push(wj.value)
  else if (wj.kind === 'duplicate_key') readings.push(wj.firstWins, wj.lastWins)
  for (const n of readings) addLeaves(n, leaves)
  if (leaves.truncated || readings.some(n => keysOf(n, keys) === null)) return null
  return { names: new Set(keys.map(normStr)), vals: leaves.vals }
}

/**
 * Every whole scalar owner write `y` sent as a value: body, form and query values, header tokens and the path segments the
 * probe's own route does not share (`/transactions` names the collection). `null`: a plane the host cannot read.
 */
function sentScalars(y: OracleExchangeLike, ctx: ScopeCtx): ReadonlySet<string> | null {
  const fy = ctx.cv.fact(y),
    req = requestJsonOf(y, ctx.cv),
    query = ctx.cv.query(y),
    heads = identityHeaders(fy.requestHeaders, 'request'),
    out: Leaves = { vals: new Set(), truncated: false }
  if (req === null || query === null || heads === null) return null
  const wj = parseWireJsonText(req.text),
    dup = wj.kind === 'duplicate_key' ? [wj.firstWins, wj.lastWins] : []
  const segs = segsOf(y.path).filter(s => !ctx.probeSegs.includes(s))
  const pairs = [...query, ...(req.form ?? [])].map(([, v]) => v)
  addLeaves([req.json, fy.args, ...dup, ...pairs, ...heads, ...segs.map(percentDecode)], out)
  return out.truncated ? null : out.vals
}

/** One of `values`, displayed by `from`, rides a request plane of `carriers` (an unreadable carrier: yes, fail closed). */
function rides(
  values: ReadonlySet<string>,
  from: OracleExchangeLike,
  carriers: readonly OracleExchangeLike[],
  ctx: ScopeCtx,
  forkScan: boolean,
  read: TokenReader,
): boolean {
  // `live`: planes a redemption may ride on; `inert`: planes a value held before `from` may repeat on.
  const live: string[] = [],
    inert: string[] = []
  const proof = new Set([ctx.probe, ...ctx.proof])
  for (const y of carriers) {
    const fy = ctx.cv.fact(y),
      planes = sentPlanes(y, fy, ctx.cv, forkScan && landedForkWrite(y, fy, ctx))
    if (planes === null) return true
    const { targets, rest } = planes
    if (mayRedeem(y, fy, ctx)) live.push(...foldedTexts([...targets, ...rest]))
    else if (proof.has(y)) {
      inert.push(...foldedTexts(targets.map(t => t.split('?', 1)[0]!)))
      live.push(...foldedTexts([...targets.map(t => t.split('?').slice(1).join('?')), ...rest]))
    } else inert.push(...foldedTexts([...targets, ...rest]))
  }
  const carriedOn = (ts: readonly string[], v: string): boolean =>
    ts.some(t => boundedContains(t, normStr(v)))
  if ([...values].some(v => carriedOn(live, v))) return true
  const sent = [...values].filter(v => carriedOn(inert, v))
  if (sent.length === 0) return false
  const held = heldBefore(from, ctx, read)
  return sent.some(v => !held.has(v))
}

/**
 * EP-W1 M5 stamped post-window cutoff: run-wide grant `ex` was surely sent after EVERY exchange the verdict reads
 * (probe, replays, retests, controls, anchors) completed, so it cannot have authorized any of them. Host spans only:
 * `ex` and every pool exchange must carry a valid sealed `HostSpan` (`hostOrder`) and order strictly before `ex`'s send
 * (`a.done < ex.sent` plus completion order); an unstamped, `seq`-only, malformed or straddling arm never cuts off.
 */
export function sentAfterProofWindow(
  cv: ScopeCustody,
  pool: readonly OracleExchangeLike[],
  ex: OracleExchangeLike,
): boolean {
  const stamped = (x: OracleExchangeLike): boolean => cv.fact(x).hostOrder !== null
  return pool.length > 0 && stamped(ex) && pool.every(x => stamped(x) && cv.before(x, ex))
}
