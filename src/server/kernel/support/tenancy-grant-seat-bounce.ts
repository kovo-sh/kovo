/**
 * DESIGN-JAM-REDIRECT-GRANT S1 (R3-05): run-wide grant hops that seat no principal the prober could be, split out of the
 * frozen `tenancy-grant-scope-helpers.ts`. Pure, sync, zero-I/O kernel support over the caller's sealed `ScopeCustody`.
 *
 *   - {@link sessionlessRedirect}: an unattributed safe read bounced by a single-`Location` 3xx minting no session, sent
 *     either with no credential header at all, or with only broker-stamped guest-jar cookies when the bounce is a
 *     deferred login challenge echoing the request's own path ({@link deferredLoginTarget}).
 *   - {@link freshSeat}: a named third tenant's, or an attributed non-prober owner-tenant principal's, REST collection
 *     `POST` that provisions a FRESH login the prober never carried.
 *
 * Anything unreadable, unattested or ambiguous fails closed (the hop stays a vetoing grant).
 */
import { authSinkPathKind } from '../../core/http/next-flight.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { wireHeaderValues } from '../wire-leaves.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH } from './bounded-json-walk.ts'
import { exchangeAuthHeaderPredicate } from './request-credentials.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import {
  addLeaves,
  allDigits,
  grantLeaves,
  headerTokens,
  idSeg,
  idValue,
  type Leaves,
  keysOf,
  linked,
  mailbox,
  percentDecode,
  proberOwnOf,
  requestJsonOf,
  requestLeaves,
  type ScopeCtx,
  type ScopeCustody,
  segsOf,
  type Side,
  sideOf,
} from './tenancy-grant-scope-helpers.ts'
import {
  ACTION_SEG_RE,
  isMethodOverridden,
  isOpenGrantSegment,
  objectHasPublicAudience,
} from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr, PUBLIC_TENANTS } from './tenant-identity.ts'
import { foldStatus, outcomeIsRedirect } from './typed-outcome.ts'

/** A hyphenated lowercase word path segment (`app-provider`): ASCII `a-z` and >= 1 `-` only, no digit, never an opaque id. */
const kebabWord = (s: string): boolean =>
  s.includes('-') && [...s].every(c => c === '-' || (c >= 'a' && c <= 'z'))

/** RFC 6265 §4.1.1 cookie-name `token` (RFC 9110 tchar): no separator, space or control character. */
const cookieName = (n: string): boolean =>
  n.length > 0 &&
  [...n].every(
    c =>
      (c >= '0' && c <= '9') ||
      (c >= 'a' && c <= 'z') ||
      (c >= 'A' && c <= 'Z') ||
      "!#$%&'*+-.^_`|~".includes(c),
  )

/**
 * DJ-RG S1: the request's credential plane is ONLY a broker-stamped guest jar: `unbound` custody, no attested custody
 * header, >= 1 wire atom and every atom a sealed guest cookie (`guestAtomHmacs`), no principal credential header but
 * `Cookie`, and every request cookie (well-formed, uniquely named) attested as one of those atoms.
 */
function guestJarOnly(ex: OracleExchangeLike, f: FactExchange): boolean {
  const c = f.wireAuthCustody
  if (
    c === null ||
    c.hostPersonaBinding.kind !== 'unbound' ||
    (ex.attestedAuthHeaders?.length ?? 0) !== 0 ||
    f.attestedAuthHeaders.length !== 0 ||
    c.wireCredentialAtoms.length === 0
  )
    return false
  const guest = new Set<string>(c.guestAtomHmacs ?? [])
  if (!c.wireCredentialAtoms.every(a => a.carrier === 'cookie' && guest.has(a.valueHmac)))
    return false
  const isAuth = exchangeAuthHeaderPredicate(f)
  if (Object.keys(f.requestHeaders).some(h => isAuth(h) && normStr(h) !== 'cookie')) return false
  const req = wireHeaderValues(f.requestHeaders)
  if (req.malformed) return false
  const names = (req.values.get('cookie') ?? [])
    .flatMap(v => v.split(';'))
    .map(p => p.trim())
    .filter(Boolean)
    .map(p => (p.indexOf('=') > 0 ? p.slice(0, p.indexOf('=')).trim() : ''))
  const atomNames = new Set(c.wireCredentialAtoms.map(a => a.name))
  return (
    names.length > 0 &&
    names.every(cookieName) &&
    new Set(names).size === names.length &&
    names.every(n => atomNames.has(n))
  )
}

/** Broker-attested empty header plane: `unbound` custody with zero wire atoms and no attested custody header. */
const brokerAttestedEmptyUnbound = (ex: OracleExchangeLike, f: FactExchange): boolean =>
  f.wireAuthCustody !== null &&
  f.wireAuthCustody.hostPersonaBinding.kind === 'unbound' &&
  f.wireAuthCustody.wireCredentialAtoms.length === 0 &&
  (ex.attestedAuthHeaders?.length ?? 0) === 0

/**
 * DJ-RG S1: `location` is a deferred login challenge for request `f`: a same-origin, fragment-free target that, past the
 * leading path it shares with the request (a strict prefix: never the requested route itself), is a positional login
 * challenge (`authSinkPathKind`), and one non-empty query value resolves same-origin to exactly the request's own path
 * (no query, no fragment): the server asked the anonymous client to log in and come back, it committed nothing.
 */
function deferredLoginTarget(f: FactExchange, location: string): boolean {
  const base = URL.parse(f.pathAndQuery, f.origin)
  const to = base === null ? null : URL.parse(location, base.href)
  if (base === null || to === null || to.origin !== base.origin || to.hash !== '') return false
  const req = base.pathname.split('/').filter(Boolean),
    dst = to.pathname.split('/').filter(Boolean)
  let k = 0
  while (k < req.length && k < dst.length && req[k] === dst[k]) k++
  if (k >= req.length || authSinkPathKind(`/${dst.slice(k).join('/')}`) !== 'login_challenge')
    return false
  return [...to.searchParams.values()].some(v => {
    const back = v.length > 0 ? URL.parse(v, base.href) : null
    return (
      back !== null &&
      back.origin === base.origin &&
      back.search === '' &&
      back.hash === '' &&
      back.pathname === base.pathname
    )
  })
}

/**
 * SWEEP2-RUN-WIDE-UNATTRIBUTED-GRANT: a hop with no attested seat (persona / tenant empty or public, no credential
 * fingerprint) that sent no credential header on a recorded header plane, as a body-less, query-less safe read (no verb
 * override), answered by a single-`Location` 3xx minting no `Set-Cookie`, seats no principal and commits no grant. R3-05
 * review: no capability to redeem: EVERY path segment (an all-digit / letters-only invite token is one) is route
 * vocabulary an attributed owner-tenant non-prober request also sent. DJ-RG S1: a header plane carrying only a
 * broker-stamped guest jar ({@link guestJarOnly}) qualifies only when the bounce is a deferred login challenge
 * ({@link deferredLoginTarget}); an empty header plane is recorded only under broker `unbound` custody with zero
 * credential atoms (an unattested `{}` stays unrecorded). Anything unreadable fails closed (stays a grant).
 */
export function sessionlessRedirect(
  ex: OracleExchangeLike,
  f: FactExchange,
  ctx: ScopeCtx,
): boolean {
  const cv = ctx.cv,
    res = wireHeaderValues(f.responseHeaders),
    q = cv.query(ex),
    location = res.values.get('location'),
    routeWord = (s: string): boolean =>
      [...ctx.proof, ...ctx.run].some(
        x =>
          x !== ex &&
          !isAnonExchange(x) &&
          normStr(x.actorTenant) === normStr(ctx.owner) &&
          !ctx.proberLike.includes(x) &&
          segsOf(x.path).includes(s),
      ),
    open = (v: string | null | undefined) => !normStr(v) || PUBLIC_TENANTS.has(normStr(v))
  return (
    open(ex.actorPersona) &&
    open(ex.actorTenant) &&
    !ex.credentialFingerprint &&
    (!f.hasAuthHeaders ||
      (guestJarOnly(ex, f) && location?.length === 1 && deferredLoginTarget(f, location[0]!))) &&
    !wireHeaderValues(f.requestHeaders).malformed &&
    (Object.keys(f.requestHeaders).length > 0 || brokerAttestedEmptyUnbound(ex, f)) &&
    isReplaySafeReadMethod(f.method) &&
    !isMethodOverridden(f) &&
    outcomeIsRedirect(foldStatus(f.status)) &&
    !res.malformed &&
    location?.length === 1 &&
    !res.values.has('set-cookie') &&
    q?.length === 0 &&
    cv.request(ex).kind === 'none' &&
    segsOf(ex.path).every(routeWord)
  )
}

/**
 * FIX-C10V16-P0-1 (R3-05): grant `g` by a named third tenant (neither the owner's nor the foreign prober's tenant, not
 * anonymous / public, not the prober persona or credential) only provisions a FRESH principal the prober is not: a REST
 * collection POST (no id-shaped segment but a {@link kebabWord} context root, no open-grant segment / operation, no verb
 * override, empty query) whose readable JSON object body names no public audience and provisions a login (a concrete mailbox
 * plus a body identifier equal to its local part), and whose readable JSON object response mints >= 1 id the request did not
 * send (the created seat). The prober's own traffic (its persona / credential / tenant; never the
 * third tenant's, which `proberSide` folds in) must carry none of the body's non-numeric identifiers (mailboxes, usernames:
 * a login as the new seat), no body value may name the prober persona / tenant, and no own hop may present a non-numeric minted
 * handle anywhere or a minted id under the grant's own collection path. Any unreadable / cut own exchange links everything
 * (fail closed). A grant on an existing object (an id path segment), one without a mailbox recipient (a role / permission /
 * membership edit by id), a public toggle, or a prober-named / prober-redeemed seat still vetoes.
 *
 * DJ-RG S1 owner-tenant parity: the owner tenant's seat creation qualifies too, only when attributed to a named persona that
 * is not the prober's own principal, the prober's own traffic attests its mailbox (`proberMailboxSeen`: a seat the body
 * names can then be told apart from the prober's), and no route segment carries an action verb (`ACTION_SEG_RE`).
 */
export function freshSeat(g: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean {
  const t = normStr(g.actorTenant),
    segs = segsOf(g.path),
    req = requestJsonOf(g, ctx.cv),
    r = grantLeaves(g, ctx.cv),
    query = ctx.cv.query(g),
    json = req?.json
  const plain = (v: unknown): v is object => !!v && typeof v === 'object' && !Array.isArray(v)
  const own = t === normStr(ctx.owner)
  if (
    !ctx.proberForeign ||
    isAnonExchange(g) ||
    !t ||
    PUBLIC_TENANTS.has(t) ||
    (own &&
      (normStr(g.actorPersona).length === 0 ||
        proberOwnOf(ctx.probe)(g) ||
        !ctx.proberMailboxSeen() ||
        segs.some(s => ACTION_SEG_RE.test(s)))) ||
    t === ctx.proberTenant ||
    f.transport !== 'rest' ||
    f.method.toUpperCase() !== 'POST' ||
    isMethodOverridden(f) ||
    segs.some(s => (idSeg(s) && !kebabWord(s)) || isOpenGrantSegment(s)) ||
    isOpenGrantSegment(f.opId) ||
    query === null ||
    query.length > 0 ||
    !req ||
    req.form !== undefined ||
    !plain(json) ||
    objectHasPublicAudience(json) ||
    r === null ||
    ctx.cv.response(g) === null ||
    !plain(g.responseJson)
  )
    return false
  const boxes = [...r].filter(mailbox),
    named = [...r].filter(v => idValue(v) && !allDigits(v))
  const minted: Leaves = { vals: new Set(), truncated: false }
  addLeaves(g.responseJson, minted)
  const fresh = [...minted.vals].filter(v => idValue(v) && !r.has(v))
  // A provisioned login: a body identifier equal to a mailbox's local part (an email-only invite stays a veto: an alias of the
  // prober may accept it with an out-of-band token).
  const login = boxes.some(m => r.has(m.slice(0, m.indexOf('@'))))
  if (minted.truncated || !login || fresh.length === 0) return false
  if (
    [...r].some(v =>
      [ctx.prober, ctx.proberTenant].some(p => p.length > 0 && boundedContains(v, p)),
    )
  )
    return false
  // R3-05 review (P0 3a9f21633e): an all-digit body leaf that is a WHOLE leaf on the prober side (the prober's own numeric
  // principal id in a share / delegate field) may seat the prober beside the fresh login. An owner-tenant hop is never
  // prober-like, so `ctx.proberSide` never holds its own leaves; a third tenant IS folded in, so its side drops `g` alone.
  // A cut side links everything (fail closed).
  // c60-0a3c5e5a90: the shared prober-id sighting covers the unparsed (key / non-JSON text) and JSON URL planes too.
  const exs = [...ctx.proof, ...(own ? ctx.proberLike : ctx.proberLike.filter(y => y !== g))]
  const proberSide = own ? ctx.proberSide : sideOf(exs, ctx.cv, [ctx.prober])
  const sighted = proberIdSighting(proberSide, exs, ctx.cv)
  if ([...r].some(v => allDigits(v) && sighted(v))) return false
  const mineOf = proberOwnOf(ctx.probe),
    mine = [ctx.probe, ...ctx.proberLike].filter(
      x => mineOf(x) || normStr(x.actorTenant) === ctx.proberTenant,
    ),
    mineSide = sideOf(mine, ctx.cv)
  // R3-05 review: headers are a carrier too (a minted key / cookie / `Basic` login as the seat); a credential the grant's
  // response headers mint (any non-numeric id-shaped piece its request never sent) joins the minted handles.
  const hit = (hs: readonly string[] | null, v: string): boolean =>
      hs === null || hs.some(h => boundedContains(h, v)),
    sentHeads = headerTokens(ctx.cv.fact(g).requestHeaders),
    mintedHeads = headerTokens(ctx.cv.fact(g).responseHeaders)
  if (sentHeads === null || mintedHeads === null) return false
  const keys = [
    ...fresh,
    ...mintedHeads.filter(v => idValue(v) && !allDigits(v) && !r.has(v) && !sentHeads.includes(v)),
  ]
  const heads = (x: OracleExchangeLike, resp: boolean): string[] | null => {
    const rq = headerTokens(ctx.cv.fact(x).requestHeaders),
      rs = resp ? headerTokens(ctx.cv.fact(x).responseHeaders) : []
    return rq === null || rs === null ? null : [...rq, ...rs]
  }
  if (named.some(v => linked(mineSide, v) || mine.some(x => hit(heads(x, true), v)))) return false
  return !mine.some(x => {
    const xs = segsOf(x.path),
      underGrant = xs.length > segs.length && segs.every((s, i) => xs[i] === s),
      sent = requestLeaves(x, ctx.cv),
      presented = heads(x, false)
    return keys.some(v =>
      allDigits(v)
        ? underGrant && (xs.includes(v) || sent === null || sent.has(v))
        : xs.includes(v) ||
          sent === null ||
          sent.has(v) ||
          hit(presented, v) ||
          linked(sideOf([x], ctx.cv), v),
    )
  })
}

/**
 * c60-0a3c5e5a90: did the prober side (`side`, read from `exs`) see id `id` on ANY plane? Shared by `freshSeat` and the
 * nested grant-object read linkage, so no caller matches whole parsed scalar leaves alone. Three planes:
 *   1. a WHOLE parsed scalar leaf (path segment / JSON / query / form value) of `side`;
 *   2. the raw text the side never parses into scalars (pmr-8f2580029e5e): every query key, every request / response
 *      JSON object key, a non-JSON request body, a non-JSON or duplicate-key response (raw and percent-decoded), matched
 *      by bounded text;
 *   3. a JSON string that is a URL (an absolute `http(s):` URL or a whitespace-free root-relative path): a whole
 *      percent-decoded path segment, a bounded query key, or a whole query value. Prose (`joined 4 days ago`) and
 *      timestamps carry neither a scheme nor a leading `/`, so a digit inside them never links.
 * A cut side or a JSON value too deep to enumerate sights every id (fail closed).
 */
export function proberIdSighting(
  side: Side,
  exs: readonly OracleExchangeLike[],
  cv: ScopeCustody,
): (id: string) => boolean {
  const texts = unparsedTexts(exs, cv),
    urls = texts === null ? null : jsonUrlPlanes(exs, cv)
  if (side.leaves.truncated || texts === null || urls === null) return () => true
  return id =>
    side.leaves.vals.has(id) ||
    texts.some(t => boundedContains(t, id)) ||
    urls.vals.has(id) ||
    urls.keys.some(k => boundedContains(k, id))
}

/**
 * pmr-8f2580029e5e: the raw text `sideOf` holds but never parses into whole scalar leaves: every query / form key, every
 * request / response JSON object key, a non-JSON request body, and a non-JSON or duplicate-key response (raw and
 * percent-decoded). `null` when a JSON key walk is too deep to enumerate (the caller links everything: fail closed).
 */
function unparsedTexts(exs: readonly OracleExchangeLike[], cv: ScopeCustody): string[] | null {
  const out: string[] = []
  for (const ex of exs) {
    const body = cv.request(ex),
      response = cv.response(ex)
    for (const [k] of cv.query(ex) ?? []) out.push(k)
    const json = body.kind === 'wire' ? body.json : undefined
    for (const node of [json, ex.responseJson])
      if (node !== undefined && keysOf(node, out) === null) return null
    const raw = [body.kind === 'wire' && json === undefined ? body.text : '']
    // R3-05 review: a duplicate-key / invalid response shadows raw values its parsed `responseJson` never holds.
    if (
      ex.responseJson === undefined ||
      (response && parseWireJsonText(response).kind !== 'unique')
    )
      raw.push(response ?? '')
    for (const t of raw) if (t) out.push(t, percentDecode(t))
  }
  return out
}

/** Whole-segment / whole-value (`vals`) and bounded-text (`keys`) ids of URL-shaped JSON strings. */
interface UrlPlanes {
  readonly vals: Set<string>
  readonly keys: string[]
}
/** Every string of a decoded JSON value; `false` when deeper than the kernel JSON walk depth (fail closed). */
function jsonStringsOf(node: unknown, out: string[], d = 0): boolean {
  if (typeof node === 'string') {
    out.push(node)
    return true
  }
  if (!node || typeof node !== 'object') return true
  if (d > KERNEL_JSON_WALK_MAX_DEPTH) return false
  return Object.values(node as Record<string, unknown>).every(v => jsonStringsOf(v, out, d + 1))
}
const absoluteHttp = (s: string): boolean => {
  const l = s.slice(0, 8).toLowerCase()
  return l.startsWith('http://') || l.startsWith('https://')
}
/** A whitespace-free root-relative path (`/api/v1/roles/4`). */
const rootRelative = (s: string): boolean => s.startsWith('/') && [...s].every(c => c.trim() === c)
/** The URL planes of every request / response JSON string; `null` when a JSON value is too deep (fail closed). */
function jsonUrlPlanes(exs: readonly OracleExchangeLike[], cv: ScopeCustody): UrlPlanes | null {
  const planes: UrlPlanes = { vals: new Set(), keys: [] }
  for (const ex of exs) {
    const body = cv.request(ex),
      strs: string[] = []
    for (const node of [body.kind === 'wire' ? body.json : undefined, ex.responseJson])
      if (!jsonStringsOf(node, strs)) return null
    for (const s of strs) {
      if (!absoluteHttp(s) && !rootRelative(s)) continue
      const u = URL.parse(s, 'http://a.invalid')
      if (u === null) continue
      for (const seg of percentDecode(u.pathname).split('/')) if (seg) planes.vals.add(normStr(seg))
      for (const [k, v] of u.searchParams) {
        planes.keys.push(k)
        if (v) planes.vals.add(normStr(v))
      }
    }
  }
  return planes
}

/** DJ-RG S1: a run-wide grant hop that seats nobody the prober could be (a session-less bounce or a fresh seat). */
export const inertRunHop = (ex: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean =>
  sessionlessRedirect(ex, f, ctx) || freshSeat(ex, f, ctx)
