/**
 * CANARY10-READ-MODE-HTML-ANCHOR R3-05: `tenancy_canary` read-mode binding of a server-rendered victim create through the
 * owner's own HTML show page (`tenancy-created-id.ts` `nonEchoingCreatedBinding`), plus the pure path / query helpers the
 * PRG HTML bindings share. A form create answering HTML, or a redirect naming no id, carries no server-declared id; the
 * owner's later page at a concrete object path echoing the canary anchors that path's ONE templated id, and only when it is
 * fresh (first named by the create), owner-exclusive in the transcript, and exactly the object the read probe addresses.
 * Callers pass the host-ordered owner lineage and the foreign-sighting veto (this module never compares `seq`). It also holds
 * the host order, owner credential lineage, sealed response planes, foreign-sighting veto and PRG object helpers
 * (1a collection `Location`, C10V4 chained fill) that `tenancy-created-id.ts` builds its PRG / HTML bindings from.
 */
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  bindEvidence,
  operationRequirement,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
} from '../support/typed-outcome.ts'
import {
  type CompoundSwapPorts,
  compoundTenantParentSwap,
  exactTargetRefusals,
} from '../support/planted-row-target.ts'
import { responseLeaf } from './tenancy-context-swap.ts'
import { tenantRefSegmentsMatch } from '../support/tenancy-context-helpers.ts'
import {
  PRG_STATIC_SEGMENT_RE,
  exchangeMentions,
  exchangeShowsMention,
  extractPrgRedirectId,
  idSeenBefore,
  POST_CHILD_SCOPE,
  sealFactTranscript,
  sealedRequestBody,
  sharedPrgIdScope,
} from './tenancy-location-id.ts'
import { pathSegments, sameOwner, sameSegments } from './tenancy-peer-denial-witness.ts'
import { PUBLIC_TENANTS, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import { ambiguousTarget, requestContainsLiteral } from '../support/tenancy-visibility-helpers.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { oracleFactId, type OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'

/**
 * C60: host custody order of `g`'s facts through one sealed legacy host-window view: `a` surely completed before `b`
 * was sent. Unsealed, shadowed-duplicate, tied, straddling, mixed- or malformed-stamp pairs never precede (fail closed).
 */
export function hostOrder(g: EvidenceFactGraph): (a: FactExchange, b: FactExchange) => boolean {
  const v = sealFactTranscript([...g.exchangesById.values()])
  const ref = (f: FactExchange) => {
    const r = g.exchangesById.get(f.exchangeId) === f ? v?.ref(f.exchangeId) : undefined
    return r && !('kind' in r) ? r : null
  }
  return (a, b) => {
    const [ra, rb] = [ref(a), ref(b)]
    return !!v && !!ra && !!rb && v.order(ra, rb) === 'before'
  }
}
/** C10V4: a short decimal id (`8`) that collides with counts, sizes, statuses and page numbers in unrelated fields. */
const isShortDecimalId = (id: string): boolean =>
  id.length >= 1 && id.length <= 3 && [...id].every(c => c >= '0' && c <= '9')
const ID_KEY_TAIL_RE = /(?:ids?|pk)$/
const isIdKey = (k: string): boolean => ID_KEY_TAIL_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
/**
 * A whole-token `needle` (lowercased) as a URL path segment (`/8` then a non-id character), as the value of an id-named key
 * (`"id": 8`, `"savingsId":"8"`, `"pk": 8`, `data-id="8"`, `ids=[8`: the key ends in `id` / `ids` / `pk`, then 1-6 non-word
 * separator characters), or (R3-05 review) in a `key=value` / markup attribute value position (`?account=8`, `account=8`,
 * `<option value="8">`, `<input name="account_id" value="8">`: a query / form pair or a form control naming an object to the
 * principal). Linear: one bounded look-behind window per occurrence.
 */
function shortIdScan(hay: string, needle: string, idKeyOnly: boolean): boolean {
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    if (/[a-z0-9_-]/.test(hay[i + needle.length] ?? ' ') || /[a-z0-9_-]/.test(hay[i - 1] ?? ' '))
      continue
    const w = hay.slice(Math.max(0, i - 12), i)
    if (/(?:ids?|pk)\W{1,6}$/.test(w)) return true
    if (!idKeyOnly && (hay[i - 1] === '/' || /=\s*["']?$/.test(w))) return true
  }
  return false
}
const shortIdContains = (hay: string, needle: string): boolean => shortIdScan(hay, needle, false)
/** The id-key plane of {@link shortIdContains} alone (`"id": 8`, `project_id=8`, `data-id="8"`, `ids=[8`). */
const shortIdKeyContains = (hay: string, needle: string): boolean => shortIdScan(hay, needle, true)
/** An id-named key (any depth) whose scalar, or scalar array element, is `id`; fail-closed past depth 8. */
const idKeyHolds = (n: unknown, id: string, d = 0): boolean =>
  d > 8 ||
  (!!n &&
    typeof n === 'object' &&
    Object.entries(n).some(
      ([k, v]) =>
        (isIdKey(k) &&
          [v]
            .flat()
            .some(
              x => (typeof x === 'string' || typeof x === 'number') && String(x).trim() === id,
            )) ||
        idKeyHolds(v, id, d + 1),
    ))
/**
 * `f` names `id` (veto reading: an unobservable plane counts). A long id: any whole-token mention in any plane. C10V4: a
 * short decimal id ({@link isShortDecimalId}) only on its URL / id-key / value planes ({@link shortIdContains} over every plane,
 * plus id-keyed JSON arrays and id-named headers of the request and response), so `"count": 8` or `Content-Length: 8` never
 * names object `8`.
 */
export function namesId(f: FactExchange, id: string): boolean {
  if (!isShortDecimalId(id)) return exchangeMentions(f, id, 'all', boundedContains)
  return exchangeMentions(f, id, 'all', shortIdContains) || idKeyNamesShortId(f, id)
}
/**
 * The id-key planes of {@link namesId} for a short decimal id: id-keyed JSON of the request and response, id-named headers
 * (`X-Account-Id: 8`), and id-key positions in any plane ({@link shortIdKeyContains}).
 */
function idKeyNamesShortId(f: FactExchange, id: string): boolean {
  const v = sealFactTranscript([f]),
    r = v?.ref(f.exchangeId),
    req = v && r && !('kind' in r) ? sealedRequestBody(v, f)?.json : undefined
  return (
    exchangeMentions(f, id, 'all', shortIdKeyContains) ||
    [req, f.responseJson].some(n => idKeyHolds(n, id)) ||
    [f.requestHeaders, f.responseHeaders].some(h => idKeyHolds(h, id))
  )
}
/**
 * A named non-owner principal named `id` ({@link namesId}) not provably after the probe (host order: a tie / straddle counts;
 * the prober's own same-id object; C62: a peer that saw it is entitled).
 */
export function foreignSighting(
  g: EvidenceFactGraph,
  owner: FactExchange,
  pf: FactExchange,
  id: string,
  denials: ReadonlySet<FactExchange> = new Set(),
): boolean {
  const before = hostOrder(g)
  return g.exchanges.some(
    e =>
      e !== pf &&
      !before(pf, e) &&
      !denials.has(e) &&
      isNamedTenant(normStr(e.tenant)) &&
      !sameOwner(e, owner) &&
      namesId(e, id),
  )
}

/**
 * DbPlant surface-scoped {@link foreignSighting} of a host-planted pk on the object surface `mates` / `collection`. A long
 * pk reads {@link foreignSighting} unchanged. A short decimal pk ({@link isShortDecimalId}) collides with unrelated page
 * chrome (`tabindex="1"`, `<option value="1">`), so a named non-owner exchange not provably after the probe (and not an
 * `exempt` boundary-denial witness) sights it when it is a route-template mate of the bound pages that names it
 * ({@link namesId}), when any of its planes carries the whole `<collection>/<pk>` URL pair, or when any of its id-key planes
 * names it ({@link idKeyNamesShortId}: a listing's `"id": 1` / `project_id=1` / `data-id="1"`); only the bare value and
 * URL-segment planes are dropped off the surface.
 */
export function foreignSightingOnSurface(
  g: EvidenceFactGraph,
  owner: FactExchange,
  pf: FactExchange,
  id: string,
  surface: { readonly mates: readonly FactExchange[]; readonly collection: string },
  exempt: ReadonlySet<FactExchange>,
): boolean {
  if (!isShortDecimalId(id)) return foreignSighting(g, owner, pf, id, exempt)
  const before = hostOrder(g),
    mates = new Set(surface.mates),
    url = `${surface.collection}/${id}`
  return g.exchanges.some(
    e =>
      e !== pf &&
      !before(pf, e) &&
      !exempt.has(e) &&
      isNamedTenant(normStr(e.tenant)) &&
      !sameOwner(e, owner) &&
      ((mates.has(e) && namesId(e, id)) ||
        exchangeMentions(e, url, 'all', boundedContains) ||
        idKeyNamesShortId(e, id)),
  )
}

export const isStaticTail = (segs: readonly string[]): boolean =>
  segs.every(s => PRG_STATIC_SEGMENT_RE.test(s))
/**
 * PRG-CREATE-SUBPATH: a create `POST` path attesting collection `coll`: exactly `coll`, or `coll` plus ONE digit-free static
 * segment (`POST /projects/new` -> `302 /projects/42`); positional geometry only, the segment's spelling never decides.
 */
export const createsInto = (post: readonly string[], coll: readonly string[]): boolean =>
  sameSegments(post.slice(0, coll.length), coll) &&
  post.length - coll.length <= 1 &&
  isStaticTail(post.slice(coll.length))
/** A digit-bearing, dot- and escape-free id path segment (the `extractPrgRedirectId` id shape). */
export const isIdSegment = (s: string): boolean =>
  /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(s) && /\d/.test(s)
/** Decoded query parameters of a recorded request target; null on a repeated key (ambiguous, fail closed). */
export function queryParams(f: FactExchange): Map<string, string> | null {
  const out = new Map<string, string>(),
    q = f.pathAndQuery.split('#')[0]!.split('?').slice(1).join('?')
  for (const [k, v] of new URLSearchParams(q)) {
    if (out.has(k)) return null
    out.set(k, v)
  }
  return out
}
/** `s` holds none of `chars` (a fragment / query / escape / matrix spelling makes a target ambiguous). */
const free = (s: string, chars: string): boolean => [...chars].every(ch => !s.includes(ch))
const queryTokens = (value: string): string[] => value.split(/[\s,;:|]+/).filter(Boolean)
/**
 * A whole query token naming `id`: exactly `id`, or (PGT-A whole-suffix) a letter-only prefix glued to a digit-led `id`
 * (`id42` names `42`; `142`, `420`, `id420` and `4id42` never do; a letter-led id never takes a prefix: `xab4` is not `ab4`).
 */
const isIdToken = (t: string, id: string): boolean =>
  t === id ||
  (id.charAt(0) >= '0' &&
    id.charAt(0) <= '9' &&
    t.length > id.length &&
    t.endsWith(id) &&
    [...t.slice(0, -id.length)].every(c => c <= 'z' && c.toLowerCase() !== c.toUpperCase()))
/**
 * The probe's one differing query value carries `id` as exactly one whole token ({@link isIdToken}) beside only digit-free
 * static words (`42`, `id 42`, `id:42`, `id42`), and the baseline value never names it (whole token or bounded substring).
 */
export function carriesFreshIdToken(
  d: { readonly value: string; readonly base: string | undefined },
  id: string,
): boolean {
  const toks = queryTokens(d.value),
    base = d.base ?? ''
  return (
    toks.filter(t => isIdToken(t, id)).length === 1 &&
    toks.every(t => isIdToken(t, id) || PRG_STATIC_SEGMENT_RE.test(t)) &&
    !boundedContains(base, id) &&
    !queryTokens(base).some(t => isIdToken(t, id))
  )
}
/**
 * PGT-A attested parent-scope swap: the owner prefix `own` and the probe prefix `prb` (equal length) differ in exactly ONE
 * segment `j`, and each side's segment is a fresh server-minted PRG id ({@link extractPrgRedirectId}, at index `j` below the
 * same leading segments) of exactly one create by that side's principal (`/projects/77/items/4` -> `/projects/55/items/4`):
 * the owner's scope by the create `mf`'s principal, the probe's scope by the prober's principal, host-ordered before the
 * probe. Distinct principals only; neither scope is named by any other named principal not provably after the probe
 * ({@link foreignSighting}: a shared or joined scope never swaps). An unattested segment (a slug, a third principal's
 * scope, a client-chosen id) never swaps.
 */
export function attestedScopeSwap(
  g: EvidenceFactGraph,
  own: readonly string[],
  prb: readonly string[],
  mf: FactExchange,
  pf: FactExchange,
): boolean {
  const diff = own.flatMap((s, i) => (s === prb[i] ? [] : [i]))
  if (own.length !== prb.length || diff.length !== 1 || sameOwner(mf, pf)) return false
  const j = diff[0]!,
    before = hostOrder(g)
  const mint = (who: FactExchange, scope: readonly string[]) => {
    const made = g.exchanges.filter(cf => {
      const prg =
        sameOwner(cf, who) && before(cf, pf) ? extractPrgRedirectId(cf, g.exchanges) : null
      return (
        prg?.index === j &&
        prg.id === scope[j] &&
        sameSegments(prg.segments.slice(0, j), own.slice(0, j))
      )
    })
    return made.length === 1 && !foreignSighting(g, made[0]!, pf, scope[j]!)
  }
  return mint(mf, own) && mint(pf, prb)
}

const CREATE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH'])
const isPage = (f: FactExchange): boolean => (responseLeaf(f) ?? null) === null
/** A `Location` response header of `f` names `id` as a whole token (case-insensitive name, raw value). */
const locationNames = (f: FactExchange, id: string): boolean =>
  Object.entries(f.responseHeaders).some(
    ([k, v]) => k.trim().toLowerCase() === 'location' && boundedContains(v, id),
  )
/**
 * The ONE object the owner's canary pages address, else null. A page is a substantive 2xx non-JSON read on the create's
 * origin echoing the canary whose request never carries it, at a fragment / escape free path whose decoded template has
 * the same length. Its key is its templated segments other than the owner's `tenant_ref` past the leading id / static
 * segments it shares position-for-position with the mint path (VOBM-A inherited mount scope, as in `extractPrgRedirectId`:
 * `POST /en/123/records` -> `/en/123/records/45` keys `45`) when the mint is a `2xx` (a PRG mint's mount scope is judged by
 * the PRG binders alone, so a `Location` they refuse, e.g. a bare mount, stays refused); a page wholly inside the mint path
 * keeps its whole key when it ends on a templated segment (the in-place object competes) and adds nothing when it ends
 * static (the collection). Pages with no key, e.g. a dashboard listing, add nothing. Every keyed page must share ONE key
 * that is a single id-shaped, non-public segment: two show pages echoing the canary (a sidebar), or a two-id path, name no one object. R3-05 review, C60-S6G: uniqueness counts a page
 * whose response may echo the canary (a cut body counts), while only a page the sealed view shows echoing it anchors.
 */
function ownerPageObject(
  mf: FactExchange,
  canary: string,
  reads: readonly FactExchange[],
): { readonly id: string; readonly own: readonly string[]; readonly f: FactExchange }[] | null {
  const post = isHttp2xx(mf.status) ? pathSegments(mf.pathAndQuery) : [] // a PRG mint's scope: the PRG binders'
  const pages = reads.flatMap(f => {
    const tpl = pathSegments(f.pathTemplate),
      own = pathSegments(f.pathAndQuery)
    if (
      !sameOwner(f, mf) ||
      f.origin !== mf.origin ||
      !f.isReadOperation ||
      !isSubstantiveSuccess(f) ||
      !isPage(f) ||
      !exchangeMentions(f, canary, 'response') ||
      requestContainsLiteral(f, canary) ||
      !free(f.pathAndQuery, '%#') ||
      tpl.length !== own.length
    )
      return []
    let p = 0 // VOBM-A: leading segments shared position-for-position with the mint path are inherited scope
    while (
      p < own.length &&
      own[p] === post[p] &&
      (isIdSegment(own[p]!) || isStaticTail([own[p]!]))
    )
      p++
    const ids = (from: number) =>
      own.filter((s, j) => j >= from && /^[:{]/.test(tpl[j]!) && normStr(s) !== normStr(f.tenant))
    // A page wholly inside the mint path is its object (an in-place update: it competes) unless it ends on a static segment.
    const key = p < own.length ? ids(p) : /^[:{]/.test(tpl[p - 1] ?? '') ? ids(0) : []
    return key.length === 0 ? [] : [{ key, own, f }]
  })
  const keys = new Set(pages.map(p => p.key.join('/'))),
    id = pages[0]?.key.length === 1 ? pages[0].key[0]! : ''
  return keys.size !== 1 || !isIdSegment(id) || PUBLIC_TENANTS.has(id.toLowerCase())
    ? null
    : pages.flatMap(p =>
        exchangeShowsMention(p.f, canary, 'response') ? [{ id, own: p.own, f: p.f }] : [],
      )
}
/**
 * C10V2-HTML-ANCHOR-TENANT-PREFIX (J-N1): owner page `f` re-addressed at the probe's path segments `prb`, keeping its own
 * `/` layout and query. Called only once {@link tenantRefSegmentsMatch} holds over equal-length segments, so the ONLY
 * rewritten segment is one spelling the owner's attested `tenant_ref` swapped for the prober's (a slug ref stays literal in
 * the decoded template, unlike a folded numeric one); method, origin, headers, body, and every other segment stay `f`'s.
 */
function rebased(f: FactExchange, prb: readonly string[]): RecordedRequest {
  const raw = f.pathAndQuery,
    at = raw.search(/[?#]|$/),
    parts = raw.slice(0, at).split('/')
  const path = parts.map((s, i) => (s ? prb[parts.slice(0, i).filter(Boolean).length]! : s))
  return { ...f, pathAndQuery: path.join('/') + raw.slice(at) }
}
/**
 * The read-mode HTML-anchor created id, else null (fail closed). Floors, all at once:
 *   - the mint is an authenticated `POST` / `PUT` / `PATCH` non-read whose request carries the canary, answered 2xx or a
 *     same-origin PRG bounce (never a login sink), and the probe a non-JSON read on its origin at an unambiguous target;
 *   - `reads` (the owner's credential-lineage exchanges after the mint, never its FIRST: a flash replay, host-ordered before
 *     the probe) address exactly ONE object id ({@link ownerPageObject}), and the probe reads one of those pages (J-N1:
 *     only the attested owner -> prober `tenant_ref` segment may differ, {@link rebased}, so a static prefix never swaps);
 *   - the id is fresh: neither the create's request nor any exchange recorded at or before it names it ({@link idSeenBefore};
 *     URL-target / path-segment planes only, as a path-addressed object is named by URLs, never by markup values), and no
 *     mutation's `Location` names it unless its own request does (the create's own redirect included: PRG territory);
 *   - no principal other than the owner ever sent the canary, `seen` (a named non-owner principal mentioned the id before
 *     the probe) is false, and no anonymous exchange was served a 2xx on the probe or an anchor path, or a 2xx naming the id.
 */
export function htmlAnchorReadId(
  mf: FactExchange,
  pf: FactExchange,
  w: { readonly victimCanary: string; readonly probeExchange: { readonly path: string } },
  exchanges: readonly FactExchange[],
  reads: readonly FactExchange[],
  seen: (id: string) => boolean,
): string | null {
  const c = w.victimCanary,
    path = w.probeExchange.path
  if (
    !CREATE_METHODS.has(mf.method.toUpperCase()) ||
    mf.isReadOperation ||
    mf.canonicalActor === null ||
    !mf.hasAuthHeaders ||
    !(isHttp2xx(mf.status) || exchangeIsPostRedirectGet(mf)) ||
    mf.hasTypedDenialError ||
    !requestContainsLiteral(mf, c) ||
    !pf.isReadOperation ||
    !isPage(pf) ||
    pf.origin !== mf.origin ||
    ambiguousTarget(path) ||
    path.includes('%')
  )
    return null
  const pages = ownerPageObject(mf, c, reads),
    id = pages?.[0]?.id ?? '',
    segs = pathSegments(path)
  const addressed = (pages ?? []).some(
    ({ own, f }) =>
      segs[own.indexOf(id)] === id &&
      tenantRefSegmentsMatch(own, segs.slice(0, own.length), f, pf) &&
      segs.length === own.length &&
      bindEvidence([operationRequirement(pf, rebased(f, segs))]).bound,
  )
  if (!pages || !addressed) return null
  const anchorPaths = [segs, ...pages.map(p => p.own)]
  // A redirect naming the id is PRG territory (judged first); another one not naming it in its request re-issues it.
  const fresh =
    !exchangeMentions(mf, id, 'request', boundedContains) &&
    !idSeenBefore(mf, exchanges, id, POST_CHILD_SCOPE) &&
    !exchanges.some(
      e =>
        !e.isReadOperation &&
        locationNames(e, id) &&
        !exchangeShowsMention(e, id, 'request', boundedContains),
    )
  const anonServed = (e: FactExchange) =>
    e.isAnonymous &&
    isHttp2xx(e.status) &&
    (anchorPaths.some(p => sameSegments(pathSegments(e.pathAndQuery), p)) ||
      exchangeMentions(e, id, 'response', boundedContains))
  return fresh &&
    !seen(id) &&
    !exchanges.some(e => (!sameOwner(e, mf) && requestContainsLiteral(e, c)) || anonServed(e))
    ? id
    : null
}

/** C60: `f` sealed alone in a legacy host-window `EvidenceView`; null when the seal refuses it (a status-less record). */
export function sealedRef(f: FactExchange) {
  const v = sealFactTranscript([f]),
    r = v?.ref(f.exchangeId)
  return v && r && !('kind' in r) ? { v, r } : null
}
/** `f`'s sealed response wire text: `''` = none recorded; null = unobservable (cut, pre-parsed only, unsealed). */
export function responseText(f: FactExchange): string | null {
  const s = sealedRef(f),
    t = s?.v.rawBodyText(s.r, 'response')
  if (!s || !t) return null
  return 'kind' in t ? (t.suffix === 'envelope_absent' ? '' : null) : s.v.read(t)
}
/** Credit: the sealed response text carries `c`; veto ({@link responseMayCarry}): it does, or it is unobservable. */
export const responseCarries = (f: FactExchange, c: string): boolean =>
  !!responseText(f)?.includes(c)
export const responseMayCarry = (f: FactExchange, c: string) => (responseText(f) ?? c).includes(c)
/** Empty / non-JSON create body: the only create whose id may come from `Location` (any parsed JSON stays on root keys). */
export const isNonJsonCreate = (f: FactExchange): boolean => (responseLeaf(f) ?? null) === null
const setsCookie = (f: FactExchange): boolean =>
  Object.keys(f.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')
/**
 * The owner's exchanges after `mint` on its credential lineage, in host custody order ({@link hostOrder}): same persona + tenant,
 * each with a broker credential fingerprint equal to the previous one, or changed right after a host-observed `Set-Cookie` on it
 * (a per-response cookie-store session). Only exchanges provably before the mint are skipped; the walk stops at the first pair
 * host order does not strictly sequence (tie, straddle, unstamped / unsealed arm), missing fingerprint or unattested change,
 * or at the first exchange some later chain exchange is not provably after. The result carries `mint` (a {@link Lineage}).
 */
export function lineageAfter(
  graph: EvidenceFactGraph,
  mint: FactExchange,
  raw: readonly OracleExchangeLike[],
): Lineage {
  const before = hostOrder(graph),
    seen = new Set<string>(),
    chain: { readonly f: FactExchange; readonly fp: string }[] = []
  for (const x of raw) {
    const k = oracleFactId(x),
      f = graph.exchangesById.get(k)
    if (!f || seen.has(k) || before(f, mint) || !sameOwner(f, mint)) continue
    seen.add(k)
    chain.push({ f, fp: normStr(x.credentialFingerprint) })
  }
  chain.sort((a, b) => (before(a.f, b.f) ? -1 : before(b.f, a.f) ? 1 : 0))
  const out: FactExchange[] = []
  if (chain[0]?.f !== mint || !chain[0].fp) return Object.assign(out, { mint })
  for (let i = 1; i < chain.length; i++) {
    const prev = chain[i - 1]!,
      cur = chain[i]!
    if (!before(prev.f, cur.f) || !cur.fp || (cur.fp !== prev.fp && !setsCookie(prev.f))) break
    // R3-05 C60 review: a comparator sort over a partial order is no linear extension; an owner exchange the walk
    // skipped that is not provably after `cur` may sit inside the lineage (an unattested credential change).
    if (chain.slice(i + 1).some(z => !before(cur.f, z.f))) break
    out.push(cur.f)
  }
  return Object.assign(out, { mint })
}
/** The owner's exchanges after `mint` ({@link lineageAfter}), carrying that mint: the first mutation a {@link flashSlot} walk sees. */
type Lineage = readonly FactExchange[] & { readonly mint: FactExchange }
export const isNonJsonText = (f: FactExchange): boolean => isNonJsonCreate(f) && !!responseText(f)
/** A server-rendered PRG create's object: its id and the owner-readback path segments addressing it (`segments[index] === id`). */
export interface PrgObject {
  readonly id: string
  readonly segments: readonly string[]
  readonly index: number
  readonly lineage: Lineage
  readonly at: FactExchange
}
type OwnerReadback = { readonly f: FactExchange; readonly segs: string[] }
/**
 * `f` renders `c` as a page: a substantive (`2xx`, never a redirect) non-JSON read on a `%#`-free path whose sealed body
 * carries `c` ({@link responseCarries}) that its request does not reflect. The one predicate for both an owner readback
 * ({@link ownerReads}) and the read that consumes a flash slot ({@link flashSlot}), so the consumer is never laxer.
 */
const rendersCanary = (f: FactExchange, c: string): boolean =>
  f.isReadOperation &&
  isSubstantiveSuccess(f) &&
  free(f.pathAndQuery.split('?')[0]!, '%#') &&
  isNonJsonText(f) &&
  responseCarries(f, c) &&
  !requestContainsLiteral(f, c)
/** `f` declares ONE HTML document media type (any doubt: no page, it renders no one-shot session data). */
const isHtmlDocument = (f: FactExchange): boolean => {
  const cts = Object.entries(f.responseHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'content-type',
  )
  const ct = cts.length === 1 ? normStr(cts[0]![1]).split(';', 1)[0]!.trim().toLowerCase() : ''
  return ct === 'text/html' || ct === 'application/xhtml+xml'
}
/** `e` is the page mutation `m`'s PRG redirect lands on: its `302` / `303` single same-origin `Location`, exactly. */
const prgLanding = (m: FactExchange, e: FactExchange): boolean => {
  const loc = exchangeIsPostRedirectGet(m) ? exchangeNamesCreatedLocation(m) : null
  return (
    loc !== null &&
    e.origin === m.origin &&
    loc.target.hash === '' &&
    loc.target.pathname + loc.target.search === e.pathAndQuery
  )
}
/**
 * `lineage[i]` sits in a flash slot: since the last owner mutation `m` on the lineage (a multi-step commit, a canary write; else
 * the lineage's `mint`), no HTML page on its origin that is EITHER `m`'s own PRG landing ({@link prgLanding}) OR an earlier
 * render of `lineage[i]`'s exact page has rendered `c` ({@link rendersCanary}). One-shot session data stays pending until a
 * page renders it, and a canary echo alone never proves that it did (durable data renders it too). Only two reads provably
 * leave it rendered: the landing the app redirected the mutation to, or the same page shown twice (if its first render showed
 * the flash, the flash is gone; if it did not, the page never shows it). A canary-free, unobservable, redirect / non-`2xx`,
 * JSON / CSV / plain-text / feed, request-reflected or other-page read (a partial, a listing row) never consumes it (R3-05 P0
 * 57ea790a06 / d9ed37ab26 / 4f9b0c1f25 / 856c2266a0 / 9c0a4c80b8 / f2f058d653). A flash slot never anchors an id binding
 * readback nor the delete bracket's durability claim.
 */
const flashSlot = (lineage: Lineage, i: number, c: string): boolean => {
  const f = lineage[i]!
  let k = i - 1
  while (k >= 0 && lineage[k]!.isReadOperation) k--
  const m = k < 0 ? lineage.mint : lineage[k]!
  return !lineage
    .slice(k + 1, i)
    .some(
      e =>
        e.origin === f.origin &&
        isHtmlDocument(e) &&
        rendersCanary(e, c) &&
        (prgLanding(m, e) || e.pathAndQuery === f.pathAndQuery),
    )
}
/**
 * {@link ownerReads}: the anchoring readbacks (never a {@link flashSlot}) carrying `sightings`, EVERY owner lineage read on the
 * origin rendering the canary (flash slots included). An ambiguity veto reads `sightings`, so a stricter flash-slot consumer
 * only ever removes anchors, never a competing sighting (R3-05 P0 16490713db).
 */
type OwnerReads = readonly OwnerReadback[] & { readonly sightings: readonly OwnerReadback[] }
/** Owner lineage reads (never a {@link flashSlot}) on `mf`'s origin echoing `c` in a non-JSON body. */
export const ownerReads = (mf: FactExchange, lineage: Lineage, c: string): OwnerReads => {
  const seen = lineage.flatMap((f, i) =>
    f.origin === mf.origin && rendersCanary(f, c)
      ? [{ r: { f, segs: pathSegments(f.pathAndQuery) }, i }]
      : [],
  )
  const anchors = seen.filter(s => !flashSlot(lineage, s.i, c)).map(s => s.r)
  return Object.assign(anchors, { sightings: seen.map(s => s.r) })
}
/**
 * C10V4 chained PRG: the canary write `mf` (`POST /articles/42`, a `2xx` or PRG bounce) fills the object ONE canary-free create
 * of the same principal minted by PRG redirect ({@link extractPrgRedirectId}: `POST /articles -> 302 /articles/42/edit`): the
 * create precedes `mf` in host order, `mf` sits on the create's credential lineage ({@link lineageAfter}) and its request path
 * is the `Location`'s id prefix plus static segments. The readback is an owner lineage read ({@link ownerReads}) of an id-bearing
 * `Location` prefix host-ordered after `mf`, and no other principal (anonymous included) named the id ({@link namesId}) at
 * any point not provably after that readback.
 */
export function filledPrgObject(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  raw: readonly OracleExchangeLike[],
  c: string,
): PrgObject | null {
  const before = hostOrder(graph),
    fill = pathSegments(mf.pathAndQuery)
  if (
    mf.isReadOperation ||
    mf.hasTypedDenialError ||
    !(isHttp2xx(mf.status) || exchangeIsPostRedirectGet(mf))
  )
    return null
  const made = graph.exchanges.flatMap(cf => {
    if (
      cf === mf ||
      !sameOwner(cf, mf) ||
      !before(cf, mf) ||
      requestContainsLiteral(cf, c) ||
      responseMayCarry(cf, c)
    )
      return []
    const prg = extractPrgRedirectId(cf, graph.exchanges),
      i = prg?.index ?? -1
    return prg &&
      fill[i] === prg.id &&
      sameSegments(fill.slice(0, i), prg.segments.slice(0, i)) &&
      isStaticTail(fill.slice(i + 1))
      ? [{ cf, prg }]
      : []
  })
  const { cf, prg } = made.length === 1 ? made[0]! : { cf: null, prg: null }
  if (!cf || !prg) return null
  const lineage = lineageAfter(graph, cf, raw)
  const at = ownerReads(cf, lineage, c).find(
    r =>
      before(mf, r.f) &&
      r.segs.length > prg.index &&
      sameSegments(r.segs, prg.segments.slice(0, r.segs.length)),
  )?.f
  if (
    !at ||
    !lineage.includes(mf) ||
    graph.exchanges.some(e => !sameOwner(e, mf) && !before(at, e) && namesId(e, prg.id))
  )
    return null
  return { ...prg, at, lineage }
}
/**
 * 1a: a PRG create whose `302` / `303` `Location` names a collection (same-origin, single, fragment / escape free, digit-free static
 * segments past the leading ones it shares position-for-position with the `POST` path: inherited scope, `POST
 * /en/123/items/save -> /en/123/items/`). Binds the ONE distinct id among the owner's lineage readbacks of a show path below it
 * (exactly one digit-bearing id segment amid digit-free static ones, `/en/123/items/view/7/`): the create request never names
 * it, and no exchange at or before the create mentions it
 * ({@link idSeenBefore}: URL targets only when the collection is the `POST` path; a sidebar echoing the canary is not the object).
 */
export function collectionLocationObject(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  reads: OwnerReads,
): { id: string; segments: readonly string[]; index: number; at: FactExchange } | null {
  if (
    mf.transport !== 'rest' ||
    mf.method.toUpperCase() !== 'POST' ||
    mf.isReadOperation ||
    mf.hasTypedDenialError ||
    !exchangeIsPostRedirectGet(mf)
  )
    return null
  const loc = exchangeNamesCreatedLocation(mf),
    path = loc?.target.pathname ?? ''
  if (
    !loc ||
    loc.target.hash !== '' ||
    path.includes('%') ||
    path.includes('//') ||
    loc.request.pathname.includes('%') ||
    loc.request.pathname.includes('//')
  )
    return null
  const base = path.split('/').filter(Boolean),
    n = base.length,
    post = loc.request.pathname.split('/').filter(Boolean)
  let p = 0 // PGT-A: the leading segments the `Location` shares with the `POST` path are inherited scope
  while (p < post.length && p < n && base[p] === post[p]) p++
  const scope = (s: string): boolean => isIdSegment(s) || isStaticTail([s])
  // A collection Location must still end on a digit-free static collection segment (never a bare mount/object id).
  if (
    n === 0 ||
    !base.slice(0, p).every(scope) ||
    !isStaticTail(base.slice(p)) ||
    !isStaticTail(base.slice(-1))
  )
    return null
  // The ONE id segment of a show path below the collection, amid only digit-free static words (-1: none / ambiguous).
  const idAt = (segs: readonly string[]): number => {
    if (segs.length <= n || !sameSegments(segs.slice(0, n), base)) return -1
    const tail = segs.slice(n),
      ids = tail.flatMap((s, i) => (isIdSegment(s) ? [i] : []))
    return ids.length === 1 && isStaticTail(tail.filter((_, i) => i !== ids[0])) ? n + ids[0]! : -1
  }
  // R3-05 P0 16490713db: the veto, the one-distinct-id test and custody read every sighting (flash slots included); only a
  // non-flash anchor binds, so a stricter flash-slot consumer never drops a competing id.
  const below = reads.sightings.filter(
    r => r.segs.length > n && sameSegments(r.segs.slice(0, n), base),
  )
  const hits = below.flatMap(r => {
    const k = idAt(r.segs)
    return k < 0 ? [] : [{ r, k }]
  })
  // Any id-bearing read below the collection that fails `idAt` (e.g. a two-id path echoing the canary) fails closed.
  if (below.some(r => r.segs.slice(n).some(isIdSegment) && idAt(r.segs) < 0)) return null
  const hit = hits.find(h => reads.includes(h.r))
  if (!hit || new Set(hits.map(h => h.r.segs[h.k])).size !== 1) return null
  const id = hit.r.segs[hit.k]!
  const custody = sharedPrgIdScope(
    loc.request.pathname,
    hits.map(h => [h.r.segs, h.k] as const),
  )
  const earlier = idSeenBefore(mf, graph.exchanges, id, custody)
  return earlier || exchangeMentions(mf, id, 'request', boundedContains)
    ? null
    : { id, segments: hit.r.segs, index: hit.k, at: hit.r.f }
}
/**
 * A bound W10 created-object id; `holds`: a readback record is that object carrying a canary. `collection`: the read probe lists
 * it (tenant-selector / query-carried id), judged as a collection read (B10a audience witness).
 */
export interface CreatedObjectBinding {
  readonly id: string
  readonly holds: (fact: FactExchange, id: string, canary: string) => boolean
  readonly collection: boolean
}
/** The `tenancy_canary` input fields the W10 / server-rendered PRG / HTML bindings read (the raw broker transcript). */
export interface PrgBindingInput {
  readonly mode: string
  readonly victimCanary: string
  readonly beforeReadExchange?: OracleExchangeLike
  readonly victimSetupExchange?: OracleExchangeLike
  readonly attackerBaselineExchange?: OracleExchangeLike
  readonly probeExchange: OracleExchangeLike
  readonly afterReadExchange?: OracleExchangeLike
  readonly transcript?: readonly OracleExchangeLike[]
}
/** J-N1b: an owner non-JSON read after the probe echoes the mutation canary no owner-tenant exchange sent and no third principal saw. */
export const htmlReadbackHolds =
  (
    graph: EvidenceFactGraph,
    owner: FactExchange,
    pf: FactExchange,
    segs: readonly string[],
    id: string,
  ) =>
  (f: FactExchange, fid: string, canary: string): boolean =>
    fid === id &&
    sameOwner(f, owner) &&
    hostOrder(graph)(pf, f) &&
    f.origin === owner.origin &&
    f.isReadOperation &&
    isSubstantiveSuccess(f) &&
    isNonJsonText(f) &&
    free(f.pathAndQuery.split('?')[0]!, '%#') &&
    sameSegments(pathSegments(f.pathAndQuery), segs) &&
    responseCarries(f, canary) &&
    !graph.exchanges.some(
      e =>
        (normStr(e.tenant) === normStr(owner.tenant) && requestContainsLiteral(e, canary)) ||
        (!sameOwner(e, owner) && !sameOwner(e, pf) && exchangeMentions(e, canary, 'response')),
    )
/**
 * J-N2 `write`/`delete` binding for an HTML / text victim-seed before-read: an owner substantive 2xx read after the mint (never its
 * FIRST exchange after it: a flash replay) echoing the canary in a non-JSON body, request never carrying it. The probe path is its
 * `tenant_ref`-equivalent ({@link tenantRefSegmentsMatch}) path plus static segments; the id is the ONE shared templated segment
 * that is not the owner's `tenant_ref`; no {@link foreignSighting}; the after-read holds the mutation canary ({@link htmlReadbackHolds}).
 */
export function htmlSeedPathBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput,
): CreatedObjectBinding | null {
  const b = w.beforeReadExchange,
    p = w.probeExchange,
    mf = graph.exchangesById.get(mintKey),
    bf = b && graph.exchangesById.get(oracleFactId(b)),
    pf = graph.exchangesById.get(oracleFactId(p)),
    before = hostOrder(graph)
  if (
    (w.mode !== 'write' && w.mode !== 'delete') ||
    !mf ||
    !bf ||
    !pf ||
    !sameOwner(mf, bf) ||
    !before(mf, bf) ||
    !bf.isReadOperation ||
    !isSubstantiveSuccess(bf) ||
    !isNonJsonText(bf) ||
    !responseCarries(bf, w.victimCanary) ||
    requestContainsLiteral(bf, w.victimCanary) ||
    bf.origin !== pf.origin ||
    ambiguousTarget(p.path) ||
    p.path.includes('%') ||
    !free(bf.pathAndQuery, '%#') ||
    !graph.exchanges.some(e => sameOwner(e, mf) && before(mf, e) && before(e, bf))
  )
    return null
  const tpl = pathSegments(bf.pathTemplate),
    own = pathSegments(bf.pathAndQuery),
    segs = pathSegments(p.path),
    n = own.length
  if (
    tpl.length !== n ||
    !tenantRefSegmentsMatch(own, segs.slice(0, n), bf, pf) ||
    !isStaticTail(segs.slice(n))
  )
    return null
  const at = own.flatMap((s, j) =>
    /^[:{]/.test(tpl[j]!) && s === segs[j] && normStr(s) !== normStr(bf.tenant) ? [s] : [],
  )
  const id = at.length === 1 ? at[0]! : null
  if (id === null || !isIdSegment(id) || PUBLIC_TENANTS.has(id.toLowerCase())) return null
  return foreignSighting(graph, bf, pf, id)
    ? null
    : { id, holds: htmlReadbackHolds(graph, bf, pf, own, id), collection: false }
}

/**
 * The existing object the in-place update `mf` writes canary `c` onto, else null: `mf` is an authenticated `PATCH` / `POST` /
 * `PUT` non-read carrying `c` on a query-, fragment- and escape-free path, answered `2xx` or a same-origin PRG bounce back to
 * exactly its own path (never a login sink, never elsewhere: a redirect elsewhere is create / PRG territory). The id is the
 * path's LAST templated segment (only static segments after it), id-shaped, the only segment containing it, and neither the
 * owner's tenant ref nor a public tenant.
 */
function inPlaceObject(
  mf: FactExchange,
  c: string,
): { readonly id: string; readonly segs: readonly string[]; readonly idx: number } | null {
  if (
    !CREATE_METHODS.has(mf.method.toUpperCase()) ||
    mf.isReadOperation ||
    mf.canonicalActor === null ||
    !mf.hasAuthHeaders ||
    mf.hasTypedDenialError ||
    !requestContainsLiteral(mf, c) ||
    !free(mf.pathAndQuery, '?#%')
  )
    return null
  const segs = pathSegments(mf.pathAndQuery),
    tpl = pathSegments(mf.pathTemplate)
  const loc = exchangeIsPostRedirectGet(mf) ? exchangeNamesCreatedLocation(mf) : null
  const back =
    loc !== null &&
    loc.target.hash === '' &&
    loc.target.search === '' &&
    sameSegments(pathSegments(loc.target.pathname), segs)
  if (!(isHttp2xx(mf.status) || back) || tpl.length !== segs.length) return null
  const idx = tpl.findLastIndex(s => s.startsWith(':') || s.startsWith('{')),
    id = segs[idx] ?? ''
  return idx < 0 ||
    !isStaticTail(segs.slice(idx + 1)) ||
    !isIdSegment(id) ||
    segs.filter(s => s.includes(id)).length !== 1 ||
    normStr(id) === normStr(mf.tenant) ||
    PUBLIC_TENANTS.has(id.toLowerCase())
    ? null
    : { id, segs, idx }
}

/**
 * VOBM-A in-place seed read (J-N2 `read` sibling of {@link htmlSeedPathBinding}): the victim mint updates an EXISTING object in
 * place, so no fresh-id custody exists; else null (fail closed). ALL must hold:
 *   - the mint is an in-place update of ONE templated path id ({@link inPlaceObject}); no principal but the owner sent the canary;
 *   - the probe is a non-JSON read on the mint's origin at an unambiguous, escape-free target;
 *   - an owner lineage readback ({@link ownerReads}: never a flash slot, so a canary-free PRG landing plus one canary read
 *     never anchors) of exactly the mint's object path renders the canary, host-ordered before the probe;
 *   - the probe reads that object at the exact same target with a named third tenant refused it after the mint
 *     ({@link exactTargetRefusals}), or under a compound tenant-ref (+ parent) swap whose pk slot is the object id and whose
 *     read needs a boundary denial ({@link compoundTenantParentSwap});
 *   - no named non-owner principal sighted the id before the probe ({@link foreignSighting}, the denial witnesses exempt).
 * `ports(pk)`: the caller's wire predicates for object `pk` (the kernel's evidence-binding and status layers).
 */
export function htmlSeedReadBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput,
  ports: (pk: string) => CompoundSwapPorts<FactExchange>,
): CreatedObjectBinding | null {
  const c = w.victimCanary,
    path = w.probeExchange.path,
    mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(w.probeExchange)),
    before = hostOrder(graph)
  if (
    w.mode !== 'read' ||
    !mf ||
    !pf ||
    !pf.isReadOperation ||
    !isNonJsonCreate(pf) ||
    pf.origin !== mf.origin ||
    ambiguousTarget(path) ||
    path.includes('%')
  )
    return null
  const obj = inPlaceObject(mf, c)
  if (!obj || graph.exchanges.some(e => !sameOwner(e, mf) && requestContainsLiteral(e, c)))
    return null
  const raw = [...(w.victimSetupExchange ? [w.victimSetupExchange] : []), ...(w.transcript ?? [])]
  const anchors = ownerReads(mf, lineageAfter(graph, mf, raw), c).filter(
    r => sameSegments(r.segs, obj.segs) && before(r.f, pf),
  )
  const exact = sameSegments(pathSegments(path), obj.segs),
    p = ports(obj.id)
  for (const { f } of anchors) {
    const cs = exact
      ? null
      : compoundTenantParentSwap(graph.exchanges, f, pf, obj.id, 'read', [], p)
    const witnesses = exact
      ? exactTargetRefusals(graph.exchanges, f, pf, mf, p)
      : cs?.idIdx === obj.idx
        ? cs.witnesses
        : null
    if (witnesses && !foreignSighting(graph, mf, pf, obj.id, witnesses))
      return { id: obj.id, holds: () => false, collection: false }
  }
  return null
}
/** Maximal `[A-Za-z0-9_-]` runs of `s` that are id-shaped ({@link isIdSegment}); a char walk, zero regexes. */
function idTokens(s: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of `${s} `) {
    const lo = ch.toLowerCase()
    if ((lo >= 'a' && lo <= 'z') || (ch >= '0' && ch <= '9') || ch === '_' || ch === '-') cur += ch
    else {
      if (isIdSegment(cur)) out.push(cur)
      cur = ''
    }
  }
  return out
}
/**
 * VOBM-2 id-less collection page (`tenancy_canary` read): the victim's canary row is listed on a server-rendered collection
 * page whose URL names no object (`GET /leads/`). The canary itself binds as the listed object with `collection: true`, so
 * the caller still demands the B10a named third-tenant denial of the probe's exact request (`collection_audience_unscoped`).
 * Null (fail closed) unless, all at once:
 *   - the probe is an authenticated `GET` on the mint's origin, query / fragment / escape free, answered a substantive 2xx
 *     non-JSON page whose sealed text shows the canary its request never sent; every path segment is digit-free static and
 *     untemplated or the owner's own `tenant_ref` (R3-05 review: never the prober's `tenant_ref`; a third tenant's denial of
 *     the prober's own-scope URL is plain org membership, never an audience witness for the victim row);
 *   - an owner page anchors it: the read mint itself (a host-planted row) or an owner lineage readback ({@link ownerReads}),
 *     host-ordered before the probe, on the probe's exact path and operation ({@link rebased});
 *   - the prober's own sealed canary-free 2xx page of the identical request is host-ordered before the mint (baseline);
 *   - quiet: no non-read exchange but the mint, not provably before that baseline nor after the probe, may have committed
 *     ({@link mutationMayHaveCommitted}); no non-owner ever sent the canary, no third principal or anonymous exchange was
 *     served it, and no anonymous exchange was served a 2xx of the listing;
 *   - a create mint's sealed request names no id token the prober sighted at or before it ({@link namesId}): the victim never
 *     wrote into a prober-known container (a message to the prober lists in the prober's own inbox).
 */
export function collectionPageBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput,
): CreatedObjectBinding | null {
  const c = w.victimCanary,
    p = w.probeExchange,
    b = w.attackerBaselineExchange,
    mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(p)),
    bf = b && graph.exchangesById.get(oracleFactId(b)),
    before = hostOrder(graph)
  if (w.mode !== 'read' || !mf || !pf || !bf || bf === pf || pf.isAnonymous) return null
  const ownT = normStr(mf.tenant),
    prbT = normStr(pf.tenant)
  const sameRequest =
    bindEvidence([operationRequirement(pf, bf)]).bound && bf.pathAndQuery === pf.pathAndQuery
  const page = (f: FactExchange): boolean =>
    f.origin === pf.origin &&
    f.method.toUpperCase() === 'GET' &&
    f.isReadOperation &&
    isSubstantiveSuccess(f) &&
    isPage(f) &&
    free(f.pathAndQuery, '?#%;')
  if (
    !isNamedTenant(ownT) ||
    !isNamedTenant(prbT) ||
    ownT === prbT ||
    !page(pf) ||
    !page(bf) ||
    ambiguousTarget(p.path) ||
    !free(p.path, '?#%;') ||
    !exchangeShowsMention(pf, c, 'response') ||
    requestContainsLiteral(pf, c) ||
    !sameOwner(bf, pf) ||
    !sameRequest ||
    responseText(bf) === null ||
    responseMayCarry(bf, c) ||
    !before(bf, mf) ||
    !before(bf, pf)
  )
    return null
  const segs = pathSegments(pf.pathAndQuery),
    tpl = pathSegments(pf.pathTemplate)
  const fixed = (i: number): boolean => !tpl[i]!.startsWith(':') && !tpl[i]!.startsWith('{'),
    tenants = new Set(graph.exchanges.map(e => normStr(e.tenant)).filter(isNamedTenant))
  if (
    segs.length === 0 ||
    tpl.length !== segs.length ||
    !segs.every(
      (s, i) =>
        normStr(s) === ownT ||
        (PRG_STATIC_SEGMENT_RE.test(s) && !tenants.has(normStr(s)) && fixed(i)),
    )
  )
    return null
  // The owner's page: exactly the probe's segments (no prober `tenant_ref` swap, R3-05 review).
  const ownerAt = (own: readonly string[]): boolean => sameSegments(own, segs)
  const raw = [w.victimSetupExchange, w.beforeReadExchange, ...(w.transcript ?? [])].filter(
    (x): x is OracleExchangeLike => x !== undefined,
  )
  const reads = mf.isReadOperation
    ? [mf].filter(f => !requestContainsLiteral(f, c) && responseCarries(f, c))
    : ownerReads(mf, lineageAfter(graph, mf, raw), c).map(r => r.f)
  const anchored = reads.some(
    o =>
      sameOwner(o, mf) &&
      page(o) &&
      before(o, pf) &&
      exchangeShowsMention(o, c, 'response') &&
      ownerAt(pathSegments(o.pathAndQuery)) &&
      bindEvidence([operationRequirement(pf, rebased(o, segs))]).bound,
  )
  if (!anchored) return null
  const unquiet = graph.exchanges.some(
    e =>
      e !== mf &&
      !e.isReadOperation &&
      !before(e, bf) &&
      !before(pf, e) &&
      mutationMayHaveCommitted(e),
  )
  const leaked = graph.exchanges.some(
    e =>
      (!sameOwner(e, mf) && requestContainsLiteral(e, c)) ||
      (e !== pf && !sameOwner(e, mf) && !sameOwner(e, pf) && exchangeMentions(e, c, 'response')) ||
      (e.isAnonymous && isHttp2xx(e.status) && sameSegments(pathSegments(e.pathAndQuery), segs)),
  )
  if (unquiet || leaked) return null
  if (!mf.isReadOperation) {
    const body = sealedRef(mf),
      text = body && sealedRequestBody(body.v, mf)?.text
    if (text === null || text === undefined) return null
    const known = (t: string): boolean =>
      graph.exchanges.some(e => sameOwner(e, pf) && !before(mf, e) && namesId(e, t))
    if (idTokens(`${mf.pathAndQuery} ${text}`).some(known)) return null
  }
  return { id: c, holds: () => false, collection: true }
}
/*
 * PEEL-VOBM-PRG-WIZARD (`tenancy_canary`): two server-rendered PRG bindings the single-step PRG create
 * (`prgCreatedObject` in `tenancy-created-id.ts`) cannot express. Both are pure and fail closed on any doubt; every later
 * `tenancy_canary` gate (custody, public / share vetoes, outsider controls, the delete bracket) still runs on the bound id.
 *   - {@link wizardCommitPrgObject}: a multi-step form create. The canary step bounces back to its own route (no id), and the
 *     NEXT owner mutation is ONE canary-free `POST` on that same route whose `302` / `303` names a fresh server-minted id
 *     ({@link extractPrgRedirectId}); a later owner lineage readback (never the commit's own landing page) of
 *     that `Location`'s id page echoes the canary.
 *   - {@link prgHtmlDeleteBinding}: a `delete` probe of a PRG object. The owner before-read reads the object's id-bearing
 *     path; the probe carries the id once, at the owner-path index, under the same collection segment, with a static tail.
 */
/** A REST `POST` PRG bounce of `f` (no typed denial, `ok`) whose single same-origin `Location` path is `f`'s own path. */
function bouncesToOwnRoute(f: FactExchange): boolean {
  if (
    f.transport !== 'rest' ||
    f.method.toUpperCase() !== 'POST' ||
    f.isReadOperation ||
    f.semanticOutcome !== 'ok' ||
    f.hasTypedDenialError ||
    !exchangeIsPostRedirectGet(f)
  )
    return false
  const loc = exchangeNamesCreatedLocation(f)
  return (
    loc !== null &&
    loc.target.hash === '' &&
    sameSegments(pathSegments(loc.target.pathname), pathSegments(f.pathAndQuery))
  )
}

/**
 * Multi-step PRG create, else null. `mf` (the canary step; the caller already required a non-JSON response that never carries
 * the canary and a request that does) bounces to its own route ({@link bouncesToOwnRoute}). The commit `cf` is the FIRST
 * non-read exchange on `mf`'s credential lineage ({@link lineageAfter}); no owner mutation not provably outside `(mf, cf)`
 * exists; `cf` is a canary-free non-JSON `POST` on `mf`'s origin and path whose PRG redirect names a fresh id. The readback
 * is an owner lineage read after `cf` ({@link ownerReads}: never a flash slot such as `cf`'s own landing page)
 * of that `Location`'s id page ({@link idAddressedPage}), and no other principal named the id ({@link namesId})
 * at any point not provably after that readback.
 */
export function wizardCommitPrgObject(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  raw: readonly OracleExchangeLike[],
  c: string,
): PrgObject | null {
  if (!bouncesToOwnRoute(mf)) return null
  const before = hostOrder(graph),
    lineage = lineageAfter(graph, mf, raw),
    cf = lineage.find(f => !f.isReadOperation)
  if (
    !cf ||
    cf.origin !== mf.origin ||
    cf.method.toUpperCase() !== 'POST' ||
    !sameSegments(pathSegments(cf.pathAndQuery), pathSegments(mf.pathAndQuery)) ||
    !isNonJsonCreate(cf) ||
    requestContainsLiteral(cf, c) ||
    responseMayCarry(cf, c) ||
    graph.exchanges.some(
      e =>
        e !== mf &&
        e !== cf &&
        sameOwner(e, mf) &&
        !e.isReadOperation &&
        !before(e, mf) &&
        !before(cf, e),
    )
  )
    return null
  const prg = extractPrgRedirectId(cf, graph.exchanges)
  if (!prg) return null
  // R3-05 P0 d9ed37ab26: `ownerReads` never returns a flash slot, so `cf`'s landing (its flash replay) never binds the id.
  const at = ownerReads(cf, lineage, c).find(
    r => before(cf, r.f) && idAddressedPage(r.segs, prg),
  )?.f
  if (!at || graph.exchanges.some(e => !sameOwner(e, mf) && !before(at, e) && namesId(e, prg.id)))
    return null
  return { ...prg, at, lineage }
}

/** `segs` equals `o`'s `Location` up to the id, carries the id once, then only static segments (`/r/42` or `/r/42/view`). */
export const idAddressedPage = (
  segs: readonly string[],
  o: { readonly id: string; readonly segments: readonly string[]; readonly index: number },
): boolean =>
  sameSegments(segs.slice(0, o.index + 1), o.segments.slice(0, o.index + 1)) &&
  segs.lastIndexOf(o.id) === o.index &&
  isStaticTail(segs.slice(o.index + 1))
/**
 * The probe scope prefix `prb` addresses the owner prefix `own`: equal length, the same collection segment directly before the
 * id, and every other differing position is the attested `tenant_ref` swap ({@link tenantRefSegmentsMatch}) or a scope-id
 * swap (digit-bearing id segments on both sides). Used only for a `delete`, whose bracket proves the owner object went away.
 */
function deleteScopeMatch(
  own: readonly string[],
  prb: readonly string[],
  mf: FactExchange,
  pf: FactExchange,
): boolean {
  return (
    own.length > 0 &&
    own.length === prb.length &&
    own.at(-1) === prb.at(-1) &&
    own.every(
      (s, i) =>
        s === prb[i] ||
        tenantRefSegmentsMatch([s], [prb[i]!], mf, pf) ||
        (isIdSegment(s) && isIdSegment(prb[i]!)),
    )
  )
}

/**
 * `delete` over a PRG object `obj` ({@link wizardCommitPrgObject} or the single-step create), else null. The owner before-read
 * is an owner lineage read of `obj` (never a {@link flashSlot}) host-ordered before the probe: a non-JSON body echoing the
 * canary its request never carries, at `obj`'s id page ({@link idAddressedPage}). The probe carries
 * the id once, at `obj.index`, under a {@link deleteScopeMatch} prefix, then static segments; no other named principal saw
 * the id before the probe ({@link foreignSighting}).
 */
export function prgHtmlDeleteBinding(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  w: PrgBindingInput,
  obj: PrgObject | null,
): CreatedObjectBinding | null {
  const b = w.beforeReadExchange,
    bf = b && graph.exchangesById.get(oracleFactId(b)),
    path = w.probeExchange.path
  if (!obj || !bf || ambiguousTarget(path) || path.includes('%') || pf.origin !== mf.origin)
    return null
  const i = obj.index,
    bfSegs = pathSegments(bf.pathAndQuery),
    segs = pathSegments(path)
  const k = obj.lineage.indexOf(bf)
  // R3-05 P0 57ea790a06: never a flash slot (a landing page echoing one-shot session data the after-read then lacks).
  const ownPath =
    k >= 0 &&
    !flashSlot(obj.lineage, k, w.victimCanary) &&
    hostOrder(graph)(bf, pf) &&
    bf.isReadOperation &&
    isNonJsonText(bf) &&
    responseCarries(bf, w.victimCanary) &&
    !requestContainsLiteral(bf, w.victimCanary) &&
    idAddressedPage(bfSegs, obj)
  const probeAddresses =
    segs[i] === obj.id &&
    segs.indexOf(obj.id) === i &&
    isStaticTail(segs.slice(i + 1)) &&
    deleteScopeMatch(obj.segments.slice(0, i), segs.slice(0, i), mf, pf)
  if (!ownPath || !probeAddresses || foreignSighting(graph, mf, pf, obj.id)) return null
  return { id: obj.id, holds: () => false, collection: false }
}
