/**
 * C54 M3: the server-minted object id a create names ONLY through its `Location` header (`201 Created`, or a `302` /
 * `303` Post-Redirect-Get) when the response carries no JSON record, e.g. `POST /api/resources` -> `201`, empty body,
 * `Location: /api/resources/9f8e7d6c5b4a`. Returns `null` on any doubt:
 *   - the exchange is a REST, non-read, `ok`, non-denied write whose `Location` passes
 *     {@link exchangeNamesCreatedLocation} (single, same-origin, non-auth-sink, resolved against the request URI);
 *   - the resolved target is query/fragment-free and exactly ONE child segment below the request path (a parent / FK
 *     segment, a sibling, or a deeper path never binds), or (`201` only) the same collection's canonical route
 *     (`POST /api/v1/workspaces/ws_1/records` -> `/api/v1/records/<id>`: a leading prefix of the request path, its trailing
 *     static collection segment, the id; see `createdLocationChildId`), with no percent-escapes;
 *   - request-plane non-reflection: the id never appears (case-insensitively, raw or with ASCII URL / JSON / HTML
 *     escapes decoded) in the create's path, query, headers, or body; an opaque binary body counts as a mention
 *     (a client-chosen id is not server-minted). The exchange's own host authority (`127.0.0.1:4411`) is the host origin
 *     plane, never an object mention, so it is blanked from every scanned plane;
 *   - first-appearance custody: the id never appears (same matching) in any request or response plane of an exchange
 *     recorded at or before the create (a redirect to an already-existing object is not a create).
 * Callers must still tie the id to a record carrying the principal_b canary: a fresh static view segment (`/posts/recent`)
 * passes every check above.
 * No slug normalization: the id is the exact raw path segment. Pure, deterministic, zero I/O.
 * `extractPrgRedirectId` is the narrower server-rendered PRG sibling (`POST -> 302 Location: /edit/4/?language=en`): the id may
 * sit before a static action suffix or a query, so custody matches whole id tokens (`boundedContains`), never substrings.
 */
import type { EvidenceView } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { RecordedRequest } from '../support/evidence-binding.ts'
import type { SightingExchange } from '../support/first-sight.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
  foldStatus,
  outcomeIsOk,
} from '../support/typed-outcome.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { sealedBodyText } from '../support/body-presence.ts'
import {
  asciiDecodings,
  exchangeAuthorities,
  exchangeMentions,
  exchangeShowsMention,
  factPrincipalKey,
  htmlTargets,
  jsonText,
  locationValues,
  mentions,
  recordedAtOrBefore,
  requestPlanes,
  sealedAddressRequest,
  sealedBodies,
  type Contains,
  type SealedBodies,
} from '../support/tenancy-wire-primitives.ts'

export {
  exchangeMentions,
  exchangeShowsMention,
  exchangeTouch,
  factPrincipalKey,
  sealedAddressRequest,
  sealedRequestBody,
  sealFactTranscript,
  type MentionPlanes,
  type SealedRequestBody,
} from '../support/tenancy-wire-primitives.ts'

/** `f` as one first-sight ledger row of view `v` (`null` = the seal refused it: unobservable). */
export function sightingExchange(v: EvidenceView, f: FactExchange): SightingExchange | null {
  const ref = v.ref(f.exchangeId)
  if ('kind' in ref) return null
  return { ref, principal: factPrincipalKey(f), request: sealedAddressRequest(v, f) }
}
/**
 * Where an earlier mention of a PRG id names an existing object ({@link idSeenBefore}), from the create's shape
 * ({@link prgIdScope}):
 *   - `post_child`: the id is the segment directly below the `POST`'s own request path (a create into that collection);
 *   - `sibling_create`: the id is a sibling of the `POST`'s digit-free leaf under a shared parent whose last segment is the
 *     digit-free `collection` (`POST /en/123/lead/add/ -> /en/123/lead/3/change/`: a create action beside its members);
 *   - `any_plane`: every other shape.
 */
export type PrgIdScope =
  | { readonly kind: 'any_plane' }
  | { readonly kind: 'post_child' }
  | { readonly kind: 'sibling_create'; readonly collection: string }
export const ANY_PLANE_SCOPE: PrgIdScope = Object.freeze({ kind: 'any_plane' })
export const POST_CHILD_SCOPE: PrgIdScope = Object.freeze({ kind: 'post_child' })
/**
 * First-appearance custody of a PRG id: whether an exchange recorded at or before `ex` mentions `id` under `scope`:
 *   - `post_child`: only URL-target planes count ({@link urlTargetPlanes}), plus the id as a URL path segment in any plane
 *     ({@link pathSegmentContains}): an earlier page linking, embedding, redirecting to or requesting the id still names an
 *     existing object, while markup values and CSS on earlier pages do not;
 *   - `sibling_create`: the id as a member path of the same collection (`/<collection>/<id>` then a non-id character) in any
 *     plane or in any `Location` / HTML target resolved against that exchange's URL (a relative `href="3/change/"` on
 *     `/lead/` counts), plus the id as a whole token in an earlier client-sent query or body (the client knew the object)
 *     or parsed JSON response value (C60-9FFACEE131: a static `POST` leaf such as `/teams/join -> /teams/99/` redirecting
 *     to an object an earlier JSON read already listed names an existing object, never a create; the raw wire text is read,
 *     never only the folded decode). Under a declared `<base>` a relative target counts if any base ending in the
 *     collection lands it on a member. Another collection's
 *     member (`/userprofile/3/`) or a version string (`CPython/3.12`) never vetoes; any earlier `/lead/3` does;
 *   - `any_plane`: every plane, whole id token.
 */
export function idSeenBefore(
  ex: FactExchange,
  exchanges: readonly FactExchange[],
  id: string,
  scope: PrgIdScope,
): boolean {
  return recordedAtOrBefore(ex, exchanges).some(p => {
    switch (scope.kind) {
      case 'post_child':
        return (
          exchangeMentions(p, id, 'url_targets', boundedContains) ||
          exchangeMentions(p, id, 'all', pathSegmentContains)
        )
      case 'sibling_create':
        return collectionMemberSeen(p, id, scope.collection)
      case 'any_plane':
        return exchangeMentions(p, id, 'all', boundedContains)
      default: {
        const never: never = scope
        return never
      }
    }
  })
}
/** The client-authored request planes of `r` beyond its path: the query string, the raw body and its parsed JSON. */
function clientSentPlanes(r: RecordedRequest, b: SealedBodies): (string | null)[] {
  const q = r.pathAndQuery.indexOf('?')
  return [q < 0 ? '' : r.pathAndQuery.slice(q), ...requestPlanes(r, b).slice(1, 3)]
}
/** `sibling_create` custody of {@link idSeenBefore} for one earlier exchange `p`. */
function collectionMemberSeen(p: FactExchange, id: string, collection: string): boolean {
  const member: Contains = (hay, needle) =>
      pathSegmentContains(hay, `${collection.toLowerCase()}/${needle}`),
    b = sealedBodies(p),
    clientSent = clientSentPlanes(p, b)
  return (
    exchangeMentions(p, id, 'all', member) ||
    mentions([...resolvedTargets(p, b), ...baseRelativeTargets(b, collection)], id, member) ||
    mentions([...clientSent, ...jsonReadPlanes(p, b)], id, boundedContains, exchangeAuthorities(p))
  )
}
/**
 * The JSON-read planes of `f`'s response, when the fact graph decoded it as JSON or a `Content-Type` names a JSON media type
 * (a prefix-guarded, NDJSON or oversize listing the parser skipped still lists its ids): the raw wire text, which keeps
 * every repeated key and every number spelling (an int64 id above 2^53), plus the parsed value's serialization. A JSON
 * read the seal cannot hand back losslessly (cut, kept only pre-parsed, opaque) is `null` (a mention: fail closed).
 */
function jsonReadPlanes(f: FactExchange, b: SealedBodies): (string | null)[] {
  const jsonMedia = Object.entries(f.responseHeaders).some(
    ([k, v]) => k.toLowerCase() === 'content-type' && v.toLowerCase().includes('json'),
  )
  return f.responseJson === undefined && !jsonMedia
    ? []
    : [sealedBodyText(b.responseWire), jsonText(f.responseJson)]
}
const UNKNOWN_BASE_ORIGIN = 'http://base.invalid'
/**
 * The base-relative HTML targets of a document that declares a `<base>` (raw or with one escape layer decoded), each
 * resolved under an unknown base that ends in `collection`: the browser resolves them against that base, not the URL
 * {@link resolvedTargets} uses, so `<base href="/lead/">` + `href="3/change/"` names `/lead/3`. An unobservable body or a
 * nested escape layer is `null` (a mention: fail closed); a document without a `<base>` adds nothing.
 */
function baseRelativeTargets(b: SealedBodies, collection: string): (string | null)[] {
  const body = sealedBodyText(b.response)
  if (body === null) return [null]
  const lower = body.toLowerCase(),
    decoded = asciiDecodings(lower)
  if (!lower.includes('<base') && decoded !== null && !decoded.some(d => d.includes('<base')))
    return []
  return htmlTargets(body).flatMap(t => {
    const ds = asciiDecodings(t)
    return ds === null ? [null] : [t, ...ds].map(d => underCollection(d, collection))
  })
}
/**
 * `t` resolved under a base every directory of which is `collection` (`''` when `t` does not depend on the base: an absolute
 * or root-relative target). Sentinel `_` segments (never a collection) deep enough for every `..` of `t` stand in for the
 * base; leading ones left after resolution become one `collection` segment, so the result names `/<collection>/<id>`
 * whenever some base makes the browser land `t` on a member. Linear in `t`.
 */
function underCollection(t: string, collection: string): string {
  const deep = `${UNKNOWN_BASE_ORIGIN}/${'_/'.repeat(t.length + 1)}`
  if (!URL.canParse(t, deep)) return t
  const path = new URL(t, deep).pathname
  if (path === new URL(t, `${deep}_/`).pathname) return ''
  let i = 0
  while (path.startsWith('/_', i) && (path[i + 2] === '/' || i + 2 === path.length)) i += 2
  return `/${collection}${path.slice(i)}`
}
/**
 * The `Location` and HTML `href` / `action` targets of `f` resolved against its own URL, raw and with one escape layer
 * decoded; an unobservable body, a nested escape layer or an unparseable base is `null` (a mention: fail closed).
 */
function resolvedTargets(f: FactExchange, b: SealedBodies): (string | null)[] {
  const base = `${f.origin}${f.pathAndQuery}`
  if (!URL.canParse(base)) return [null]
  const resolve = (t: string): string => (URL.canParse(t, base) ? new URL(t, base).pathname : t)
  const body = sealedBodyText(b.response)
  return [...locationValues(f), ...(body === null ? [null] : htmlTargets(body))].flatMap(t => {
    const ds = t === null ? null : asciiDecodings(t)
    return t === null || ds === null ? [null] : [t, ...ds].map(resolve)
  })
}
/**
 * The id as a whole URL path segment (`/100` then a non-id character) anywhere in a plane: an earlier `src`, script string,
 * `Referer` or text URL addressing `/items/100/` names an existing object whatever markup carries it (R3-05 review).
 */
const pathSegmentContains: Contains = (hay, needle) => {
  const seg = `/${needle}`
  for (let i = hay.indexOf(seg); i >= 0; i = hay.indexOf(seg, i + 1))
    if (!/[A-Za-z0-9_-]/.test(hay[i + seg.length] ?? ' ')) return true
  return false
}
/** The {@link PrgIdScope} of the id at `index` of the `Location` path `segments` for a `POST` to `requestPath`. */
export function prgIdScope(
  requestPath: string,
  segments: readonly string[],
  index: number,
): PrgIdScope {
  const req = requestPath.split('/').filter(Boolean)
  if (index > req.length || !req.slice(0, index).every((s, i) => s === segments[i]))
    return ANY_PLANE_SCOPE
  if (index === req.length) return POST_CHILD_SCOPE
  const leaf = req[index],
    collection = req[index - 1]
  return index === req.length - 1 &&
    collection !== undefined &&
    [leaf, collection].every(s => s !== undefined && PRG_STATIC_SEGMENT_RE.test(s))
    ? { kind: 'sibling_create', collection }
    : ANY_PLANE_SCOPE
}
/**
 * The one {@link PrgIdScope} every `[segments, index]` id site of a `POST` to `requestPath` agrees on; sites disagreeing on
 * kind or collection (or none) fail closed to the widest custody, {@link ANY_PLANE_SCOPE}.
 */
export function sharedPrgIdScope(
  requestPath: string,
  sites: readonly (readonly [segments: readonly string[], index: number])[],
): PrgIdScope {
  const scopes = sites.map(([segs, k]) => prgIdScope(requestPath, segs, k)),
    key = (s: PrgIdScope): string =>
      s.kind === 'sibling_create' ? `${s.kind}:${s.collection}` : s.kind,
    first = scopes[0]
  return first !== undefined && scopes.every(s => key(s) === key(first)) ? first : ANY_PLANE_SCOPE
}

/**
 * The id segment a created `Location` path names for the create's collection, else `null`:
 *   - the direct child of the `POST` path (`POST /api/items` -> `/api/items/<id>`; a deeper path never binds);
 *   - DV7, `201` only: the collection's canonical route, i.e. a leading prefix of the `POST` path, then the `POST`'s trailing
 *     digit-free static collection segment, then the id (`POST /api/v1/workspaces/ws_1/records` -> `/api/v1/records/<id>`).
 *     Another collection segment (`/api/v1/other/<id>`), a prefix the `POST` path does not lead with, an empty segment or a
 *     trailing slash never binds. Every non-reflection and custody check still runs on the id.
 */
function createdLocationChildId(
  created201: boolean,
  requestPath: string,
  targetPath: string,
): string | null {
  const base = requestPath.replace(/\/+$/, '')
  if (targetPath.startsWith(`${base}/`)) {
    const id = targetPath.slice(base.length + 1)
    return id && !id.includes('/') ? id : null
  }
  if (!created201 || targetPath.includes('//') || targetPath.endsWith('/')) return null
  const req = base.split('/').filter(Boolean),
    t = targetPath.split('/').filter(Boolean)
  const k = t.length - 2,
    coll = req.at(-1)
  return coll !== undefined &&
    PRG_STATIC_SEGMENT_RE.test(coll) &&
    k >= 0 &&
    k < req.length - 1 &&
    t[k] === coll &&
    t.slice(0, k).every((s, i) => s === req[i])
    ? t[k + 1]!
    : null
}
/** The single server-minted child id named by `ex`'s created-object `Location`, else `null` (see module doc). */
export function extractServerMintedLocationId(
  ex: FactExchange,
  priorExchanges: readonly FactExchange[],
): string | null {
  if (
    ex.transport !== 'rest' ||
    ex.isReadOperation ||
    ex.semanticOutcome !== 'ok' ||
    ex.hasTypedDenialError
  )
    return null
  const loc = exchangeNamesCreatedLocation(ex)
  if (!loc || loc.target.search !== '' || loc.target.hash !== '') return null
  // `exchangeNamesCreatedLocation` admits only a `201` (folds `ok`) or a `302` / `303` (folds `redirect`).
  const created201 = outcomeIsOk(foldStatus(ex.status))
  const id = createdLocationChildId(created201, loc.request.pathname, loc.target.pathname)
  if (!id || id.includes('%')) return null
  if (exchangeMentions(ex, id, 'request')) return null
  return recordedAtOrBefore(ex, priorExchanges).some(p => exchangeMentions(p, id, 'all'))
    ? null
    : id
}

/** A PRG redirect's id segment: digit-bearing, no dots or escapes. */
const PRG_ID_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/
/** Every other segment of a PRG `Location` (and of the probe's static action suffix): a digit-free static word. */
export const PRG_STATIC_SEGMENT_RE = /^[A-Za-z][A-Za-z_-]*$/
/** The server-minted id a PRG redirect names, and the raw `Location` path segments around it (`segments[index] === id`). */
export interface PrgRedirectId {
  readonly id: string
  readonly segments: readonly string[]
  readonly index: number
}
/**
 * The server-minted object id of a server-rendered `POST -> 302 / 303` create (`Location: /edit/4/?language=en`,
 * `/items/4/edit`), else `null`. Binds a target only, never the created state: callers must still tie the id to an owner
 * readback of that `Location` holding the victim canary. Fails closed unless:
 *   - the exchange is a REST `POST` Post-Redirect-Get (`exchangeIsPostRedirectGet`: `302` / `303`, not a login / SSO sink),
 *     folding `ok`, with no typed denial, whose single `Location` passes {@link exchangeNamesCreatedLocation} (same origin,
 *     comma-free, not duplicated);
 *   - the resolved target has no fragment, no `%` escapes and no empty segment; a query string is allowed. PGT-A fresh-segment
 *     diff: the leading segments it shares position-for-position with the `POST` path are inherited scope (id-shaped,
 *     `POST /en/123/items -> /en/123/items/9876`, `/v1/items -> /v1/items/42`); past them sits exactly ONE digit-bearing
 *     segment (the id, absent from the `POST` path) amid only digit-free static words. A digit segment of the `POST` path
 *     re-appearing elsewhere (`POST /a/1/b -> /c/1/d/9`) is a second candidate and fails closed;
 *   - whole-token request-plane non-reflection: the id never appears as a whole id token (`boundedContains`, raw or with
 *     one layer of ASCII escapes decoded, case-insensitive) in the create's origin, path, query, headers or body;
 *   - whole-token first-appearance custody ({@link idSeenBefore}): the id never appears in any request or response plane of an
 *     exchange recorded at or before the create (`POST /teams/join -> 302 /teams/99` names an existing object, never a
 *     create). When the id is the segment directly below the `POST` path (`POST /items/ -> 302 /items/100/`), only earlier
 *     URL targets count (request targets, `Location` headers, JSON values, HTML `href` / `action`), so an earlier
 *     `<option value="100">` or `width: 100%` never vetoes, while an earlier link to or request of `/items/100/` still does. A
 *     sibling create (`POST /en/123/lead/add/ -> 302 /en/123/lead/3/change/`) scopes custody to the same collection's
 *     member paths ({@link PrgIdScope}): an earlier `/userprofile/3/` never vetoes, an earlier `/lead/3/` still does;
 *   - single-mint custody: no OTHER recorded exchange (any principal, any `seq`) has a `Location` naming the id as a whole token
 *     while its own request never names it. That absence rejects, so the request reads under the credit reading
 *     ({@link exchangeShowsMention}): an escape spelling only some grammar decodes to the id, or an opaque layer, never
 *     hides a re-issue. A server that routes a second, independent submit to the same id (another
 *     persona's `POST /guestbook/sign -> 302 /guestbook/7/`) names a shared container, never a per-create object.
 */
export function extractPrgRedirectId(
  ex: FactExchange,
  priorExchanges: readonly FactExchange[],
): PrgRedirectId | null {
  if (
    ex.transport !== 'rest' ||
    ex.method.toUpperCase() !== 'POST' ||
    !exchangeIsPostRedirectGet(ex) ||
    ex.isReadOperation ||
    ex.semanticOutcome !== 'ok' ||
    ex.hasTypedDenialError
  )
    return null
  const loc = exchangeNamesCreatedLocation(ex)
  const path = loc?.target.pathname ?? ''
  if (!loc || loc.target.hash !== '' || path.includes('%') || path.includes('//')) return null
  const segments = path.split('/').filter(Boolean),
    post = loc.request.pathname.split('/').filter(Boolean)
  let p = 0 // PGT-A: the leading segments the `Location` shares with the `POST` path are inherited scope
  while (p < post.length && p < segments.length && segments[p] === post[p]) p++
  const digits = segments.flatMap((s, i) => (i >= p && /\d/.test(s) ? [i] : []))
  // B3: a digit-free opaque id (`rec_MTAwMQ`) is the id only as the terminal segment directly below the whole `POST`
  // path (`POST /records -> /records/<id>`, or under a static prefix: `/tenants/org_a/records/<id>`).
  const n = segments.length,
    below =
      post.length > 0 &&
      n > post.length &&
      post.every((s, i) => segments[n - 1 - post.length + i] === s)
  const ids = digits.length === 0 && below && n - 1 >= p ? [n - 1] : digits
  if (ids.length !== 1) return null
  const index = ids[0]!,
    id = segments[index]!
  if (
    !PRG_ID_SEGMENT_RE.test(id) ||
    post.includes(id) ||
    segments.some(
      (s, i) => i !== index && !(i < p ? PRG_ID_SEGMENT_RE : PRG_STATIC_SEGMENT_RE).test(s),
    ) ||
    exchangeMentions(ex, id, 'request', boundedContains) ||
    idSeenBefore(ex, priorExchanges, id, prgIdScope(loc.request.pathname, segments, index))
  )
    return null
  const reissued = priorExchanges.some(
    p =>
      p !== ex &&
      p.exchangeId !== ex.exchangeId &&
      mentions(locationValues(p), id, boundedContains, exchangeAuthorities(p)) &&
      !exchangeShowsMention(p, id, 'request', boundedContains),
  )
  return reissued ? null : { id, segments, index }
}
