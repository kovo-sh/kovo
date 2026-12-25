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
 */
import type { EvidenceView } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { RecordedRequest } from '../support/evidence-binding.ts'
import type { SightingExchange } from '../support/first-sight.ts'
import {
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
 * Where an earlier mention of a PRG id names an existing object ({@link idSeenBefore}), from the create's shape:
 *   - `post_child`: the id is the segment directly below the `POST`'s own request path (a create into that collection);
 *   - `sibling_create`: the id is a sibling of the `POST`'s digit-free leaf under a shared parent whose last segment is the
 *     digit-free `collection` (`POST /en/123/lead/add/ -> /en/123/lead/3/change/`: a create action beside its members);
 *   - `any_plane`: every other shape.
 */
export type PrgIdScope =
  | { readonly kind: 'any_plane' }
  | { readonly kind: 'post_child' }
  | { readonly kind: 'sibling_create'; readonly collection: string }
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

/** Every other segment of a PRG `Location` (and of the probe's static action suffix): a digit-free static word. */
export const PRG_STATIC_SEGMENT_RE = /^[A-Za-z][A-Za-z_-]*$/
