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
 *   - request-plane non-reflection: the id is never named (`namesHandle`: a decimal id as a numeral or a letter-prefixed
 *     tail such as `inv42`, never inside `1420` or a hex run; any other id as a substring; case-insensitively, raw or with
 *     ASCII URL / JSON / HTML escapes decoded) in the create's path, query, headers, or body; an opaque binary body counts as a mention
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
import { bindEvidence } from '../support/evidence-binding.ts'
import { namesHandle, type SightingExchange } from '../support/first-sight.ts'
import { exchangeNamesCreatedLocation, foldStatus, outcomeIsOk } from '../support/typed-outcome.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import {
  exchangeMentions,
  factPrincipalKey,
  recordedAtOrBefore,
  sealedAddressRequest,
  type Contains,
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
 * Where an earlier mention of a PRG id names an existing object ({@link idSeenBefore}): `post_child`, the id is the segment
 * directly below the `POST`'s own request path (a create into that collection).
 */
export type PrgIdScope = { readonly kind: 'post_child' }
export const POST_CHILD_SCOPE: PrgIdScope = Object.freeze({ kind: 'post_child' })
/**
 * First-appearance custody of a PRG id under `post_child` scope: whether an exchange recorded at or before `ex` mentions
 * `id` on a URL-target plane (`url_targets`), or as a URL path segment in any plane ({@link pathSegmentContains}): an
 * earlier page linking, embedding, redirecting to or requesting the id still names an existing object, while markup
 * values and CSS on earlier pages do not.
 */
export function idSeenBefore(
  ex: FactExchange,
  exchanges: readonly FactExchange[],
  id: string,
  _scope: PrgIdScope,
): boolean {
  return recordedAtOrBefore(ex, exchanges).some(
    p =>
      exchangeMentions(p, id, 'url_targets', boundedContains) ||
      exchangeMentions(p, id, 'all', pathSegmentContains),
  )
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
  // C-BIND-2G: the cited target binds to the create on the `origin` dimension through the shared layer (fail closed).
  const origin = { dimension: 'origin', claim: ex.origin, citation: loc.target.origin } as const
  if (!bindEvidence([origin]).bound) return null
  // `exchangeNamesCreatedLocation` admits only a `201` (folds `ok`) or a `302` / `303` (folds `redirect`).
  const created201 = outcomeIsOk(foldStatus(ex.status))
  const id = createdLocationChildId(created201, loc.request.pathname, loc.target.pathname)
  if (!id || id.includes('%')) return null
  // R5B-01: custody reads the id as a handle (`namesHandle`): a short decimal id inside a create canary's hex run or a
  // longer number never vetoes, while every client-typed spelling (`42`, `0042`, `inv42`, `42.5`) still does.
  if (exchangeMentions(ex, id, 'request', namesHandle)) return null
  return recordedAtOrBefore(ex, priorExchanges).some(p =>
    exchangeMentions(p, id, 'all', namesHandle),
  )
    ? null
    : id
}

/** Every other segment of a PRG `Location` (and of the probe's static action suffix): a digit-free static word. */
export const PRG_STATIC_SEGMENT_RE = /^[A-Za-z][A-Za-z_-]*$/
