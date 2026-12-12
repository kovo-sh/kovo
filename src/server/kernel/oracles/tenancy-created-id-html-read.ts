/**
 * CANARY10-READ-MODE-HTML-ANCHOR R3-05: `tenancy_canary` read-mode binding of a server-rendered victim create through the
 * owner's own HTML show page (`tenancy-created-id.ts` `nonEchoingCreatedBinding`), plus the pure path / query helpers the
 * PRG HTML bindings share. A form create answering HTML, or a redirect naming no id, carries no server-declared id; the
 * owner's later page at a concrete object path echoing the canary anchors that path's ONE templated id, and only when it is
 * fresh (first named by the create), owner-exclusive in the transcript, and exactly the object the read probe addresses.
 * Callers pass the host-ordered owner lineage and the foreign-sighting veto (this module never compares `seq`).
 */
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { exchangeIsPostRedirectGet } from '../support/typed-outcome.ts'
import { responseLeaf, tenantRefSegmentsMatch } from './tenancy-context-swap.ts'
import { PRG_STATIC_SEGMENT_RE, exchangeMentions, idSeenBefore } from './tenancy-location-id.ts'
import { pathSegments, sameOwner, sameSegments } from './tenancy-peer-denial-witness.ts'
import {
  PUBLIC_TENANTS,
  ambiguousTarget,
  boundedContains,
  normStr,
  requestContainsLiteral,
} from './tenancy-visibility.ts'

export const isStaticTail = (segs: readonly string[]): boolean =>
  segs.every(s => PRG_STATIC_SEGMENT_RE.test(s))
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
/** The query value carries `id` as exactly one whole token beside only digit-free static words (`42`, `id 42`, `id:42`). */
export function carriesIdToken(value: string, id: string): boolean {
  const toks = value.split(/[\s,;:|]+/).filter(Boolean)
  return (
    toks.filter(t => t === id).length === 1 &&
    toks.every(t => t === id || PRG_STATIC_SEGMENT_RE.test(t))
  )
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
 * the same length. Its key is its templated segments other than the owner's `tenant_ref` (pages with none, e.g. a dashboard
 * listing, add nothing). Every keyed page must share ONE key that is a single id-shaped, non-public segment: two show pages
 * echoing the canary (a sidebar), or a two-id path, name no one object.
 */
function ownerPageObject(
  mf: FactExchange,
  canary: string,
  reads: readonly FactExchange[],
): { readonly id: string; readonly own: readonly string[]; readonly f: FactExchange }[] | null {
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
      /[%#]/.test(f.pathAndQuery) ||
      tpl.length !== own.length
    )
      return []
    const key = own.filter((s, j) => /^[:{]/.test(tpl[j]!) && normStr(s) !== normStr(f.tenant))
    return key.length === 0 ? [] : [{ key, own, f }]
  })
  const keys = new Set(pages.map(p => p.key.join('/'))),
    id = pages[0]?.key.length === 1 ? pages[0].key[0]! : ''
  return keys.size !== 1 || !isIdSegment(id) || PUBLIC_TENANTS.has(id.toLowerCase())
    ? null
    : pages.map(p => ({ id, own: p.own, f: p.f }))
}
/**
 * The read-mode HTML-anchor created id, else null (fail closed). Floors, all at once:
 *   - the mint is an authenticated `POST` / `PUT` / `PATCH` non-read whose request carries the canary, answered 2xx or a
 *     same-origin PRG bounce (never a login sink), and the probe a non-JSON read on its origin at an unambiguous target;
 *   - `reads` (the owner's credential-lineage exchanges after the mint, never its FIRST: a flash replay, host-ordered before
 *     the probe) address exactly ONE object id ({@link ownerPageObject}), and the probe reads one of those pages;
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
      bindEvidence([operationRequirement(pf, f)]).bound,
  )
  if (!pages || !addressed) return null
  const anchorPaths = [segs, ...pages.map(p => p.own)]
  // A redirect naming the id is PRG territory (judged first); another one not naming it in its request re-issues it.
  const fresh =
    !exchangeMentions(mf, id, 'request', boundedContains) &&
    !idSeenBefore(mf, exchanges, id, true) &&
    !exchanges.some(
      e =>
        !e.isReadOperation &&
        locationNames(e, id) &&
        !exchangeMentions(e, id, 'request', boundedContains),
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
