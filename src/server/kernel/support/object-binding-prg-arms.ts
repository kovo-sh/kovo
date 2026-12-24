/**
 * OB-B2: the shared custody of the k2 Post-Redirect-Get leg (`prgObjectLeg`, `object-binding-prg-legs.ts`), the
 * host-custody successor of the deleted legacy PRG read / write bindings, each read on ONE sealed view of the run: the
 * leg's sealed case, claim, arm and refusal types, the PRG redirect site of a create (`redirectSite`), the sealed
 * request / response mention and foreign-sighting vetoes, and the cross-surface alias routes (`aliasRoute`) and alias
 * actions (`aliasAction`, write). DJ6-S2: every slot swap of a probe path is the ONE `pathSwap`
 * (`object-binding-path-swap.ts`); the owner-exclusive peer denial witness is `object-binding-prg-peer.ts`. The created
 * node (`PrgCreated`) and the sealed exchange readers those split modules and `object-binding-prg-source.ts` share live here.
 * Fail closed: an escaped, fragment or undecodable target, an unreadable body or header plane, an unattested tenant or a
 * second reading binds nothing. No key name or route vocabulary is read: route words are a character class only.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { requestTextPlanes } from './body-presence.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { foldIdentityText, hostTenantHandle, sameAttestedTenant } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import type { RecordedRequest } from './evidence-binding.ts'
import { requestPathSegments } from './object-address.ts'
import { prgLocation } from './object-binding-containment.ts'
import {
  isPrgRouteWord,
  requestNamesHandle,
  responseNamesHandle,
} from './object-binding-controls.ts'
import type { PrgIdSite } from './object-binding-controls.ts'
import { requestRawMentionsId } from './object-binding-prg-mention.ts'
import { responseTextOf, surelyBefore } from './object-binding-types.ts'
import type { BindingExchange, BindingView, PathSwapRefusal } from './object-binding-types.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import {
  exchangeMentions,
  factPrincipalKey,
  sealedAddressRequest,
  sealFactTranscript,
} from './tenancy-wire-primitives.ts'
import { isNamedTenant } from './tenant-identity.ts'
import { isValidBaselineObjectId } from './value-provenance.ts'

/**
 * What the probe claims of a PRG-created node (the canary's readbacks as sealed ledger rows; an absent fact is an
 * explicit `null`). `delete` carries the owner before-read its delete arm anchors on. Every claim carries the host's
 * second-create witness tokens (`witnessCanaries`, see {@link PrgWitnessCustody}).
 */
export type PrgClaim = PrgEffectClaim & PrgWitnessCustody

/**
 * P38 host custody of the two-create differential injectivity witness: the host-minted owner seed canaries OTHER than
 * the victim canary (`victim_seed` records the victim canary's own owner persona and tenant minted, each clearing the
 * seed entropy bar; `tenancy-sealed-run.ts` `prgWitnessCanaries`). Never a model claim: `[]` when the ledger mints none.
 */
interface PrgWitnessCustody {
  readonly witnessCanaries: readonly string[]
}

/** The probe's claimed effect on the PRG-created node (the {@link PrgClaim} variants). */
type PrgEffectClaim =
  | { readonly kind: 'read'; readonly baseline: BindingExchange | null }
  | {
      readonly kind: 'write'
      readonly ownerBefore: BindingExchange | null
      readonly ownerAfter: BindingExchange | null
      readonly mutationCanary: string | null
    }
  | { readonly kind: 'delete'; readonly ownerBefore: BindingExchange | null }

/** The host custody the PRG leg reads before a node is named (a structural subset of `ObjectBindingLegsCase`). */
export interface PrgSealedCase {
  readonly view: BindingView
  /** Every sealed exchange of the run, in host order. */
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly nodeMint: BindingExchange | null
  readonly canary: string
  /** Every sealed response header value of `x` in recorded order (`null`: unobservable, read as holding anything). */
  readonly responseHeaderValues: (x: BindingExchange) => readonly string[] | null
  readonly prg: PrgClaim
}

/** How a PRG-created node binds the probe (see the module header). */
export type PrgArm =
  | 'path_swap'
  | 'alias_route'
  | 'query_selector'
  | 'query_token'
  | 'tenant_selector'
  | 'write_readback'
  | 'alias_action'
  | 'delete_readback'

export type PrgRefusal =
  /** The create is no clean PRG mint of the node (canary custody, freshness, origin or target shape). */
  | 'unattested_create'
  /** No owner lineage read rendered the canary on the node's page outside a flash slot. */
  | 'no_owner_readback'
  /** A non-owner sent the canary at a point not surely after the owner readback. */
  | 'foreign_canary_sender'
  /** A same-tenant probe without the owner-exclusive denial witness (`peerDenials`). */
  | 'peer_unwitnessed'
  /** The probe addresses the node by no arm. */
  | 'not_addressed'
  /** A named non-owner principal sighted the node at a point not surely after the probe. */
  | 'foreign_sighting'
  /** The write addresses the node, but the owner after-read never rendered its mutation canary (effect unproven). */
  | 'write_unlanded'
  /** The probe path swaps a slot of the node's page no witness covers (`pathSwap`'s typed refusal). */
  | PathSwapRefusal

/** The PRG leg's verdict: not a PRG flow (other legs decide), the node bound by one arm, or a fail-closed refusal. */
export type PrgObjectLeg =
  | { readonly kind: 'not_prg' }
  | { readonly kind: 'bound'; readonly arm: PrgArm; readonly readback: BindingExchange }
  | { readonly kind: 'refused'; readonly refusal: PrgRefusal }

export const refuse = (refusal: PrgRefusal): PrgObjectLeg => ({ kind: 'refused', refusal })
/** The created node's page: the `Location` (or owner show path) segments and the node's ONE slot index in them. */
export type PrgPage = PrgIdSite

/** The PRG-created node with its owner lineage and anchoring readback (legacy `prgCreatedObject`). */
export interface PrgCreated {
  readonly page: PrgPage
  readonly id: string
  readonly mint: BindingExchange
  readonly lineage: readonly BindingExchange[]
  readonly reads: readonly BindingExchange[]
  readonly at: BindingExchange
}

export const isRead = (x: BindingExchange): boolean => isReplaySafeReadMethod(x.request.method)
export const hasDigit = (s: string): boolean => [...s].some(ch => ch >= '0' && ch <= '9')
export const isRouteWord = isPrgRouteWord
export const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
export const pathOf = (x: BindingExchange): readonly string[] | null =>
  x.request.target.split('?', 1)[0]!.includes('%') ? null : requestPathSegments(x.request.target)

export const isAsciiLetter = (ch: string): boolean =>
  (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
export const isAsciiDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
/** A static route word: ASCII letter-led, letters, `_` and `-` only (the legacy static-segment class). */
export const isStaticWord = (s: string): boolean =>
  s !== '' &&
  isAsciiLetter(s.charAt(0)) &&
  [...s].every(ch => isAsciiLetter(ch) || ch === '_' || ch === '-')
/** A digit-bearing server id segment: ASCII alphanumeric-led, alphanumerics, `_` and `-` only. */
export const isIdSegment = (s: string): boolean =>
  s !== '' &&
  !(s.charAt(0) === '_' || s.charAt(0) === '-') &&
  [...s].every(ch => isAsciiLetter(ch) || isAsciiDigit(ch) || ch === '_' || ch === '-') &&
  hasDigit(s)

/** `x`'s decoded query pairs, or `null` (a fragment, an empty pair or an undecodable escape: fail closed). */
export function queryPairsOf(x: BindingExchange): readonly (readonly [string, string])[] | null {
  const target = x.request.target
  if (target.includes('#')) return null
  const at = target.indexOf('?')
  if (at < 0 || at === target.length - 1) return []
  const out: (readonly [string, string])[] = []
  for (const part of target.slice(at + 1).split('&')) {
    if (part === '') return null
    const eq = part.indexOf('=')
    const raw = eq < 0 ? [part, ''] : [part.slice(0, eq), part.slice(eq + 1)]
    try {
      out.push([
        decodeURIComponent(raw[0]!.replaceAll('+', ' ')),
        decodeURIComponent(raw[1]!.replaceAll('+', ' ')),
      ])
    } catch (err) {
      if (err instanceof URIError) return null
      throw err
    }
  }
  return out
}

/** `x`'s decoded query pairs keyed by name (`null`: undecodable, or a repeated key two readers may split). */
export function queryMap(x: BindingExchange): ReadonlyMap<string, string> | null {
  const pairs = queryPairsOf(x)
  const out = new Map(pairs ?? [])
  return pairs !== null && out.size === pairs.length ? out : null
}

/** `a` and `b` act as one principal: the same custody key under the same host-attested tenant. */
export const samePrincipal = (a: BindingExchange, b: BindingExchange): boolean =>
  a.principal !== null &&
  a.principal === b.principal &&
  sameAttestedTenant(a.tenant, b.tenant) === 'same'

/** `x`'s response body or ANY response header value names `v` as a bounded token (veto: unreadable names it). */
export function responseMentions(c: PrgSealedCase, x: BindingExchange, v: string): boolean {
  const body = responseTextOf(c.view, x)
  const headers = c.responseHeaderValues(x)
  return (
    body.kind === 'unreadable' ||
    headers === null ||
    (body.kind === 'text' && boundedContains(body.text, v)) ||
    headers.some(h => boundedContains(h, v))
  )
}

/**
 * `x`'s request names `v` as a bounded token in its target, body or any header, or its decoded address slots do not
 * provably omit it (`requestRawMentionsId`; C60 P0 c60-b762a60a5a: a percent- or JSON-escaped value, a `_charset_`
 * form, a binary or undeclared body). Veto: an unreadable plane names it.
 */
export function requestMentions(x: BindingExchange, v: string): boolean {
  if (requestRawMentionsId(x, v) !== 'absent') return true
  return requestTextPlanes(x.request)?.some(p => boundedContains(p, v)) ?? true
}

/**
 * C60 P1 c60-2e2d1e4408: the create `f`'s own sealed request provably never names `id`: no bounded token of it in any
 * request plane (raw or one-layer decoded) AND, read as ONE sealed ledger row, its decoded address slots omit it
 * ({@link requestMentions}). A binary, non-text, undeclared or unsealable body is never `absent` (fail closed).
 */
export function mintRequestOmitsId(f: FactExchange, id: string): boolean {
  const v = sealFactTranscript([f])
  const ref = v?.ref(f.exchangeId)
  if (!v || !ref || 'kind' in ref || exchangeMentions(f, id, 'request', boundedContains))
    return false
  return !requestMentions(
    {
      ref,
      principal: factPrincipalKey(f),
      credentialFingerprint: null,
      tenant: hostTenantHandle(f.tenant),
      roleTier: { kind: 'absent' },
      origin: f.origin,
      request: sealedAddressRequest(v, f),
      generation: 'superseded',
      responseHeaderValues: null,
    },
    id,
  )
}

/**
 * The {@link RecordedRequest} the `operation` binding decodes; `null` (unbound) when custody lost the header plane
 * (duplicate key) or kept only a lossy pre-parsed body.
 */
function recordedRequestOf(x: BindingExchange): RecordedRequest | null {
  const { headers, body } = x.request
  if (headers.kind !== 'folded' || (body !== null && typeof body !== 'string')) return null
  return {
    origin: x.origin,
    method: x.request.method,
    pathAndQuery: x.request.target,
    requestHeaders: Object.fromEntries(headers.entries),
    requestBody: body,
  }
}

/** `cited` binds `claim`'s decoded operation (and, with `origin`, its origin) through the evidence-binding layer. */
export function sameOperation(
  claim: BindingExchange,
  cited: BindingExchange,
  origin: boolean,
): boolean {
  const [a, b] = [recordedRequestOf(claim), recordedRequestOf(cited)]
  return (
    a !== null &&
    b !== null &&
    bindEvidence([
      operationRequirement(a, b),
      ...(origin ? [{ dimension: 'origin' as const, claim: a.origin, citation: b.origin }] : []),
    ]).bound
  )
}

/** `mint`'s sole same-origin, fragment- and escape-free PRG `Location`: its raw value and the URL it resolves to. */
function prgLocationUrl(
  view: BindingView,
  mint: BindingExchange,
): { readonly raw: string; readonly url: URL } | null {
  const location = prgLocation(view, mint)?.trim() ?? null
  // A comma or whitespace inside the value is a folded or multi-valued `Location`: two readers may pick two targets.
  if (location === null || [...location].some(ch => ch === ',' || ch.trim() === '')) return null
  const from = URL.parse(mint.request.target, mint.origin)
  const url = from === null ? null : URL.parse(location, from)
  if (url === null || url.origin !== from!.origin || url.hash !== '' || url.pathname.includes('%'))
    return null
  return { raw: location, url }
}

/** OB-W2A prep 8: the decoded path segments of `mint`'s sole same-origin, fragment- and escape-free PRG `Location`. */
export function prgLocationSegments(
  view: BindingView,
  mint: BindingExchange,
): readonly string[] | null {
  const loc = prgLocationUrl(view, mint)
  const segments = loc === null ? null : requestPathSegments(loc.url.pathname)
  return segments === null || segments.length === 0 ? null : segments
}

/** The create's request path and the count of leading `Location` segments it shares (inherited scope). */
export function inheritedScope(
  mint: BindingExchange,
  segments: readonly string[],
): { readonly post: readonly string[]; readonly p: number } | null {
  const post = requestPathSegments(mint.request.target)
  if (post === null || mint.request.method.toUpperCase() !== 'POST') return null
  let p = 0
  while (p < post.length && p < segments.length && segments[p] === post[p]) p++
  return { post, p }
}

/**
 * The id site of a create's own PRG `Location` (legacy `extractPrgRedirectId`, read structurally): below the inherited
 * scope the id is the ONE digit-bearing segment and every other one is a route word; a digit-free id is the terminal
 * segment directly below the whole request path (`POST /records -> /records/<id>`). The id spells no request path
 * segment and no other `Location` segment. F-18: a `Location` whose path names no id may name it as its ONE query value
 * ({@link queryRedirectSite}). `null`: the `Location` names no such id.
 */
export function redirectSite(view: BindingView, mint: BindingExchange): PrgPage | null {
  const segments = prgLocationSegments(view, mint)
  const scope = segments === null ? null : inheritedScope(mint, segments)
  if (segments === null || scope === null) return null
  const { post, p } = scope
  const n = segments.length
  const below =
    post.length > 0 &&
    n > post.length &&
    post.every((s, i) => segments[n - 1 - post.length + i] === s)
  const digits = segments.flatMap((s, i) => (i >= p && hasDigit(s) ? [i] : []))
  const ids = digits.length === 0 && below && n - 1 >= p ? [n - 1] : digits
  if (ids.length === 0 && segments.slice(p).every(isRouteWord))
    return queryRedirectSite(view, mint, segments, post)
  if (ids.length !== 1) return null
  const index = ids[0]!
  const id = segments[index]!
  const folded = foldIdentityText(id)
  return !post.includes(id) &&
    segments.filter(s => foldIdentityText(s) === folded).length === 1 &&
    segments.every((s, i) => i === index || i < p || isRouteWord(s))
    ? { segments, index }
    : null
}

/**
 * F-18 query id site: the create's PRG `Location` path (`segments`, route words below the inherited scope) names no id,
 * and its raw query is exactly ONE escape-free `key=value` pair whose value the server minted for this create
 * (`/resource/view?id=<minted>`). The site is the `Location` path plus that value, at the index just past the path (the
 * owner's readback selects it in ONE query slot: `selectorKey`). Fail closed (no key name is read):
 *   - a second pair, a repeated key, an empty pair or value, or any escape (`%`, `+`) or fragment: two readers may
 *     split the candidates;
 *   - a value outside the kernel's server-minted identifier floor ({@link isValidBaselineObjectId}, in the digit-bearing
 *     id class {@link isIdSegment}): a page counter or boolean flag (`?page=2`, `?saved=1`), a locale or enum word
 *     (`?language=en`), a date or epoch, or any short integer a pagination / flag slot spells as well as a key;
 *   - a value spelled by a path segment of either request, or sent anywhere in the create's own request (bounded
 *     token or decoded slot, {@link requestMentions}): the caller supplied it, the server never minted it;
 *   - a `Location` path at or above the create's own route (`POST /items/new -> /items?...`): a return to the
 *     submitting collection. Every admitted site thus sits outside the create's route scope, so `freshPrgMint` vets
 *     the value under `any_plane` custody (any whole token in any plane of any exchange not surely after the create).
 */
function queryRedirectSite(
  view: BindingView,
  mint: BindingExchange,
  segments: readonly string[],
  post: readonly string[],
): PrgPage | null {
  const raw = prgLocationUrl(view, mint)?.raw ?? null
  const at = raw === null ? -1 : raw.indexOf('?')
  const query = raw === null || at < 0 ? '' : raw.slice(at + 1)
  const [key, value, ...rest] = query.split('=')
  if (!key || !value || rest.length > 0 || [...query].some(ch => '?#&;%+'.includes(ch))) return null
  const n = segments.length
  const returns = n <= post.length && sameSegments(post.slice(0, n), segments)
  const folded = foldIdentityText(value)
  return isIdSegment(value) &&
    isValidBaselineObjectId(value) &&
    !returns &&
    ![...segments, ...post].some(s => foldIdentityText(s) === folded) &&
    !requestMentions(mint, value)
    ? { segments: [...segments, value], index: n }
    : null
}

/**
 * Legacy `foreignSighting`: a named principal other than `owner` (never the probe, never an `exempt` denial witness)
 * whose exchange, not surely after the probe, names `id` as an object handle in its request or response.
 */
export function sightedBeyond(
  c: PrgSealedCase,
  id: string,
  owner: PrincipalCustodyKey,
  exempt: ReadonlySet<BindingExchange>,
): boolean {
  return c.ledger.some(
    e =>
      e.ref !== c.probe.ref &&
      !exempt.has(e) &&
      e.principal !== null &&
      e.principal !== owner &&
      e.tenant.kind === 'host_attested' &&
      !surelyBefore(c.view, c.probe, e) &&
      (requestNamesHandle(e.request, id) ||
        responseNamesHandle(c.view, e, id, c.responseHeaderValues(e))),
  )
}

/** {@link sightedBeyond} the node's owner. */
export const foreignSighted = (
  c: PrgSealedCase,
  id: string,
  exempt: ReadonlySet<BindingExchange>,
): boolean => sightedBeyond(c, id, c.owner, exempt)

/**
 * COHORT-B-N2 cross-surface alias (legacy `addressesByAlias`): the probe addresses the node under ANOTHER static prefix
 * than its page. The page prefix is the create's attested collection (the `POST` path, or it plus ONE static segment,
 * or the `Location` itself), and the probe prefix only adds or drops LEADING namespace segments, so the segment directly
 * before the node is the page's own collection segment. Every other probe segment is a static word, and neither path
 * spells a named tenant attested on the ledger (`tenant_ref` swaps are `pathSwap`'s).
 */
export function aliasRoute(c: PrgSealedCase, o: PrgCreated, segs: readonly string[]): boolean {
  const k = segs.indexOf(o.id)
  const coll = o.page.segments.slice(0, o.page.index)
  const n = Math.min(coll.length, k)
  const post = requestPathSegments(o.mint.request.target)
  const loc = prgLocationSegments(c.view, o.mint)
  const createsInto =
    post !== null &&
    sameSegments(post.slice(0, coll.length), coll) &&
    post.length - coll.length <= 1 &&
    post.slice(coll.length).every(isStaticWord)
  const tenants = new Set<string>(
    c.ledger.flatMap(e =>
      e.tenant.kind === 'host_attested' && isNamedTenant(e.tenant.id) ? [e.tenant.id] : [],
    ),
  )
  return (
    o.page.index > 0 &&
    k > 0 &&
    (createsInto || (loc !== null && sameSegments(loc, coll))) &&
    sameSegments(coll.slice(coll.length - n), segs.slice(k - n, k)) &&
    segs.slice(0, k).every(isStaticWord) &&
    segs.slice(k + 1).every(isStaticWord) &&
    ![...o.page.segments, ...segs].some(s => {
      const f = foldIdentityText(s)
      return f !== null && tenants.has(f)
    })
  )
}

/**
 * C10V3-RC3 alias action (legacy `aliasAction`, write): the probe posts to ONE static action segment of an alias route
 * of the node's page; the `Location` is exactly that `<collection>/<id>` page, the before-read reads it, and the host
 * orders the before-read before the probe.
 */
export function aliasAction(
  c: PrgSealedCase,
  o: PrgCreated,
  before: BindingExchange,
  segs: readonly string[],
): boolean {
  const loc = prgLocationSegments(c.view, o.mint)
  const bf = pathOf(before)
  return (
    loc !== null &&
    bf !== null &&
    o.page.segments.length === o.page.index + 1 &&
    sameSegments(loc, o.page.segments) &&
    sameSegments(bf, o.page.segments) &&
    segs.length === segs.indexOf(o.id) + 2 &&
    aliasRoute(c, o, segs) &&
    surelyBefore(c.view, before, c.probe)
  )
}
