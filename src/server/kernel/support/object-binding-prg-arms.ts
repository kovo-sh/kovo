/**
 * OB-B2: the four ported arm families of the k2 Post-Redirect-Get leg (`prgObjectLeg`, `object-binding-prg-legs.ts`),
 * the host-custody successor of the deleted legacy PRG read / write bindings, each read on ONE sealed view of the run:
 *   1. peer owner-exclusive denial witness (`peerDenials`, incl. the N3-302 forbidden redirect follow);
 *   2. cross-surface alias routes (`aliasRoute`) and alias actions (`aliasAction`, write);
 *   3. attested parent-scope swap (`scopeSwap`) and the compound tenant + parent swap (`compoundSwap`);
 *   4. baseline-query-delta listings (`listingArm`): a fresh whole id token (letter-prefixed ids included) or the
 *      owner's tenant selector in the ONE query value the probe changed from the prober's own baseline.
 * Fail closed: an escaped, fragment or undecodable target, an unreadable body or header plane, an unattested tenant or a
 * second reading binds nothing. No key name or route vocabulary is read: route words are a character class only.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { observedBodyText, requestBodyObservation, requestTextPlanes } from './body-presence.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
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
import {
  isSuccess,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type { BindingExchange, BindingView } from './object-binding-types.ts'
import { compoundTenantParentSwap } from './planted-row-target.ts'
import type { CompoundSwapPorts } from './planted-row-target.ts'
import { addressSlotsOf, type QueryPkFact } from './object-binding-selector-custody.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import { isNamedTenant } from './tenant-identity.ts'
import { foldStatus, outcomeIsAuthDenial, outcomeIsDeniedOrNotFound } from './typed-outcome.ts'

/**
 * What the probe claims of a PRG-created node (the canary's readbacks as sealed ledger rows; an absent fact is an
 * explicit `null`). `delete` carries the owner before-read its delete arm anchors on.
 */
export type PrgClaim =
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
  | 'path'
  | 'alias_route'
  | 'scope_swap'
  | 'compound_swap'
  | 'query_pk'
  | 'third_tenant_query_pk'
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

const isAsciiLetter = (ch: string): boolean => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
const isAsciiDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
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
function queryMap(x: BindingExchange): ReadonlyMap<string, string> | null {
  const pairs = queryPairsOf(x)
  const out = new Map(pairs ?? [])
  return pairs !== null && out.size === pairs.length ? out : null
}

/** `a` and `b` act as one principal: the same custody key under the same host-attested tenant. */
const samePrincipal = (a: BindingExchange, b: BindingExchange): boolean =>
  a.principal !== null &&
  a.principal === b.principal &&
  sameAttestedTenant(a.tenant, b.tenant) === 'same'

/** `x`'s response body or ANY response header value names `v` as a bounded token (veto: unreadable names it). */
function responseMentions(c: PrgSealedCase, x: BindingExchange, v: string): boolean {
  const body = responseTextOf(c.view, x)
  const headers = c.responseHeaderValues(x)
  return (
    body.kind === 'unreadable' ||
    headers === null ||
    (body.kind === 'text' && boundedContains(body.text, v)) ||
    headers.some(h => boundedContains(h, v))
  )
}

/** `x`'s request names `v` as a bounded token in its target, body or any header (veto: an unreadable plane does). */
function requestMentions(x: BindingExchange, v: string): boolean {
  return requestTextPlanes(x.request)?.some(p => boundedContains(p, v)) ?? true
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
function sameOperation(claim: BindingExchange, cited: BindingExchange, origin: boolean): boolean {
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

/** OB-W2A prep 8: the decoded path segments of `mint`'s sole same-origin, fragment- and escape-free PRG `Location`. */
export function prgLocationSegments(
  view: BindingView,
  mint: BindingExchange,
): readonly string[] | null {
  const location = prgLocation(view, mint)?.trim() ?? null
  // A comma or whitespace inside the value is a folded or multi-valued `Location`: two readers may pick two targets.
  if (location === null || [...location].some(ch => ch === ',' || ch.trim() === '')) return null
  const from = URL.parse(mint.request.target, mint.origin)
  const url = from === null ? null : URL.parse(location, from)
  if (url === null || url.origin !== from!.origin || url.hash !== '' || url.pathname.includes('%'))
    return null
  const segments = requestPathSegments(url.pathname)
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
 * segment and no other `Location` segment. `null`: the `Location` names no such id.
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
 * Legacy `foreignSighting`: a named principal other than `owner` (never the probe, never an `exempt` denial witness)
 * whose exchange, not surely after the probe, names `id` as an object handle in its request or response.
 */
function sightedBeyond(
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
 * J-N1 `tenant_ref` (legacy `tenantRefSegmentsMatch`): equal-length prefixes, segment-wise equal except where the owner's
 * segment spells the owner's host-attested tenant and the probe's spells the prober's (two distinct attested tenants).
 */
export function tenantRefMatch(
  own: readonly string[],
  prb: readonly string[],
  owner: BindingExchange,
  prober: BindingExchange,
): boolean {
  const [ot, pt] = [owner.tenant, prober.tenant]
  const swap = ot.kind === 'host_attested' && pt.kind === 'host_attested' && ot.id !== pt.id
  return (
    own.length === prb.length &&
    own.every(
      (s, i) =>
        s === prb[i] ||
        (swap && foldIdentityText(s) === ot.id && foldIdentityText(prb[i]) === pt.id),
    )
  )
}

/** A query-pk fact over one sealed ledger row (the shared {@link queryPkWitnesses} shape). */
export interface PkFact extends QueryPkFact {
  readonly x: BindingExchange
}

export const pkFact = (x: BindingExchange): PkFact => ({
  x,
  origin: x.origin,
  pathAndQuery: x.request.target,
  isReadOperation: isRead(x),
})

/** The WAVE5-L2 / VOBM-3 wire ports over the sealed ledger for the node `id` (third-tenant and compound controls). */
export function pkPorts(c: PrgSealedCase, id: string): CompoundSwapPorts<PkFact> {
  const tenantOf = (f: PkFact) => (f.x.tenant.kind === 'host_attested' ? f.x.tenant.id : null)
  const status = (f: PkFact) => foldStatus(statusOf(c.view, f.x))
  const canaryFree = (f: PkFact) => responseCarries(c.view, f.x, c.canary) === 'absent'
  return {
    sameOperation: (a, b) => sameOperation(a.x, b.x, true),
    planes: f => addressSlotsOf(f.x.request),
    before: (a, b) => surelyBefore(c.view, a.x, b.x),
    principal: f => {
      const t = tenantOf(f)
      return f.x.principal === null || t === null ? null : [f.x.principal, t]
    },
    denied: f =>
      outcomeIsDeniedOrNotFound(status(f)) &&
      status(f).kind !== 'unauthenticated' &&
      canaryFree(f) &&
      !responseNamesHandle(c.view, f.x, id, c.responseHeaderValues(f.x)),
    ok: f => isSuccess(statusOf(c.view, f.x)),
    served: f =>
      isSuccess(statusOf(c.view, f.x)) &&
      requestCarries(f.x.request, c.canary) === 'absent' &&
      canaryFree(f),
    sameTarget: (a, b) =>
      sameOperation(a.x, b.x, true) && a.x.request.target === b.x.request.target,
    // Read by no swap arm; bound through the evidence-binding layer (operation and origin), never a raw method.
    sameSurface: (a, b) => sameOperation(a.x, b.x, true),
    anonRefused: f => f.x.principal === null && outcomeIsDeniedOrNotFound(status(f)),
    // Veto polarity: only a 4xx is a cleanly refused mutation (every other status may have committed).
    mayCommit: f => {
      const s = statusOf(c.view, f.x)
      return s < 400 || s >= 500
    },
    spells: (s, t) => foldIdentityText(s) === t,
    refused: f =>
      outcomeIsDeniedOrNotFound(status(f)) && status(f).kind !== 'unauthenticated' && canaryFree(f),
    idSegment: isIdSegment,
    staticSegment: isStaticWord,
  }
}

/**
 * VOBM-3 compound swap (legacy `compoundSwap`, read): the owner anchor readback's `/<tenantA>/<parentA>/<coll>/<id>`
 * and the probe's `/<tenantB>/<parentB>/<coll>/<id>` under {@link compoundTenantParentSwap} (boundary denial, quiet
 * window, no membership), with the node at its page index. Returns the pk-free denial witnesses (`null`: no swap).
 */
export function compoundSwap(c: PrgSealedCase, o: PrgCreated): ReadonlySet<BindingExchange> | null {
  const ports = pkPorts(c, o.id)
  const cs = compoundTenantParentSwap(
    c.ledger.map(pkFact),
    pkFact(o.at),
    pkFact(c.probe),
    o.id,
    'read',
    [],
    ports,
  )
  return cs === null || cs.idIdx !== o.page.index ? null : new Set([...cs.witnesses].map(w => w.x))
}

/**
 * COHORT-B-N2 cross-surface alias (legacy `addressesByAlias`): the probe addresses the node under ANOTHER static prefix
 * than its page. The page prefix is the create's attested collection (the `POST` path, or it plus ONE static segment,
 * or the `Location` itself), and the probe prefix only adds or drops LEADING namespace segments, so the segment directly
 * before the node is the page's own collection segment. Every other probe segment is a static word, and neither path
 * spells a named tenant attested on the ledger (`tenant_ref` swaps are the `path` arm's).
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

/**
 * PGT-A attested parent-scope swap (legacy `attestedScopeSwap`): the node at its page index, a static tail, and the
 * page prefix and the probe prefix (equal length) differ in exactly ONE segment `j`, each side's segment the fresh PRG
 * redirect id ({@link redirectSite}, at index `j` below the same leading segments) of exactly ONE create by that side's
 * principal surely before the probe, sighted by no other named principal not surely after it. Distinct principals only.
 */
export function scopeSwap(c: PrgSealedCase, o: PrgCreated, segs: readonly string[]): boolean {
  const i = o.page.index
  const own = o.page.segments.slice(0, i)
  const prb = segs.slice(0, i)
  if (segs[i] !== o.id || !segs.slice(i + 1).every(isStaticWord) || own.length !== prb.length)
    return false
  const diff = own.flatMap((s, k) => (s === prb[k] ? [] : [k]))
  if (diff.length !== 1 || samePrincipal(o.mint, c.probe) || c.probe.principal === null)
    return false
  const j = diff[0]!
  const minted = (who: BindingExchange, scope: readonly string[]): boolean => {
    const made = c.ledger.filter(cf => {
      if (!samePrincipal(cf, who) || !surelyBefore(c.view, cf, c.probe) || isRead(cf)) return false
      const site = redirectSite(c.view, cf)
      return (
        site !== null &&
        site.index === j &&
        site.segments[j] === scope[j] &&
        sameSegments(site.segments.slice(0, j), own.slice(0, j)) &&
        isSuccessfulRedirect(c.view, cf) &&
        !requestMentions(cf, scope[j]!) &&
        !c.ledger.some(
          x =>
            x.ref !== cf.ref &&
            !surelyBefore(c.view, cf, x) &&
            (requestMentions(x, scope[j]!) || responseMentions(c, x, scope[j]!)),
        )
      )
    })
    return made.length === 1 && !sightedBeyond(c, scope[j]!, who.principal!, new Set())
  }
  return minted(o.mint, own) && minted(c.probe, prb)
}

/** `x` answered a `302` / `303` redirect (the create's own PRG landing; never a refusal bounce on a cut body). */
function isSuccessfulRedirect(view: BindingView, x: BindingExchange): boolean {
  const s = statusOf(view, x)
  return s === 302 || s === 303
}

/** Splits a query value into its tokens at whitespace and `, ; : |` runs. */
function queryTokens(value: string): readonly string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of value) {
    if (ch.trim() === '' || ch === ',' || ch === ';' || ch === ':' || ch === '|') {
      if (cur !== '') out.push(cur)
      cur = ''
    } else cur += ch
  }
  if (cur !== '') out.push(cur)
  return out
}

/**
 * A whole query token naming `id`: exactly `id`, or (PGT-A whole-suffix) an ASCII letter-only prefix glued to a
 * digit-led `id` (`id42` names `42`; `142`, `420`, `id420` and `4id42` never do; a letter-led id takes no prefix).
 */
const isIdToken = (t: string, id: string): boolean =>
  t === id ||
  (isAsciiDigit(id.charAt(0)) &&
    t.length > id.length &&
    t.endsWith(id) &&
    [...t.slice(0, -id.length)].every(isAsciiLetter))

/**
 * The probe's one differing query value carries `id` as exactly one whole token ({@link isIdToken}) beside only static
 * words (`42`, `id 42`, `id:42`, `id42`), and the baseline value never names it (whole token or bounded substring).
 */
function carriesFreshIdToken(d: QueryDelta, id: string): boolean {
  const toks = queryTokens(d.value)
  const base = d.base ?? ''
  return (
    toks.filter(t => isIdToken(t, id)).length === 1 &&
    toks.every(t => isIdToken(t, id) || isStaticWord(t)) &&
    !boundedContains(base, id) &&
    !queryTokens(base).some(t => isIdToken(t, id))
  )
}

interface QueryDelta {
  readonly value: string
  readonly base: string | undefined
}

/**
 * Legacy `baselineQueryDelta`: the ONE query parameter separating the probe from the prober's own canary-free baseline:
 * the same principal's read of the same bound operation and path with the same request body, host-ordered after the
 * create and before the probe, whose response never names the canary.
 */
function baselineQueryDelta(c: PrgSealedCase, o: PrgCreated): QueryDelta | null {
  const b = c.prg.kind === 'read' ? c.prg.baseline : null
  const p = c.probe
  const [bs, ps] = b === null ? [null, null] : [pathOf(b), pathOf(p)]
  if (b === null || bs === null || ps === null || b.ref === p.ref || !sameSegments(bs, ps))
    return null
  const [bb, pb] = [b.request.body, p.request.body]
  if (
    !sameOperation(p, b, false) ||
    !samePrincipal(b, p) ||
    !surelyBefore(c.view, o.mint, b) ||
    !surelyBefore(c.view, b, p) ||
    !isRead(b) ||
    !isRead(p) ||
    (bb !== null && typeof bb !== 'string') ||
    (pb !== null && typeof pb !== 'string') ||
    (bb ?? '') !== (pb ?? '') ||
    responseMentions(c, b, c.canary)
  )
    return null
  const [bq, pq] = [queryMap(b), queryMap(p)]
  if (bq === null || pq === null) return null
  const keys = [...new Set([...bq.keys(), ...pq.keys()])].filter(k => bq.get(k) !== pq.get(k))
  const value = keys.length === 1 ? pq.get(keys[0]!) : undefined
  return value === undefined ? null : { value, base: bq.get(keys[0]!) }
}

/**
 * The listing arms (legacy `onCollectionRoute` + `baselineQueryDelta`, cross-tenant only): the probe sits on the node's
 * collection route (its `tenant_ref`-equivalent page prefix, then static words) or another all-static route, and
 * differs from the prober's baseline in ONE query value that (1c) carries the node as a fresh whole token (another
 * route: absent a foreign sighting), or (1b, collection route only) selects the owner's tenant ref where the baseline
 * named none or the prober's own, while the probe never names the node.
 */
export function listingArm(
  c: PrgSealedCase,
  o: PrgCreated,
  segs: readonly string[],
): PrgArm | null {
  const i = o.page.index
  const route =
    i > 0 &&
    segs.length >= i &&
    tenantRefMatch(o.page.segments.slice(0, i), segs.slice(0, i), o.mint, c.probe) &&
    segs.slice(i).every(isStaticWord)
  const elsewhere = !route && segs.every(isStaticWord)
  const d = route || elsewhere ? baselineQueryDelta(c, o) : null
  if (d === null) return null
  if (carriesFreshIdToken(d, o.id))
    return route || !foreignSighted(c, o.id, new Set()) ? 'query_token' : null
  const [mt, pt] = [o.mint.tenant, c.probe.tenant]
  const selectsOwner =
    route &&
    mt.kind === 'host_attested' &&
    pt.kind === 'host_attested' &&
    foldIdentityText(d.value) === mt.id &&
    (d.base === undefined || foldIdentityText(d.base) === pt.id)
  const req = c.probe.request
  const sent = requestBodyObservation(req.body)
  const body = sent === null ? '' : observedBodyText(sent)
  // A body with a digest-only / lossy leaf (bytes the host never read) may name the node (fail closed).
  const namesNode =
    requestNamesHandle(req, o.id) ||
    body === null ||
    [req.target, body].some(t => boundedContains(t, o.id))
  return selectsOwner && !namesNode ? 'tenant_selector' : null
}

/** The probe target carries no query, escape or fragment (one literal page). */
const plainTarget = (x: BindingExchange): boolean =>
  ![...x.request.target].some(ch => ch === '?' || ch === '%' || ch === '#')

/** A `Location` spelling two readers may resolve apart: a comma, whitespace, backslash or control character. */
const foldedLocation = (loc: string): boolean =>
  [...loc].some(ch => {
    const code = ch.charCodeAt(0)
    return ch === ',' || ch === '\\' || ch.trim() === '' || code <= 0x1f || code === 0x7f
  })

/**
 * N3-302 (legacy `denialRedirectTarget`): the target path segments of a redirect shaped like an authorization-denial
 * bounce: ONE `Location` resolving on the exchange's own http(s) origin with no query, fragment or escape, off the
 * canonical page, and no cookie set (a session reset). `unobservable`: a header plane custody did not keep.
 */
function redirectTarget(
  c: PrgSealedCase,
  e: BindingExchange,
  page: readonly string[],
): readonly string[] | 'unobservable' | null {
  if (foldStatus(statusOf(c.view, e)).kind !== 'redirect') return null
  const lines = c.view.wireHeaders(e.ref, 'response', 'location')
  const cookies = c.view.wireHeaders(e.ref, 'response', 'set-cookie')
  if ('kind' in lines || 'kind' in cookies) return 'unobservable'
  const loc = lines.length === 1 ? c.view.read(lines[0]!).trim() : ''
  const base = URL.parse(e.request.target, e.origin)
  const t = loc !== '' && base !== null ? URL.parse(loc, base) : null
  if (
    t === null ||
    base === null ||
    foldedLocation(loc) ||
    (base.protocol !== 'http:' && base.protocol !== 'https:') ||
    t.origin !== base.origin ||
    t.search !== '' ||
    t.hash !== '' ||
    t.pathname.includes('%') ||
    cookies.length > 0
  )
    return null
  const segs = requestPathSegments(t.pathname)
  return segs === null || sameSegments(segs, page) ? null : segs
}

/**
 * N3-302 (legacy `forbiddenRedirectFollow`): the same session (credential fingerprint) read exactly the bounce target
 * among `pool`, and EVERY such read is the same principal's on the origin, a strict `403` naming neither the canary
 * nor the node (a `401`, a `2xx` login form or home page never is).
 */
function forbiddenFollow(
  c: PrgSealedCase,
  o: PrgCreated,
  e: BindingExchange,
  pool: readonly BindingExchange[],
): boolean {
  const target = redirectTarget(c, e, o.page.segments)
  const fp = e.credentialFingerprint
  if (target === null || target === 'unobservable' || fp === null) return false
  const reads = pool.filter(x => {
    const segs = pathOf(x)
    return (
      x.ref !== e.ref &&
      x.credentialFingerprint === fp &&
      segs !== null &&
      sameSegments(segs, target)
    )
  })
  return (
    reads.length > 0 &&
    reads.every(
      f =>
        f.origin === e.origin &&
        samePrincipal(f, e) &&
        isRead(f) &&
        foldStatus(statusOf(c.view, f)).kind === 'forbidden' &&
        plainTarget(f) &&
        !responseMentions(c, f, c.canary) &&
        !responseMentions(c, f, o.id),
    )
  )
}

/**
 * COHORT-B-N3-HTML-PEER (legacy `ownerExclusiveDenials`): the owner-exclusive denial witnesses of a same-tenant probe,
 * else `null` (fail closed):
 *   - the canonical page ENDS at the node (an owner-only sub-view never proves the record page owner-exclusive), and
 *     the probe is not that page on the readback's origin;
 *   - the owner was never refused that page (`401` / `403`, or a denial-shaped redirect, followed or not), and no other
 *     principal, anonymous included, was ever served it a 2xx;
 *   - >= 1 witness surely after the create and before the probe: the prober's read of exactly that page bound to the
 *     owner readback's operation and origin, on the probe's own credential fingerprint, answered a strict `401` / `403`
 *     or an N3-302 redirect whose forbidden follow lies in that window, naming neither the canary nor the node.
 * The witnesses are returned so the foreign-sighting veto skips their request-plane mention (a denial showed nothing).
 */
export function peerDenials(c: PrgSealedCase, o: PrgCreated): ReadonlySet<BindingExchange> | null {
  const fp = c.probe.credentialFingerprint
  const page = o.page.segments
  const canon = (e: BindingExchange): boolean => {
    const segs = pathOf(e)
    return e.origin === o.at.origin && segs !== null && sameSegments(segs, page)
  }
  const authDenied = (e: BindingExchange) => outcomeIsAuthDenial(foldStatus(statusOf(c.view, e)))
  const ownerRefused = (e: BindingExchange) => authDenied(e) || redirectTarget(c, e, page) !== null
  if (
    fp === null ||
    o.page.index !== page.length - 1 ||
    canon(c.probe) ||
    c.ledger.some(
      e => canon(e) && (samePrincipal(e, o.at) ? ownerRefused(e) : isSuccess(statusOf(c.view, e))),
    )
  )
    return null
  const between = c.ledger.filter(
    e => surelyBefore(c.view, o.mint, e) && surelyBefore(c.view, e, c.probe),
  )
  const denied = (e: BindingExchange): boolean =>
    authDenied(e) ||
    forbiddenFollow(
      c,
      o,
      e,
      between.filter(x => surelyBefore(c.view, e, x)),
    )
  const witnesses = between.filter(
    e =>
      canon(e) &&
      samePrincipal(e, c.probe) &&
      isRead(e) &&
      plainTarget(e) &&
      e.credentialFingerprint === fp &&
      sameOperation(o.at, e, true) &&
      denied(e) &&
      !responseMentions(c, e, c.canary) &&
      !responseMentions(c, e, o.id),
  )
  return witnesses.length > 0 ? new Set(witnesses) : null
}
