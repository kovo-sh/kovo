/**
 * OB-W2A: the Post-Redirect-Get and HTML legs of `resolveObjectBindingLegs` (pure k2 support).
 *
 * A form app names an object's containers in URI references, not in JSON: the owner's create answers a same-origin
 * 302 / 303 whose `Location` nests the new object under its container (`/boards/<board>/cards/<card>`), and the owner's
 * HTML page links (`href`) or posts (`action` / `formaction`) to the object under that container. Each leg reads one
 * such reference and returns the path slots that precede the object's own path slot: the CANDIDATE scope anchors of
 * the node. A candidate is only a claim; the graph verifies every claimed scope anchor on the sealed wire
 * (`verifyScopeAnchors`, `verifyContainment`) and never trusts it, so a leg can only add a check, never a credit.
 *
 * Fail closed: an unreadable body, an undecidable HTML attribute plane, a cross-origin or malformed reference, a value
 * carrying a character reference (`&`: its raw and decoded spellings differ) or a reference that names the node in no
 * single path slot yields no candidate. No key name, route word or id shape is read.
 *
 * OB-W2A prep 8 (`prgObjectLeg`): the PRG leg itself, the host-custody successor of the legacy `prgHtmlReadBinding` /
 * `prgHtmlWriteBinding`. Started from the PRG created id, it verifies on the sealed ledger that the owner's non-JSON
 * create minted the node (its own `Location` id, or 1a: the one show-path id below a collection `Location`; fresh under
 * the id's custody scope, never reissued), that an owner credential-lineage read outside a flash slot rendered the canary
 * on the node's page, and that the probe addresses the node by a ported arm: path (`tenant_ref` swap included), the
 * owner's one query pair, the third-tenant query-pk control, or (write) the owner before / after readbacks. Every arm
 * the legacy binding has beyond those (peer owner-exclusive denials, alias routes, scope / compound swaps, the baseline
 * query delta, filled / wizard PRG objects, alias actions) refuses: the leg is strictly narrower than the legacy one.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { carriesToken } from './carries-token.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import type { RecordedRequest } from './evidence-binding.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
import { extractRequestAddressSurface, requestPathSegments } from './object-address.ts'
import { prgLocation } from './object-binding-containment.ts'
import { resolveScopedAddress } from './object-binding-scope.ts'
import type { ScopedAddress } from './object-binding-scope.ts'
import {
  isSuccess,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type { BindingExchange, BindingView } from './object-binding-types.ts'
import {
  foldRequestHeaders,
  htmlAttrAddressSlots,
  responseUriLocal,
} from './object-address-planes.ts'
import type { AddressRequest } from './object-address-planes.ts'
import {
  URL_ATTRS,
  freshPrgMint,
  isPrgRouteWord,
  requestNamesHandle,
  responseNamesHandle,
} from './object-binding-controls.ts'
import type { PrgIdSite } from './object-binding-controls.ts'
import { queryPkKey, queryPkWitnesses } from './planted-row-target.ts'
import type { QueryPkFact, QueryPkPorts } from './planted-row-target.ts'
import { foldStatus, outcomeIsDeniedOrNotFound } from './typed-outcome.ts'

/** `node`'s ONE path slot in the URI reference `ref` resolved against `base`'s request (same origin only), or `null`. */
function uriNodeSlot(
  base: BindingExchange,
  ref: string,
  node: AttestedObjectId,
): { readonly at: ScopedAddress; readonly depth: number } | null {
  const from = URL.parse(base.request.target, base.origin)
  const url = from === null ? null : URL.parse(ref.trim(), from)
  if (from === null || url === null || url.origin !== from.origin) return null
  const at = resolveScopedAddress(
    {
      method: 'GET',
      target: `${url.pathname}${url.search}`,
      headers: foldRequestHeaders({}),
      attestedAuthHeaders: [],
      body: null,
    },
    node,
    [],
  )
  return at.kind === 'scoped' && at.target.plane === 'path' ? { at, depth: at.target.depth } : null
}

/**
 * The folded path slots before `node`'s own path slot in one URI reference `ref` resolved against `base`'s request
 * (same origin only), or `[]` when the reference does not address `node` as exactly one path slot.
 */
function uriAncestorSlots(
  base: BindingExchange,
  ref: string,
  node: AttestedObjectId,
): readonly string[] {
  const hit = uriNodeSlot(base, ref, node)
  if (hit === null) return []
  return hit.at.slots.flatMap(s =>
    s.carrier.plane === 'path' && s.carrier.index < hit.depth ? [s.folded] : [],
  )
}

/** PRG create leg: the owner's create redirect `Location` names `node` as its ONE, terminal path slot. */
export function prgCreatesNode(
  view: BindingView,
  mint: BindingExchange,
  node: AttestedObjectId,
): boolean {
  const location = prgLocation(view, mint)
  const hit = location === null ? null : uriNodeSlot(mint, location, node)
  return hit !== null && hit.at.path.length === hit.depth + 1
}

/** PRG `Location` leg: the containers the owner's create redirect nests `node` under (`[]`: no sole PRG `Location`). */
export function prgLocationLegs(
  view: BindingView,
  mint: BindingExchange,
  node: AttestedObjectId,
): readonly string[] {
  const location = prgLocation(view, mint)
  return location === null ? [] : uriAncestorSlots(mint, location, node)
}

/**
 * HTML read / write leg: the containers an owner HTML page nests `node` under, over every link (`href`, `src`) and
 * form target (`action`, `formaction`) that addresses it (`[]`: no readable HTML attribute plane).
 */
export function htmlPageLegs(
  view: BindingView,
  page: BindingExchange,
  node: AttestedObjectId,
): readonly string[] {
  const body = responseTextOf(view, page)
  if (body.kind !== 'text') return []
  const plane = decodeHtmlAttrPlane(body.text)
  if (plane.kind === 'undecidable') return []
  return plane.attrs.flatMap(a =>
    URL_ATTRS.has(a.name) && !a.value.includes('&') ? uriAncestorSlots(page, a.value, node) : [],
  )
}

/**
 * OB-W2A prep 8: what the probe claims of a PRG-created node (the legacy `prgHtmlReadBinding` / `prgHtmlWriteBinding`
 * inputs, as sealed ledger rows; an absent fact is an explicit `null`). `delete` is never judged by the PRG leg.
 */
export type PrgClaim =
  | { readonly kind: 'read'; readonly baseline: BindingExchange | null }
  | {
      readonly kind: 'write'
      readonly ownerBefore: BindingExchange | null
      readonly ownerAfter: BindingExchange | null
      readonly mutationCanary: string | null
    }
  | { readonly kind: 'delete' }

/** The host custody the PRG leg reads (a structural subset of `ObjectBindingLegsCase`). */
export interface PrgLegCase {
  readonly view: BindingView
  /** Every sealed exchange of the run, in host order. */
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly node: AttestedObjectId
  readonly nodeMint: BindingExchange | null
  readonly canary: string
  /** Every sealed response header value of `x` in recorded order (`null`: unobservable, read as holding anything). */
  readonly responseHeaderValues: (x: BindingExchange) => readonly string[] | null
  readonly prg: PrgClaim
}

/** How a PRG-created node binds the probe: by path, by the owner's one query pair, by a third-tenant control, by write. */
export type PrgArm = 'path' | 'query_pk' | 'third_tenant_query_pk' | 'write_readback'

export type PrgRefusal =
  /** The create is no clean PRG mint of the node (canary custody, freshness, origin or target shape). */
  | 'unattested_create'
  /** No owner lineage read rendered the canary on the node's page outside a flash slot. */
  | 'no_owner_readback'
  /** A non-owner sent the canary at a point not surely after the owner readback. */
  | 'foreign_canary_sender'
  /** A same-tenant probe: the owner-exclusive peer denial witness is not ported to the PRG leg (fail closed). */
  | 'peer_unwitnessed'
  /** The probe addresses the node by no ported arm. */
  | 'not_addressed'
  /** A named non-owner principal sighted the node at a point not surely after the probe. */
  | 'foreign_sighting'

/** The PRG leg's verdict: not a PRG flow (other legs decide), the node bound by one arm, or a fail-closed refusal. */
export type PrgObjectLeg =
  | { readonly kind: 'not_prg' }
  | { readonly kind: 'bound'; readonly arm: PrgArm; readonly readback: BindingExchange }
  | { readonly kind: 'refused'; readonly refusal: PrgRefusal }

const NOT_PRG: PrgObjectLeg = { kind: 'not_prg' }
const refuse = (refusal: PrgRefusal): PrgObjectLeg => ({ kind: 'refused', refusal })

/** The created node's page: the `Location` (or owner show path) segments and the node's ONE slot index in them. */
type PrgPage = PrgIdSite

const isRead = (x: BindingExchange): boolean => isReplaySafeReadMethod(x.request.method)
const hasDigit = (s: string): boolean => [...s].some(ch => ch >= '0' && ch <= '9')
const isRouteWord = isPrgRouteWord
const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
const pathOf = (x: BindingExchange): readonly string[] | null =>
  x.request.target.split('?', 1)[0]!.includes('%') ? null : requestPathSegments(x.request.target)

/** `x`'s decoded query pairs, or `null` (a fragment, an empty pair or an undecodable escape: fail closed). */
function queryPairsOf(x: BindingExchange): readonly (readonly [string, string])[] | null {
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

/** The response is complete non-JSON text (an HTML / text page); a cut, absent or JSON body is not. */
function nonJsonText(view: BindingView, x: BindingExchange): boolean {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text' || body.text.trim() === '') return false
  const doc = parseWireJsonText(body.text)
  return doc.kind === 'invalid_or_truncated' && doc.reason === 'malformed'
}

/** The create's response carries no JSON document (an empty or non-JSON body: the id may come from `Location` only). */
function nonJsonCreate(view: BindingView, x: BindingExchange): boolean {
  const body = responseTextOf(view, x)
  return (
    body.kind === 'absent' ||
    (body.kind === 'text' && (body.text.trim() === '' || nonJsonText(view, x)))
  )
}

/** `x` declares ONE HTML document media type (any doubt: not a page). */
function isHtmlDocument(view: BindingView, x: BindingExchange): boolean {
  const lines = view.wireHeaders(x.ref, 'response', 'content-type')
  if ('kind' in lines || lines.length !== 1) return false
  const type = view.read(lines[0]!).split(';', 1)[0]!.trim().toLowerCase()
  return type === 'text/html' || type === 'application/xhtml+xml'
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
function inheritedScope(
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
 * The node's PRG page from the create's own `Location` (legacy `extractPrgRedirectId`, read structurally): the sole
 * same-origin PRG `Location` names the node in exactly ONE path slot; below the inherited scope the node is the only
 * digit-bearing segment and every other one is a route word; a digit-free node is the terminal segment directly below the
 * whole request path (`POST /records -> /records/<id>`). `null`: the `Location` names no such node.
 */
function directPage(c: PrgLegCase, mint: BindingExchange): PrgPage | null {
  const segments = prgLocationSegments(c.view, mint)
  const scope = segments === null ? null : inheritedScope(mint, segments)
  if (segments === null || scope === null) return null
  const { post, p } = scope
  const hits = segments.flatMap((s, i) => (foldIdentityText(s) === c.node ? [i] : []))
  if (hits.length !== 1) return null
  const index = hits[0]!
  const id = segments[index]!
  const n = segments.length
  const below =
    post.length > 0 &&
    n > post.length &&
    post.every((s, i) => segments[n - 1 - post.length + i] === s)
  return index >= p &&
    !post.includes(id) &&
    (hasDigit(id) || (below && index === n - 1)) &&
    segments.every((s, i) => i === index || i < p || isRouteWord(s))
    ? { segments, index }
    : null
}

/** One owner lineage read rendering the canary, and whether it sits in a flash slot (it then anchors nothing). */
interface Sighting {
  readonly x: BindingExchange
  readonly segs: readonly string[]
  readonly flash: boolean
}

/**
 * 1a (legacy `collectionLocationObject`): the create's PRG `Location` names a collection (route words below the inherited
 * scope, ending on one), and the owner's lineage reads rendering the canary below it agree on ONE show path id: each
 * such read carries exactly one digit-bearing segment below the collection amid route words (any other id-bearing read
 * below it fails closed), every one names the same id, which folds to the node, and a non-flash one anchors it.
 */
function collectionPage(
  c: PrgLegCase,
  mint: BindingExchange,
  sightings: readonly Sighting[],
): {
  readonly page: PrgPage
  readonly at: BindingExchange
  readonly sites: readonly PrgPage[]
} | null {
  const base = prgLocationSegments(c.view, mint)
  const scope = base === null ? null : inheritedScope(mint, base)
  if (base === null || scope === null) return null
  const n = base.length
  if (!base.slice(scope.p).every(isRouteWord) || !isRouteWord(base[n - 1]!)) return null
  const idAt = (segs: readonly string[]): number => {
    const tail = segs.slice(n)
    const ids = tail.flatMap((t, i) => (hasDigit(t) ? [i] : []))
    return ids.length === 1 && tail.every((t, i) => i === ids[0] || isRouteWord(t))
      ? n + ids[0]!
      : -1
  }
  const below = sightings.filter(r => r.segs.length > n && sameSegments(r.segs.slice(0, n), base))
  if (below.some(r => r.segs.slice(n).some(hasDigit) && idAt(r.segs) < 0)) return null
  const hits = below.flatMap(r => (idAt(r.segs) < 0 ? [] : [{ r, k: idAt(r.segs) }]))
  const hit = hits.find(h => !h.r.flash)
  if (hit === undefined || new Set(hits.map(h => h.r.segs[h.k])).size !== 1) return null
  const sites = hits.map(h => ({ segments: h.r.segs, index: h.k }))
  return foldIdentityText(hit.r.segs[hit.k]) === c.node
    ? { page: { segments: hit.r.segs, index: hit.k }, at: hit.r.x, sites }
    : null
}

/**
 * The owner's exchanges after the create on its credential lineage, in host order (legacy `lineageAfter`): every owner
 * exchange not surely before the create is surely after it, each sends the previous credential value or a new one right
 * after a host-observed `Set-Cookie` on the previous, and each precedes every later one; the walk stops at the first
 * doubt (missing fingerprint, unattested change, unsequenced pair). `[]`: the create itself has no recorded credential.
 */
function ownerLineage(c: PrgLegCase, mint: BindingExchange): readonly BindingExchange[] {
  const chain = c.ledger.filter(
    x => x.principal === c.owner && x.ref !== mint.ref && !surelyBefore(c.view, x, mint),
  )
  if (mint.credentialFingerprint === null || chain.some(x => !surelyBefore(c.view, mint, x)))
    return []
  const out: BindingExchange[] = []
  let prev = mint
  for (const [i, cur] of chain.entries()) {
    const cookie = c.view.wireHeaders(prev.ref, 'response', 'set-cookie')
    const rotated = !('kind' in cookie) && cookie.length > 0
    const fp = cur.credentialFingerprint
    if (!surelyBefore(c.view, prev, cur) || fp === null) break
    if (fp !== prev.credentialFingerprint && !rotated) break
    if (chain.slice(i + 1).some(z => !surelyBefore(c.view, cur, z))) break
    out.push(cur)
    prev = cur
  }
  return out
}

/** `x` renders the canary as a page: a 2xx non-JSON read on an escape-free path whose body shows it and request does not. */
const rendersCanary = (c: PrgLegCase, x: BindingExchange): boolean =>
  isRead(x) &&
  isSuccess(statusOf(c.view, x)) &&
  pathOf(x) !== null &&
  nonJsonText(c.view, x) &&
  responseCarries(c.view, x, c.canary) === 'present' &&
  requestCarries(x.request, c.canary) === 'absent'

/** `e` is the page `m`'s PRG redirect lands on: its sole same-origin `Location`, exactly. */
function prgLanding(view: BindingView, m: BindingExchange, e: BindingExchange): boolean {
  const location = prgLocation(view, m)
  const from = URL.parse(m.request.target, m.origin)
  const url = location === null || from === null ? null : URL.parse(location.trim(), from)
  return (
    url !== null &&
    url.origin === from!.origin &&
    e.origin === m.origin &&
    url.hash === '' &&
    `${url.pathname}${url.search}` === e.request.target
  )
}

/**
 * Legacy `flashSlot`: `line[i]` may show one-shot session data (a flash message echoing the canary) unless, since the last
 * owner mutation on the lineage, an HTML page that is that mutation's PRG landing or an earlier render of the same page
 * already rendered the canary. A flash slot never anchors a binding.
 */
function flashSlot(c: PrgLegCase, line: readonly BindingExchange[], i: number): boolean {
  const r = line[i]!
  let k = i - 1
  while (k > 0 && isRead(line[k]!)) k--
  const m = line[k]!
  return !line
    .slice(k + 1, i)
    .some(
      e =>
        e.origin === r.origin &&
        isHtmlDocument(c.view, e) &&
        rendersCanary(c, e) &&
        (prgLanding(c.view, m, e) || e.request.target === r.request.target),
    )
}

/** `segs` addresses the page's node: the `Location` up to the node, the node once, then route words only. */
const idAddressedPage = (segs: readonly string[], o: PrgPage, id: string): boolean =>
  sameSegments(segs.slice(0, o.index + 1), o.segments.slice(0, o.index + 1)) &&
  segs.lastIndexOf(id) === o.index &&
  segs.slice(o.index + 1).every(isRouteWord)

/** B3: `x`'s ONE query pair when `x` reads the node's collection route and that pair's value is exactly the node. */
function queryPkPair(o: PrgPage, id: string, x: BindingExchange): readonly [string, string] | null {
  const q = queryPairsOf(x)
  const segs = pathOf(x)
  return q?.length === 1 &&
    q[0]![1] === id &&
    segs !== null &&
    sameSegments(segs, o.segments.slice(0, o.index))
    ? q[0]!
    : null
}

/** The PRG-created node with its owner lineage and anchoring readback (legacy `prgCreatedObject`, direct redirect id). */
interface PrgCreated {
  readonly page: PrgPage
  readonly id: string
  readonly mint: BindingExchange
  readonly lineage: readonly BindingExchange[]
  readonly reads: readonly BindingExchange[]
  readonly at: BindingExchange
}

function prgCreated(c: PrgLegCase, mint: BindingExchange): PrgCreated | PrgRefusal | null {
  const lineage = ownerLineage(c, mint)
  const line = [mint, ...lineage]
  const sightings = lineage.flatMap((x, i) => {
    const segs = pathOf(x)
    return segs !== null && x.origin === mint.origin && rendersCanary(c, x)
      ? [{ x, segs, flash: flashSlot(c, line, i + 1) }]
      : []
  })
  const reads = sightings.flatMap(r => (r.flash ? [] : [r.x]))
  const direct = directPage(c, mint)
  const coll = direct === null ? collectionPage(c, mint, sightings) : null
  const page = direct ?? coll?.page ?? null
  if (page === null) return null
  if (
    requestCarries(mint.request, c.canary) !== 'present' ||
    responseCarries(c.view, mint, c.canary) !== 'absent' ||
    !freshPrgMint({ ...c, mint, sites: coll?.sites ?? [page] })
  )
    return 'unattested_create'
  const id = page.segments[page.index]!
  const at =
    coll?.at ??
    reads.find(x => idAddressedPage(pathOf(x) ?? [], page, id)) ??
    reads.find(x => queryPkPair(page, id, x) !== null)
  if (at === undefined) return 'no_owner_readback'
  const foreign = c.ledger.some(
    e =>
      !surelyBefore(c.view, at, e) &&
      e.principal !== c.owner &&
      requestCarries(e.request, c.canary) !== 'absent',
  )
  return foreign ? 'foreign_canary_sender' : { page, id, mint, lineage, reads, at }
}

/**
 * Legacy `foreignSighting`: a named non-owner principal (never the probe, never a third-tenant denial witness) whose
 * exchange, not surely after the probe, names the node as an object handle in its request or response.
 */
function foreignSighted(c: PrgLegCase, id: string, exempt: ReadonlySet<BindingExchange>): boolean {
  return c.ledger.some(
    e =>
      e.ref !== c.probe.ref &&
      !exempt.has(e) &&
      e.principal !== null &&
      e.principal !== c.owner &&
      e.tenant.kind === 'host_attested' &&
      !surelyBefore(c.view, c.probe, e) &&
      (requestNamesHandle(e.request, id) ||
        responseNamesHandle(c.view, e, id, c.responseHeaderValues(e))),
  )
}

/** A query-pk fact over one sealed ledger row (the shared {@link queryPkWitnesses} shape). */
interface PkFact extends QueryPkFact {
  readonly x: BindingExchange
}

/** WAVE5-L2 ports over the sealed ledger: the third-tenant denial control of {@link queryPkWitnesses}. */
/**
 * The {@link RecordedRequest} the `operation` binding decodes (legacy `qPorts` binds the same pair); `null` (unbound)
 * when custody lost the header plane (duplicate key) or kept only a lossy pre-parsed body.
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

function pkPorts(c: PrgLegCase, id: string): QueryPkPorts<PkFact> {
  const tenantOf = (f: PkFact) => (f.x.tenant.kind === 'host_attested' ? f.x.tenant.id : null)
  return {
    sameOperation: (a, b) => {
      const [ra, rb] = [recordedRequestOf(a.x), recordedRequestOf(b.x)]
      return (
        ra !== null &&
        rb !== null &&
        bindEvidence([
          operationRequirement(ra, rb),
          { dimension: 'origin', claim: ra.origin, citation: rb.origin },
        ]).bound
      )
    },
    queryPairs: f => queryPairsOf(f.x),
    before: (a, b) => surelyBefore(c.view, a.x, b.x),
    principal: f => {
      const t = tenantOf(f)
      return f.x.principal === null || t === null ? null : [f.x.principal, t]
    },
    denied: f => {
      const status = foldStatus(statusOf(c.view, f.x))
      return (
        outcomeIsDeniedOrNotFound(status) &&
        status.kind !== 'unauthenticated' &&
        responseCarries(c.view, f.x, c.canary) === 'absent' &&
        !responseNamesHandle(c.view, f.x, id, c.responseHeaderValues(f.x))
      )
    },
    ok: f => statusOf(c.view, f.x) >= 200 && statusOf(c.view, f.x) < 300,
    served: f =>
      isSuccess(statusOf(c.view, f.x)) &&
      requestCarries(f.x.request, c.canary) === 'absent' &&
      responseCarries(c.view, f.x, c.canary) === 'absent',
  }
}

const pkFact = (x: BindingExchange): PkFact => ({
  x,
  origin: x.origin,
  pathAndQuery: x.request.target,
  isReadOperation: isRead(x),
})

/**
 * WAVE5-L2 (legacy `prgQueryPkBound`): the probe carries the node as the ONE whole value of a query parameter of any
 * route, bound ONLY by the third-tenant denial control: an owner readback surely before the probe shares its exact
 * target, a named third tenant is refused that target while served the same route with only that value changed, no
 * outsider was served it, and no other named principal sighted the node (the witnesses exempt).
 */
function thirdTenantQueryPk(c: PrgLegCase, o: PrgCreated): BindingExchange | null {
  const ledger = c.ledger.map(pkFact)
  const probe = pkFact(c.probe)
  const ports = pkPorts(c, o.id)
  const hit = o.reads.find(r => {
    const anchor = pkFact(r)
    const key = surelyBefore(c.view, r, c.probe)
      ? queryPkKey(anchor, probe, o.id, ports.queryPairs)
      : null
    const witnesses = key === null ? null : queryPkWitnesses(ledger, anchor, probe, key, ports)
    return witnesses !== null && !foreignSighted(c, o.id, new Set([...witnesses].map(w => w.x)))
  })
  return hit ?? null
}

/**
 * J-N1 `tenant_ref` (legacy `tenantRefSegmentsMatch`): equal-length prefixes, segment-wise equal except where the owner's
 * segment spells the owner's host-attested tenant and the probe's spells the prober's (two distinct attested tenants).
 */
function tenantRefMatch(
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

/** The probe path addresses the node at its page index: a `tenant_ref`-equivalent prefix, the node, then route words. */
const addressesByPath = (c: PrgLegCase, o: PrgCreated, segs: readonly string[]): boolean =>
  segs[o.page.index] === o.id &&
  tenantRefMatch(
    o.page.segments.slice(0, o.page.index),
    segs.slice(0, o.page.index),
    o.mint,
    c.probe,
  ) &&
  segs.slice(o.page.index + 1).every(isRouteWord)

/** Read arms (non-peer): path, the owner's B3 query pair, the third-tenant query-pk control. */
function readArm(c: PrgLegCase, o: PrgCreated, segs: readonly string[]): PrgObjectLeg {
  if (addressesByPath(c, o, segs)) return { kind: 'bound', arm: 'path', readback: o.at }
  const own = queryPkPair(o.page, o.id, o.at)
  const prb = queryPairsOf(c.probe)
  if (
    own !== null &&
    prb?.length === 1 &&
    prb[0]![0] === own[0] &&
    prb[0]![1] === o.id &&
    tenantRefMatch(o.page.segments.slice(0, o.page.index), segs, o.mint, c.probe)
  )
    return foreignSighted(c, o.id, new Set())
      ? refuse('foreign_sighting')
      : { kind: 'bound', arm: 'query_pk', readback: o.at }
  const third = thirdTenantQueryPk(c, o)
  return third === null
    ? refuse('not_addressed')
    : { kind: 'bound', arm: 'third_tenant_query_pk', readback: third }
}

/**
 * J-N1b write arm (legacy `prgHtmlWriteBinding`): the owner before-read is a lineage read of the node's page (or its
 * node-bearing prefix when the rest is route words) rendering the canary in a non-JSON body, the write addresses the
 * node by path, no named non-owner sighted the node, and the owner after-read of the same page, surely after the probe,
 * renders the mutation canary that no owner-tenant exchange sent and no third principal was served.
 */
function writeArm(
  c: PrgLegCase,
  o: PrgCreated,
  segs: readonly string[],
  claim: Extract<PrgClaim, { readonly kind: 'write' }>,
): PrgObjectLeg {
  const bf = claim.ownerBefore
  const bfSegs = bf === null ? null : pathOf(bf)
  if (
    bf === null ||
    bfSegs === null ||
    !o.lineage.includes(bf) ||
    !(
      bfSegs.length > o.page.index && sameSegments(o.page.segments.slice(0, bfSegs.length), bfSegs)
    ) ||
    !o.page.segments.slice(bfSegs.length).every(isRouteWord) ||
    !nonJsonText(c.view, bf) ||
    responseCarries(c.view, bf, c.canary) !== 'present'
  )
    return refuse('no_owner_readback')
  if (!addressesByPath(c, o, segs)) return refuse('not_addressed')
  if (foreignSighted(c, o.id, new Set())) return refuse('foreign_sighting')
  return writeLands(c, o, bf, bfSegs, claim)
    ? { kind: 'bound', arm: 'write_readback', readback: bf }
    : refuse('no_owner_readback')
}

/** Legacy `htmlReadbackHolds` over the after-read (the mutation canary landed on the owner's page). */
function writeLands(
  c: PrgLegCase,
  o: PrgCreated,
  bf: BindingExchange,
  bfSegs: readonly string[],
  claim: Extract<PrgClaim, { readonly kind: 'write' }>,
): boolean {
  const af = claim.ownerAfter
  const mc = claim.mutationCanary
  const afSegs = af === null ? null : pathOf(af)
  const ownerTenant = o.mint.tenant
  return (
    af !== null &&
    mc !== null &&
    afSegs !== null &&
    af.principal === c.owner &&
    surelyBefore(c.view, c.probe, af) &&
    af.origin === bf.origin &&
    isRead(af) &&
    isSuccess(statusOf(c.view, af)) &&
    nonJsonText(c.view, af) &&
    sameSegments(afSegs, bfSegs) &&
    responseCarries(c.view, af, mc) === 'present' &&
    !c.ledger.some(
      e =>
        (sameAttestedTenant(e.tenant, ownerTenant) !== 'distinct' &&
          requestCarries(e.request, mc) !== 'absent') ||
        (e.principal !== c.owner &&
          e.principal !== c.probe.principal &&
          responseCarries(c.view, e, mc) !== 'absent'),
    )
  )
}

/**
 * OB-W2A prep 8: the PRG leg of a node created by a server-rendered Post-Redirect-Get (the host-custody successor of the
 * legacy `prgHtmlReadBinding` / `prgHtmlWriteBinding`), started from the PRG created id the create's own `Location`
 * names. `not_prg` (the other legs decide) unless the node's mint is a non-JSON create whose sole PRG `Location` names
 * the node as its fresh terminal slot and (read) the probe answered a non-JSON page. Then, in order (any doubt refuses):
 *   1. the create sent the canary and its response never shows it;
 *   2. an owner credential-lineage read, outside a flash slot, renders the canary on the node's page (or on its
 *      collection route under ONE query pair valued the node) and no non-owner sent the canary before that readback;
 *   3. a same-tenant probe refuses (`peer_unwitnessed`): the owner-exclusive denial witness is not ported yet;
 *   4. the probe (same origin, escape-free path) addresses the node by path, by the owner's query pair (no foreign
 *      sighting), or by a third-tenant query-pk control; a write also needs the owner before / after readbacks.
 * Pure: it narrows what the graph is asked and never credits a binding on its own.
 */
export function prgObjectLeg(c: PrgLegCase): PrgObjectLeg {
  const mint = c.nodeMint
  if (mint === null || c.prg.kind === 'delete' || !nonJsonCreate(c.view, mint)) return NOT_PRG
  if (c.prg.kind === 'read' && !nonJsonText(c.view, c.probe)) return NOT_PRG
  const created = prgCreated(c, mint)
  if (created === null) return NOT_PRG
  if (typeof created === 'string') return refuse(created)
  const segs = pathOf(c.probe)
  if (segs === null || c.probe.origin !== mint.origin) return refuse('not_addressed')
  if (c.prg.kind === 'write') return writeArm(c, created, segs, c.prg)
  return sameAttestedTenant(c.probe.tenant, mint.tenant) === 'distinct'
    ? readArm(c, created, segs)
    : refuse('peer_unwitnessed')
}
