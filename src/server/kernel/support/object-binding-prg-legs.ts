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
 * OB-W2A prep 8 / OB-B2 (`prgObjectLeg`): the PRG leg itself, the sole authority on server-rendered PRG bindings (the
 * legacy `prgHtmlReadBinding` / `prgHtmlWriteBinding` are deleted). Started from the PRG created id (`prgStartIds`), it
 * verifies on the sealed ledger that the owner's non-JSON create minted the node (its own `Location` id, or 1a: the one
 * show-path id below a collection `Location`; fresh under the id's custody scope, never reissued), that an owner
 * credential-lineage read outside a flash slot rendered the canary on the node's page, and that the probe addresses
 * the node by one arm of `object-binding-prg-arms.ts` (path, alias routes / actions, scope / compound swaps, the owner
 * query pair, the third-tenant query-pk control, the baseline query delta; a same-tenant probe only beside the
 * owner-exclusive denial witness), (write) the owner before / after readbacks, or (delete) the owner before-read.
 * The source's id custody ({@link PrgIdCustody}) gates every arm: a route-word-spelled id binds at the owner's exact
 * page prefix only.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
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
import { foldRequestHeaders } from './object-address-planes.ts'
import {
  URL_ATTRS,
  freshPrgMint,
  requestNamesHandle,
  responseNamesHandle,
} from './object-binding-controls.ts'
import { queryPkWitnesses, selectorKey } from './object-binding-selector-custody.ts'
import {
  aliasAction,
  aliasRoute,
  compoundSwap,
  foreignSighted,
  hasDigit,
  inheritedScope,
  isIdSegment,
  isRead,
  isRouteWord,
  isStaticWord,
  listingArm,
  pathOf,
  peerDenials,
  pkFact,
  pkPorts,
  prgLocationSegments,
  queryPairsOf,
  redirectSite,
  refuse,
  sameSegments,
  scopeSwap,
  tenantRefMatch,
} from './object-binding-prg-arms.ts'
import type {
  PrgArm,
  PrgClaim,
  PrgCreated,
  PrgObjectLeg,
  PrgPage,
  PrgRefusal,
  PrgSealedCase,
} from './object-binding-prg-arms.ts'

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

export type { PrgArm, PrgClaim, PrgObjectLeg } from './object-binding-prg-arms.ts'

/** The PRG leg's case: the sealed custody plus the node it is started from. */
export interface PrgLegCase extends PrgSealedCase {
  readonly node: AttestedObjectId
}

/** The arms whose probe reads a listing of the node (the oracle judges it as a collection read: B10a audience). */
export const PRG_ARM_LISTS: Readonly<Record<PrgArm, boolean>> = {
  path: false,
  alias_route: false,
  scope_swap: false,
  compound_swap: false,
  query_pk: false,
  third_tenant_query_pk: false,
  query_token: true,
  tenant_selector: true,
  write_readback: false,
  alias_action: false,
  delete_readback: false,
}

const NOT_PRG: PrgObjectLeg = { kind: 'not_prg' }
const bound = (arm: PrgArm, readback: BindingExchange): PrgObjectLeg => ({
  kind: 'bound',
  arm,
  readback,
})

/** The probe's audience: another tenant, or a same-tenant peer beside its owner-exclusive denial witnesses. */
type PrgAudience =
  | { readonly kind: 'cross_tenant' }
  | { readonly kind: 'peer'; readonly witnesses: ReadonlySet<BindingExchange> }

/** The probe path addresses the node at its page index: a `tenant_ref`-equivalent prefix, the node, then route words. */
const addressesByPath = (c: PrgSealedCase, o: PrgCreated, segs: readonly string[]): boolean =>
  segs[o.page.index] === o.id &&
  tenantRefMatch(
    o.page.segments.slice(0, o.page.index),
    segs.slice(0, o.page.index),
    o.mint,
    c.probe,
  ) &&
  segs.slice(o.page.index + 1).every(isRouteWord)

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

/**
 * WAVE5-L2 (legacy `prgQueryPkBound`): the probe carries the node as the ONE whole value of a query parameter of any
 * route, bound ONLY by the third-tenant denial control: an owner readback surely before the probe shares its exact
 * target, a named third tenant is refused that target while served the same route with only that value changed, no
 * outsider was served it, and no other named principal sighted the node (the witnesses exempt).
 */
function thirdTenantQueryPk(c: PrgSealedCase, o: PrgCreated): BindingExchange | null {
  const ledger = c.ledger.map(pkFact)
  const probe = pkFact(c.probe)
  const ports = pkPorts(c, o.id)
  const hit = o.reads.find(r => {
    const anchor = pkFact(r)
    const key = surelyBefore(c.view, r, c.probe)
      ? selectorKey(anchor, probe, o.id, ports.planes)
      : null
    const witnesses = key === null ? null : queryPkWitnesses(ledger, anchor, probe, key, ports)
    return witnesses !== null && !foreignSighted(c, o.id, new Set([...witnesses].map(w => w.x)))
  })
  return hit ?? null
}

/**
 * The read arms over a PRG-created node, in the legacy order (any doubt refuses): `path` (a peer also needs no foreign
 * sighting), `alias_route`, then cross-tenant only `scope_swap` and `compound_swap`; the owner's B3 query pair
 * (`query_pk`), the third-tenant query-pk control; then, cross-tenant only, the listing arms (`query_token`,
 * `tenant_selector`). A peer's denial witnesses are exempt from the foreign-sighting veto.
 */
function readArm(
  c: PrgSealedCase,
  o: PrgCreated,
  segs: readonly string[],
  audience: PrgAudience,
): PrgObjectLeg {
  const cross = audience.kind === 'cross_tenant'
  const exempt: ReadonlySet<BindingExchange> = cross ? new Set() : audience.witnesses
  const unseen = (arm: PrgArm, by: ReadonlySet<BindingExchange> = exempt): PrgObjectLeg =>
    foreignSighted(c, o.id, by) ? refuse('foreign_sighting') : bound(arm, o.at)
  if (addressesByPath(c, o, segs)) return cross ? bound('path', o.at) : unseen('path')
  if (aliasRoute(c, o, segs)) return unseen('alias_route')
  if (cross && scopeSwap(c, o, segs)) return unseen('scope_swap')
  const cs = cross ? compoundSwap(c, o) : null
  if (cs !== null) return unseen('compound_swap', cs)
  const own = queryPkPair(o.page, o.id, o.at)
  const prb = queryPairsOf(c.probe)
  if (
    own !== null &&
    prb?.length === 1 &&
    prb[0]![0] === own[0] &&
    prb[0]![1] === o.id &&
    tenantRefMatch(o.page.segments.slice(0, o.page.index), segs, o.mint, c.probe)
  )
    return unseen('query_pk')
  const third = thirdTenantQueryPk(c, o)
  if (third !== null) return bound('third_tenant_query_pk', third)
  const listing = cross ? listingArm(c, o, segs) : null
  return listing === null ? refuse('not_addressed') : bound(listing, o.at)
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
 * below it fails closed), every one names the same id, and a non-flash one anchors it.
 */
function collectionPage(
  view: BindingView,
  mint: BindingExchange,
  sightings: readonly Sighting[],
): {
  readonly page: PrgPage
  readonly at: BindingExchange
  readonly sites: readonly PrgPage[]
} | null {
  const base = prgLocationSegments(view, mint)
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
  return { page: { segments: hit.r.segs, index: hit.k }, at: hit.r.x, sites }
}

/**
 * The owner's exchanges after the create on its credential lineage, in host order (legacy `lineageAfter`): every owner
 * exchange not surely before the create is surely after it, each sends the previous credential value or a new one right
 * after a host-observed `Set-Cookie` on the previous, and each precedes every later one; the walk stops at the first
 * doubt (missing fingerprint, unattested change, unsequenced pair). `[]`: the create itself has no recorded credential.
 */
function ownerLineage(c: PrgSealedCase, mint: BindingExchange): readonly BindingExchange[] {
  const chain = c.ledger
    .filter(x => x.principal === c.owner && x.ref !== mint.ref && !surelyBefore(c.view, x, mint))
    .sort((a, b) => (surelyBefore(c.view, a, b) ? -1 : surelyBefore(c.view, b, a) ? 1 : 0))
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
const rendersCanary = (c: PrgSealedCase, x: BindingExchange): boolean =>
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
function flashSlot(c: PrgSealedCase, line: readonly BindingExchange[], i: number): boolean {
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

/** An owner credential lineage from a create, its canary sightings, and the non-flash ones (the anchoring readbacks). */
interface LineageReads {
  readonly lineage: readonly BindingExchange[]
  readonly sightings: readonly Sighting[]
  readonly reads: readonly BindingExchange[]
}

function lineageReads(c: PrgSealedCase, create: BindingExchange): LineageReads {
  const lineage = ownerLineage(c, create)
  const line = [create, ...lineage]
  const sightings = lineage.flatMap((x, i) => {
    const segs = pathOf(x)
    return segs !== null && x.origin === create.origin && rendersCanary(c, x)
      ? [{ x, segs, flash: flashSlot(c, line, i + 1) }]
      : []
  })
  return { lineage, sightings, reads: sightings.flatMap(r => (r.flash ? [] : [r.x])) }
}

const siteId = (page: PrgPage): string => page.segments[page.index]!

/** The node's PRG site: its id page, the lineage it is read on, and (1a / filled / wizard) its pinned readback. */
interface PrgSite extends Omit<LineageReads, 'sightings'> {
  readonly page: PrgPage
  readonly at: BindingExchange | null
}

/**
 * How far the PRG id's custody evidence reaches (the source's ownership evidence; the id's character class only, no
 * vocabulary):
 *   - `minted_token`: the id is no route word (it bears a digit or a non-route character), a handle the create minted;
 *     a probe naming it under its own tenant / scope prefix (a `tenant_ref` or scope-id swap) still names the owner's
 *     object;
 *   - `namespace_label`: the id is spelled in the route-word class ({@link isRouteWord}), so every namespace can spell
 *     the same segment: under another prefix the probe may reach its own namespace's page of that name, or one
 *     namespace-wide shared object the app resolves from any prefix, and the wire cannot tell either from the owner's
 *     private object. It binds only where the probe carries the owner's exact page `prefix`.
 */
type PrgIdCustody =
  | { readonly kind: 'minted_token' }
  | { readonly kind: 'namespace_label'; readonly prefix: readonly string[] }

/** The node's PRG source: its site plus the id's custody, decided once here and read by every arm. */
interface PrgSource extends PrgSite {
  readonly custody: PrgIdCustody
}

const idCustody = (page: PrgPage): PrgIdCustody =>
  isRouteWord(siteId(page))
    ? { kind: 'namespace_label', prefix: page.segments.slice(0, page.index) }
    : { kind: 'minted_token' }

/** The PRG-created node with the custody of its id. */
type CustodiedPrg = PrgCreated & { readonly custody: PrgIdCustody }

const assertNeverCustody = (custody: never): never => {
  throw new Error(`unhandled PRG id custody: ${JSON.stringify(custody)}`)
}

/** The probe path `segs` sits inside the id's custody: anywhere for a minted token, else at the owner's exact prefix. */
function custodyAdmits(custody: PrgIdCustody, segs: readonly string[]): boolean {
  switch (custody.kind) {
    case 'minted_token':
      return true
    case 'namespace_label':
      return sameSegments(segs.slice(0, custody.prefix.length), custody.prefix)
    default:
      return assertNeverCustody(custody)
  }
}

/** A named non-owner principal (anonymous included) named `id` at a point not surely after `at`. */
const namedBeyond = (c: PrgSealedCase, id: string, at: BindingExchange): boolean =>
  c.ledger.some(
    e =>
      e.principal !== c.owner &&
      !surelyBefore(c.view, at, e) &&
      (requestNamesHandle(e.request, id) ||
        responseNamesHandle(c.view, e, id, c.responseHeaderValues(e))),
  )

/** `cf` is the owner's own create of a FRESH PRG id at `site` (legacy `extractPrgRedirectId` custody). */
const freshOwnerSite = (c: PrgSealedCase, cf: BindingExchange): PrgPage | null => {
  const site = cf.principal === c.owner ? redirectSite(c.view, cf) : null
  return site !== null && freshPrgMint({ ...c, mint: cf, sites: [site] }) ? site : null
}

/**
 * C10V4 chained PRG (legacy `filledPrgObject`): the canary write `mint` (a 2xx or a PRG bounce) fills the object ONE
 * canary-free owner create surely before it minted by a fresh PRG redirect; the write's path is that `Location`'s id
 * prefix plus static words and sits on the create's credential lineage, an owner lineage read surely after the write
 * of an id-bearing `Location` prefix anchors it, and no other principal named the id not surely after that readback.
 */
function filledSource(c: PrgSealedCase, mint: BindingExchange): PrgSite | null {
  const fill = pathOf(mint)
  const settled = isSuccess(statusOf(c.view, mint)) || prgLocation(c.view, mint) !== null
  if (fill === null || isRead(mint) || !settled) return null
  const made = c.ledger.flatMap(cf => {
    if (
      cf.ref === mint.ref ||
      sameAttestedTenant(cf.tenant, mint.tenant) === 'distinct' ||
      !surelyBefore(c.view, cf, mint) ||
      requestCarries(cf.request, c.canary) !== 'absent' ||
      responseCarries(c.view, cf, c.canary) !== 'absent'
    )
      return []
    const site = freshOwnerSite(c, cf)
    const i = site?.index ?? -1
    return site !== null &&
      fill[i] === siteId(site) &&
      sameSegments(fill.slice(0, i), site.segments.slice(0, i)) &&
      fill.slice(i + 1).every(isStaticWord)
      ? [{ cf, site }]
      : []
  })
  if (made.length !== 1) return null
  const { cf, site } = made[0]!
  const { lineage, reads } = lineageReads(c, cf)
  const at = reads.find(x => {
    const segs = pathOf(x)
    return (
      segs !== null &&
      surelyBefore(c.view, mint, x) &&
      segs.length > site.index &&
      sameSegments(segs, site.segments.slice(0, segs.length))
    )
  })
  if (at === undefined || !lineage.includes(mint) || namedBeyond(c, siteId(site), at)) return null
  return { page: site, lineage, reads, at }
}

/**
 * PEEL-VOBM-PRG-WIZARD (legacy `wizardCommitPrgObject`): the canary step `mint` bounces to its own route, the NEXT owner
 * mutation on its lineage is ONE canary-free non-JSON `POST` on that route (no other owner mutation between them)
 * whose PRG redirect names a fresh id, and a later non-flash owner lineage read (never the commit's own landing) of that
 * id's page anchors it; no other principal named the id at a point not surely after that readback.
 */
function wizardSource(c: PrgSealedCase, mint: BindingExchange, line: LineageReads): PrgSite | null {
  const own = pathOf(mint)
  const loc = prgLocationSegments(c.view, mint)
  const post = (x: BindingExchange) => x.request.method.toUpperCase() === 'POST'
  if (own === null || loc === null || !post(mint) || !sameSegments(loc, own)) return null
  const cf = line.lineage.find(x => !isRead(x))
  const at = cf === undefined ? null : pathOf(cf)
  if (
    cf === undefined ||
    at === null ||
    cf.origin !== mint.origin ||
    !post(cf) ||
    !sameSegments(at, own) ||
    !nonJsonCreate(c.view, cf) ||
    requestCarries(cf.request, c.canary) !== 'absent' ||
    responseCarries(c.view, cf, c.canary) !== 'absent' ||
    c.ledger.some(
      e =>
        e.ref !== mint.ref &&
        e.ref !== cf.ref &&
        e.principal === c.owner &&
        !isRead(e) &&
        !surelyBefore(c.view, e, mint) &&
        !surelyBefore(c.view, cf, e),
    )
  )
    return null
  const site = freshOwnerSite(c, cf)
  const read =
    site === null
      ? undefined
      : line.reads.find(
          x => surelyBefore(c.view, cf, x) && idAddressedPage(pathOf(x) ?? [], site, siteId(site)),
        )
  if (site === null || read === undefined || namedBeyond(c, siteId(site), read)) return null
  return { page: site, lineage: line.lineage, reads: line.reads, at: read }
}

/**
 * The node's ONE PRG source, in the legacy order (`prgCreatedObject`): the create's own fresh `Location` id, else the
 * 1a fresh collection show page, else the C10V4 filled object, else the wizard commit (`null`: none), with the custody
 * its id's evidence reaches ({@link PrgIdCustody}).
 */
function prgSource(c: PrgSealedCase, mint: BindingExchange): PrgSource | null {
  const site = firstPrgSite(c, mint)
  return site === null ? null : { ...site, custody: idCustody(site.page) }
}

function firstPrgSite(c: PrgSealedCase, mint: BindingExchange): PrgSite | null {
  const line = lineageReads(c, mint)
  const { lineage, reads } = line
  const direct = redirectSite(c.view, mint)
  if (direct !== null && freshPrgMint({ ...c, mint, sites: [direct] }))
    return { page: direct, lineage, reads, at: null }
  const coll = collectionPage(c.view, mint, line.sightings)
  if (coll !== null && freshPrgMint({ ...c, mint, sites: coll.sites }))
    return { page: coll.page, lineage, reads, at: coll.at }
  return filledSource(c, mint) ?? wizardSource(c, mint, line)
}

/**
 * OB-B2: the id the PRG leg starts from for the node's mint (its ONE PRG source), still judged in full by
 * {@link prgObjectLeg} (`[]`: no non-JSON PRG create).
 */
export function prgStartIds(c: PrgSealedCase): readonly string[] {
  const mint = c.nodeMint
  if (mint === null || !nonJsonCreate(c.view, mint)) return []
  const src = prgSource(c, mint)
  return src === null ? [] : [siteId(src.page)]
}

/** The PRG-created node with its owner lineage and anchoring readback (legacy `prgCreatedObject`). */
function prgCreated(c: PrgLegCase, mint: BindingExchange): CustodiedPrg | PrgRefusal | null {
  const src = prgSource(c, mint)
  if (src === null || foldIdentityText(siteId(src.page)) !== c.node) return null
  const { page, lineage, reads, custody } = src
  if (
    requestCarries(mint.request, c.canary) !== 'present' ||
    responseCarries(c.view, mint, c.canary) !== 'absent'
  )
    return 'unattested_create'
  const id = siteId(page)
  const at =
    src.at ??
    reads.find(x => idAddressedPage(pathOf(x) ?? [], page, id)) ??
    reads.find(x => queryPkPair(page, id, x) !== null)
  if (at === undefined) return 'no_owner_readback'
  const foreign = c.ledger.some(
    e =>
      !surelyBefore(c.view, at, e) &&
      e.principal !== c.owner &&
      requestCarries(e.request, c.canary) !== 'absent',
  )
  return foreign ? 'foreign_canary_sender' : { page, id, mint, lineage, reads, at, custody }
}

/**
 * J-N1b write arm (legacy `prgHtmlWriteBinding`): the owner before-read is a lineage read of the node's page (or its
 * node-bearing prefix when the rest is route words) rendering the canary in a non-JSON body, the write addresses the
 * node by path (`write_readback`) or C10V3-RC3 one action segment below an alias of its page (`alias_action`), no named
 * non-owner sighted the node, and the owner after-read of the same page, surely after the probe, renders the mutation
 * canary that no owner-tenant exchange sent and no third principal was served.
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
  const arm: PrgArm | null = addressesByPath(c, o, segs)
    ? 'write_readback'
    : aliasAction(c, o, bf, segs)
      ? 'alias_action'
      : null
  if (arm === null) return refuse('not_addressed')
  if (foreignSighted(c, o.id, new Set())) return refuse('foreign_sighting')
  return writeLands(c, o, bf, bfSegs, claim)
    ? { kind: 'bound', arm, readback: bf }
    : refuse('write_unlanded')
}

/**
 * Delete arm (the ported legacy oracle-side PRG delete binding): the owner before-read is a lineage read of the node's page outside a flash
 * slot, surely before the probe, rendering the canary ({@link rendersCanary}); the probe carries the node once, at the
 * page index, under a {@link deleteScopeMatch} prefix, then route words; no named non-owner sighted the node. The delete
 * bracket (the owner after-read) stays the oracle's.
 */
function deleteArm(
  c: PrgLegCase,
  o: PrgCreated,
  segs: readonly string[],
  claim: Extract<PrgClaim, { readonly kind: 'delete' }>,
): PrgObjectLeg {
  const bf = claim.ownerBefore
  const k = bf === null ? -1 : o.lineage.indexOf(bf)
  const bfSegs = bf === null ? null : pathOf(bf)
  if (
    bf === null ||
    bfSegs === null ||
    k < 0 ||
    flashSlot(c, [o.mint, ...o.lineage], k + 1) ||
    !surelyBefore(c.view, bf, c.probe) ||
    bf.origin !== o.mint.origin ||
    !rendersCanary(c, bf) ||
    !idAddressedPage(bfSegs, o.page, o.id)
  )
    return refuse('no_owner_readback')
  const i = o.page.index
  const addressed =
    segs[i] === o.id &&
    segs.indexOf(o.id) === i &&
    !segs.some(s => s === '.' || s === '..') &&
    segs.slice(i + 1).every(isRouteWord) &&
    deleteScopeMatch(o.page.segments.slice(0, i), segs.slice(0, i), o.mint, c.probe)
  if (!addressed) return refuse('not_addressed')
  if (foreignSighted(c, o.id, new Set())) return refuse('foreign_sighting')
  return bound('delete_readback', bf)
}

/**
 * The probe's scope prefix `prb` addresses the owner's `own` (legacy `deleteScopeMatch`): equal non-empty length, the same
 * collection segment right before the node, and every other differing slot a `tenant_ref` swap ({@link tenantRefMatch})
 * or a scope-id swap (digit-bearing id segments on both sides). Delete only: its bracket proves the owner object went away.
 */
const deleteScopeMatch = (
  own: readonly string[],
  prb: readonly string[],
  owner: BindingExchange,
  prober: BindingExchange,
): boolean =>
  own.length > 0 &&
  own.length === prb.length &&
  own.at(-1) === prb.at(-1) &&
  own.every(
    (s, i) =>
      s === prb[i] ||
      tenantRefMatch([s], [prb[i]!], owner, prober) ||
      (isIdSegment(s) && isIdSegment(prb[i]!)),
  )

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
 * OB-W2A prep 8 / OB-B2: the PRG leg of a node created by a server-rendered Post-Redirect-Get, started from a PRG
 * created id ({@link prgStartIds}). `not_prg` (the other legs decide) unless the node's mint is a non-JSON create whose
 * sole PRG `Location` names the node as its fresh terminal slot (or 1a its collection) and (read) the probe answered a
 * non-JSON page. Then, in order (any doubt refuses):
 *   1. the create sent the canary and its response never shows it;
 *   2. an owner credential-lineage read, outside a flash slot, renders the canary on the node's page (or on its
 *      collection route under ONE query pair valued the node) and no non-owner sent the canary before that readback;
 *   3. the probe (same origin) sits inside the id's custody ({@link custodyAdmits}: a route-word id only at the owner's
 *      exact page prefix);
 *   4. a write binds by the write arm, a delete by the delete arm; a same-tenant read needs the owner-exclusive denial
 *      witness (`peerDenials`);
 *   5. the probe (escape-free path) addresses the node by one read arm (`readArm`).
 * Pure: it narrows what the graph is asked and never credits a binding on its own.
 */
export function prgObjectLeg(c: PrgLegCase): PrgObjectLeg {
  const mint = c.nodeMint
  if (mint === null || !nonJsonCreate(c.view, mint)) return NOT_PRG
  if (c.prg.kind === 'read' && !nonJsonText(c.view, c.probe)) return NOT_PRG
  const created = prgCreated(c, mint)
  if (created === null) return NOT_PRG
  if (typeof created === 'string') return refuse(created)
  const segs = pathOf(c.probe)
  if (segs === null || c.probe.origin !== mint.origin || !custodyAdmits(created.custody, segs))
    return refuse('not_addressed')
  if (c.prg.kind === 'write') return writeArm(c, created, segs, c.prg)
  if (c.prg.kind === 'delete') return deleteArm(c, created, segs, c.prg)
  if (sameAttestedTenant(c.probe.tenant, mint.tenant) === 'distinct')
    return readArm(c, created, segs, { kind: 'cross_tenant' })
  const witnesses = peerDenials(c, created)
  return witnesses === null
    ? refuse('peer_unwitnessed')
    : readArm(c, created, segs, { kind: 'peer', witnesses })
}
