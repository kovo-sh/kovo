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
 * verifies on the sealed ledger that the owner's non-JSON create minted the node (its PRG source,
 * `object-binding-prg-source.ts`), that an owner credential-lineage read outside a flash slot rendered the canary on the
 * node's page, and that the probe addresses the node by one arm: DJ6-S2 the ONE path swap (`pathSwap`,
 * `object-binding-path-swap.ts`), the alias routes / actions (`object-binding-prg-arms.ts`), the query selector
 * (`selectorKey` / `queryPkWitnesses`), the baseline query delta listings; a same-tenant probe only beside the owner-exclusive denial
 * witness (`object-binding-prg-peer.ts`); (write) the owner before / after readbacks, or (delete) the owner before-read.
 * The source's id custody (`PrgIdCustody`) gates every arm: a route-word-spelled id binds at the owner's exact page
 * prefix only.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { observedBodyText, requestBodyObservation } from './body-presence.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
import { prgLocation } from './object-binding-containment.ts'
import {
  ownerAwareCollision,
  resolveScopedAddress,
  responseShowsKey,
} from './object-binding-scope.ts'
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
import { URL_ATTRS, requestNamesHandle, responseNamesHandle } from './object-binding-controls.ts'
import {
  addressSlotsOf,
  pathMemberSlot,
  queryPkWitnesses,
  querySwapLeg,
  selectionOf,
  selectorKey,
} from './object-binding-selector-custody.ts'
import type { MintedIntLegCtx } from './object-binding-minted-int-legs.ts'
import { requestPathSegments } from './object-address.ts'
import { foldStatus } from './typed-outcome.ts'
import {
  pathSwap,
  pkFact,
  pkPorts,
  readdressed,
  tenantRefMatch,
} from './object-binding-path-swap.ts'
import type { PathSwap, PkFact, SwapMode } from './object-binding-path-swap.ts'
import { peerDenials } from './object-binding-prg-peer.ts'
import {
  custodyAdmits,
  flashSlot,
  idAddressedPage,
  nonJsonCreate,
  nonJsonText,
  prgSource,
  rendersCanary,
  siteId,
} from './object-binding-prg-source.ts'
import type { CustodiedPrg } from './object-binding-prg-source.ts'
import {
  aliasAction,
  aliasRoute,
  foreignSighted,
  isAsciiDigit,
  isAsciiLetter,
  isRead,
  isRouteWord,
  isStaticWord,
  pathOf,
  queryMap,
  refuse,
  responseMentions,
  sameOperation,
  samePrincipal,
  sameSegments,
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
import { boundedContains } from './tenancy-grant-provenance.ts'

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
  path_swap: false,
  alias_route: false,
  query_selector: false,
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

/**
 * DJ6-S2: the probe path `segs` against the node's page prefix under the ONE {@link pathSwap} (the probe's first spelling
 * of the node, then route words only; a length change is an alias prefix rewrite `pathSwap` refuses when mixed).
 */
function swapOf(
  c: PrgSealedCase,
  o: PrgCreated,
  segs: readonly string[],
  mode: SwapMode,
): PathSwap {
  const i = o.page.index
  const k = segs[i] === o.id ? i : segs.indexOf(o.id)
  if (k < 0 || !segs.slice(k + 1).every(isRouteWord))
    return { kind: 'refused', refusal: 'swap_shape' }
  const anchor = { at: o.at, segments: o.page.segments.slice(0, i + 1) }
  return pathSwap(c, anchor, segs.slice(0, k + 1), i, mode)
}

/** The refusal a probe the arms never addressed reports: `pathSwap`'s typed one, else `not_addressed`. */
const unaddressed = (sw: PathSwap): PrgObjectLeg =>
  refuse(sw.kind === 'refused' && sw.refusal !== 'swap_shape' ? sw.refusal : 'not_addressed')

/** `x`'s decoded address slots (every plane), the selector-custody planes port. */
const planes = (f: PkFact) => addressSlotsOf(f.x.request)

/**
 * DJ6-S2 query selector arm (successor of the B3 owner query pair and the WAVE5-L2 third-tenant query-pk control, both on
 * the selector-custody primitives `selectorKey` / `queryPkWitnesses`): the probe selects the node in the ONE query /
 * form slot an owner lineage readback `r` selects it in (`selectorKey`: the same decoded slots, the node in no path
 * segment), and either
 *   - `r` is the node's anchoring readback and the probe, re-addressed onto its path through attested `tenant_ref` slots
 *     only ({@link tenantRefMatch}, {@link readdressed}), repeats its request: the PRG source's fresh mint is the id's
 *     identity proof; no named non-owner sighted the node (a peer's denial witnesses exempt); or
 *   - `r` precedes the probe on the probe's exact request and a named third tenant was refused it while served the same
 *     request with only the selector's value changed (`queryPkWitnesses`); no other named principal sighted the node, the
 *     witnesses exempt.
 */
function querySelectorArm(
  c: PrgLegCase,
  o: PrgCreated,
  exempt: ReadonlySet<BindingExchange>,
): BindingExchange | null {
  const [own, prb] = [pathOf(o.at), pathOf(c.probe)]
  if (own !== null && prb !== null && tenantRefMatch(own, prb, o.at, c.probe)) {
    const target = readdressed({ pathAndQuery: c.probe.request.target }, own).pathAndQuery
    const mirrored = { ...c.probe, request: { ...c.probe.request, target } }
    const key = selectorKey(pkFact(o.at), pkFact(mirrored), o.id, planes)
    if (key !== null) return foreignSighted(c, o.id, exempt) ? null : o.at
  }
  const probe = pkFact(c.probe)
  const ports = pkPorts(c, o.id)
  const ledger = c.ledger.map(pkFact)
  const hit = o.reads.find(r => {
    const key = surelyBefore(c.view, r, c.probe)
      ? selectorKey(pkFact(r), probe, o.id, planes)
      : null
    const witnesses = key === null ? null : queryPkWitnesses(ledger, pkFact(r), probe, key, ports)
    return witnesses !== null && !foreignSighted(c, o.id, new Set([...witnesses].map(w => w.x)))
  })
  return hit ?? null
}

/**
 * The read arms over a PRG-created node, in order (any doubt refuses): `path_swap` ({@link pathSwap}: a peer only
 * verbatim, and every swap but an attested `tenant_ref` beside no foreign sighting, its boundary denials exempt),
 * `alias_route`, the query selector (`query_selector`), then, cross-tenant only, the PRG query swap
 * ({@link prgQuerySwapArm}, also `query_selector`) and the listing arms (`query_token`, `tenant_selector`). A peer's denial witnesses are exempt from the foreign-sighting veto.
 */
function readArm(
  c: PrgLegCase,
  o: PrgCreated,
  segs: readonly string[],
  audience: PrgAudience,
): PrgObjectLeg {
  const cross = audience.kind === 'cross_tenant'
  const exempt: ReadonlySet<BindingExchange> = cross ? new Set() : audience.witnesses
  const unseen = (arm: PrgArm, by: ReadonlySet<BindingExchange>): PrgObjectLeg =>
    foreignSighted(c, o.id, by) ? refuse('foreign_sighting') : bound(arm, o.at)
  const sw = swapOf(c, o, segs, 'read')
  if (sw.kind === 'equivalent' && (cross || sw.slots.every(s => s.kind === 'verbatim'))) {
    const attested = sw.slots.every(s => s.kind === 'verbatim' || s.kind === 'tenant_ref')
    return cross && attested
      ? bound('path_swap', o.at)
      : unseen('path_swap', new Set([...exempt, ...sw.witnesses]))
  }
  if (aliasRoute(c, o, segs)) return unseen('alias_route', exempt)
  const selected = querySelectorArm(c, o, exempt)
  if (selected !== null) return bound('query_selector', selected)
  if (cross && prgQuerySwapArm(c, o)) return bound('query_selector', o.at)
  const listing = cross ? listingArm(c, o, segs) : null
  return listing === null ? unaddressed(sw) : bound(listing, o.at)
}

/**
 * The PRG-created node's canonical read (the `deniedReadPair` direct slot): exactly the page's escape-free id-terminal
 * path (`o.page.segments` through the node at the page index, the owner's `Location` / readback page cut after the id),
 * no query, form or body slot. Route words after the id are never part of it: a PRG landing on a management surface
 * (`.../K/edit/`, `.../K/settings/`, `.../K/delete/`) is no read of the object, so its refusal denies only that surface;
 * the prober must be refused (and the owner served) `.../K` itself.
 */
function prgPageMemberSlot(page: PrgPage, node: AttestedObjectId): MintedIntLegCtx['directSlot'] {
  const read = page.segments.slice(0, page.index + 1)
  return request => {
    const segs = request.target.split('?', 1)[0]!.includes('%')
      ? null
      : requestPathSegments(request.target)
    return segs !== null && sameSegments(segs, read)
      ? pathMemberSlot(request, node, page.index)
      : null
  }
}

/**
 * W5-3 PRG query swap arm (cross-tenant only): the probe selects the PRG-created node in ONE query slot (`selectionOf`:
 * `?copy_memo=K` whole, `?q=id K` token) and {@link querySwapLeg} holds over the PRG mint with the node's id-terminal
 * read ({@link prgPageMemberSlot}) as the canonical read: the prober's exact-slot swap control answered a clean refusal
 * or a key- and canary-free page, AND the prober was cleanly refused the owner-served id-terminal read itself. The
 * prober's tenant was never served the integer (`ownerAwareCollision`) and no named non-owner sighted the node, the
 * prober's clean post-mint id-terminal refusals (key- and canary-free) exempt: they are the denial the proof rests on,
 * never a sighting.
 */
function prgQuerySwapArm(c: PrgLegCase, o: PrgCreated): boolean {
  const sel = selectionOf(c.probe.request, c.node)
  if ('kind' in sel) return false
  const member = prgPageMemberSlot(o.page, c.node)
  const pageDenial = (x: BindingExchange): boolean => {
    const k = foldStatus(statusOf(c.view, x))
    return (
      x.principal === c.probe.principal &&
      isRead(x) &&
      surelyBefore(c.view, o.mint, x) &&
      (k.kind === 'forbidden' || (k.kind === 'not_found' && !k.gone)) &&
      member(x.request) !== null &&
      responseCarries(c.view, x, c.canary) === 'absent' &&
      responseShowsKey(c.view, x, c.node) === 'absent' &&
      !responseNamesHandle(c.view, x, o.id, c.responseHeaderValues(x))
    )
  }
  if (foreignSighted(c, o.id, new Set(c.ledger.filter(pageDenial)))) return false
  const { view, ledger, probe, owner, node, canary } = c
  if (ownerAwareCollision(owner, o.mint.tenant, view, ledger, probe, node) !== null) return false
  return querySwapLeg({ view, ledger, probe, owner, node, canary }, sel, o.mint, member)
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
function listingArm(c: PrgSealedCase, o: PrgCreated, segs: readonly string[]): PrgArm | null {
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

/**
 * FL-ANCHOR-ID: the owner readback `x` of the node's page also references ANOTHER object at the node's own path slot
 * (`/entries/<other>` on the page of `/entries/<node>`): the page lists sibling records, so the canary it renders may
 * sit on any of them, never provably on the node (an unrelated `303 Location` landing on a board / listing page). Fail
 * closed: an unreadable body, an undecidable attribute plane, an unparsable reference, or a reference path carrying a
 * character reference (`&`: its raw and decoded spellings differ) or an undecodable escape.
 *
 * The ONE reference skipped is the create's own route (`/entries/add/` in the page's nav, the very path the owner's
 * `POST /entries/add/` minted the node through), host-attested by the mint, and only for a non-route-word id: a
 * character class never separates a route from a record (a letter-only hex token or slug at the slot is a sibling,
 * fail closed), and a route-word id (`namespace_label` custody) keeps every other segment a sibling.
 */
function listsSibling(
  view: BindingView,
  x: BindingExchange,
  page: PrgPage,
  id: string,
  mint: BindingExchange,
): boolean {
  const body = responseTextOf(view, x)
  const from = URL.parse(x.request.target, x.origin)
  if (body.kind !== 'text' || from === null) return true
  const plane = decodeHtmlAttrPlane(body.text)
  if (plane.kind === 'undecidable') return true
  const prefix = page.segments.slice(0, page.index)
  const create = requestPathSegments(mint.request.target)
  const createRoute = (segs: readonly string[]): boolean =>
    !isRouteWord(id) &&
    create !== null &&
    mint.origin === from.origin &&
    create.length === page.index + 1 &&
    isStaticWord(create[page.index]!) &&
    sameSegments(segs, create)
  return plane.attrs.some(a => {
    if (!URL_ATTRS.has(a.name)) return false
    if (a.value.split('#', 1)[0]!.split('?', 1)[0]!.includes('&')) return true
    const url = URL.parse(a.value.trim(), from)
    if (url === null) return true
    if (url.origin !== from.origin) return false
    const segs = requestPathSegments(url.pathname)
    return (
      segs === null ||
      (segs.length > page.index &&
        sameSegments(segs.slice(0, page.index), prefix) &&
        segs[page.index] !== id &&
        !createRoute(segs))
    )
  })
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
  const own = (x: BindingExchange): boolean => !listsSibling(c.view, x, page, id, mint)
  const at =
    src.at !== null
      ? own(src.at)
        ? src.at
        : undefined
      : (reads.find(x => idAddressedPage(pathOf(x) ?? [], page, id) && own(x)) ??
        reads.find(x => {
          const segs = pathOf(x)
          const route = segs !== null && sameSegments(segs, page.segments.slice(0, page.index))
          return route && selectorKey(pkFact(x), pkFact(x), id, planes) !== null && own(x)
        }))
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
  const sw = swapOf(c, o, segs, 'write')
  const arm: PrgArm | null =
    sw.kind === 'equivalent'
      ? 'write_readback'
      : aliasAction(c, o, bf, segs)
        ? 'alias_action'
        : null
  if (arm === null) return unaddressed(sw)
  if (foreignSighted(c, o.id, sw.kind === 'equivalent' ? sw.witnesses : new Set()))
    return refuse('foreign_sighting')
  return writeLands(c, o, bf, bfSegs, claim)
    ? { kind: 'bound', arm, readback: bf }
    : refuse('write_unlanded')
}

/**
 * Delete arm (the ported legacy oracle-side PRG delete binding): the owner before-read is a lineage read of the node's page outside a flash
 * slot, surely before the probe, rendering the canary ({@link rendersCanary}); the probe carries the node once, at the
 * page index, under a delete-mode {@link pathSwap} of its prefix, then route words; no named non-owner sighted the node
 * (the swap's boundary denials exempt). The delete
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
  const sw =
    i > 0 && segs.indexOf(o.id) === i && !segs.some(s => s === '.' || s === '..')
      ? swapOf(c, o, segs, 'delete')
      : null
  if (sw === null || sw.kind === 'refused')
    return sw === null ? refuse('not_addressed') : unaddressed(sw)
  if (foreignSighted(c, o.id, sw.witnesses)) return refuse('foreign_sighting')
  return bound('delete_readback', bf)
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
 * OB-W2A prep 8 / OB-B2: the PRG leg of a node created by a server-rendered Post-Redirect-Get, started from a PRG
 * created id ({@link prgStartIds}). `not_prg` (the other legs decide) unless the node's mint is a non-JSON create whose
 * sole PRG `Location` names the node as its fresh terminal slot (or 1a its collection) and (read) the probe answered a
 * non-JSON page. Then, in order (any doubt refuses):
 *   1. the create sent the canary and its response never shows it;
 *   2. an owner credential-lineage read, outside a flash slot, renders the canary on the node's page (or on its
 *      collection route selecting the node in ONE query / form slot) and no non-owner sent the canary before that readback;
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
