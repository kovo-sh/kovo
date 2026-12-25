/**
 * DJ6-S2 split of `object-binding-prg-legs.ts`: `prgSource`, the PRG SOURCE of a node the k2 Post-Redirect-Get leg
 * (`prgObjectLeg`) judges, in the legacy order (`prgCreatedObject`): the create's own fresh `Location` id, else the
 * 1a fresh collection show page, else the C10V4 filled object, else the wizard commit, with the owner credential
 * lineage it is read on, its canary sightings and flash slots, and the custody its id's evidence reaches
 * ({@link PrgIdCustody}).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { foldIdentityText, sameAttestedTenant } from './entity-handle.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
import { requestPathSegments } from './object-address.ts'
import { prgLocation } from './object-binding-containment.ts'
import {
  URL_ATTRS,
  freshPrgMint,
  requestNamesHandle,
  responseNamesHandle,
} from './object-binding-controls.ts'
import {
  hasDigit,
  inheritedScope,
  isRead,
  isRouteWord,
  isStaticWord,
  pathOf,
  prgLocationSegments,
  redirectSite,
  sameOperation,
  sameSegments,
} from './object-binding-prg-arms.ts'
import type { PrgCreated, PrgPage, PrgSealedCase } from './object-binding-prg-arms.ts'
import { pkFact } from './object-binding-path-swap.ts'
import type { PkFact } from './object-binding-path-swap.ts'
import { addressSlotsOf, selectorKey } from './object-binding-selector-custody.ts'
import {
  isSuccess,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type { BindingExchange, BindingView } from './object-binding-types.ts'

/** The response is complete non-JSON text (an HTML / text page); a cut, absent or JSON body is not. */
export function nonJsonText(view: BindingView, x: BindingExchange): boolean {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text' || body.text.trim() === '') return false
  const doc = parseWireJsonText(body.text)
  return doc.kind === 'invalid_or_truncated' && doc.reason === 'malformed'
}

/** The create's response carries no JSON document (an empty or non-JSON body: the id may come from `Location` only). */
export function nonJsonCreate(view: BindingView, x: BindingExchange): boolean {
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

/**
 * `x` renders the host token `token` (the victim canary, or a P38 witness canary) as a page: a 2xx non-JSON read on an
 * escape-free path whose body shows it and request does not.
 */
export const rendersCanary = (c: PrgSealedCase, x: BindingExchange, token: string): boolean =>
  isRead(x) &&
  isSuccess(statusOf(c.view, x)) &&
  pathOf(x) !== null &&
  nonJsonText(c.view, x) &&
  responseCarries(c.view, x, token) === 'present' &&
  requestCarries(x.request, token) === 'absent'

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
 * Legacy `flashSlot`: `line[i]` may show one-shot session data (a flash message echoing `token`) unless, since the last
 * owner mutation on the lineage, an HTML page that is that mutation's PRG landing or an earlier render of the same page
 * already rendered `token`. A flash slot never anchors a binding.
 */
export function flashSlot(
  c: PrgSealedCase,
  line: readonly BindingExchange[],
  i: number,
  token: string,
): boolean {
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
        rendersCanary(c, e, token) &&
        (prgLanding(c.view, m, e) || e.request.target === r.request.target),
    )
}

/** `segs` addresses the page's node: the `Location` up to the node, the node once, then route words only. */
export const idAddressedPage = (segs: readonly string[], o: PrgPage, id: string): boolean =>
  sameSegments(segs.slice(0, o.index + 1), o.segments.slice(0, o.index + 1)) &&
  segs.lastIndexOf(id) === o.index &&
  segs.slice(o.index + 1).every(isRouteWord)

/** An owner credential lineage from a create, its canary sightings, and the non-flash ones (the anchoring readbacks). */
export interface LineageReads {
  readonly lineage: readonly BindingExchange[]
  readonly sightings: readonly Sighting[]
  readonly reads: readonly BindingExchange[]
}

function lineageReads(c: PrgSealedCase, create: BindingExchange): LineageReads {
  const lineage = ownerLineage(c, create)
  const line = [create, ...lineage]
  const sightings = lineage.flatMap((x, i) => {
    const segs = pathOf(x)
    return segs !== null && x.origin === create.origin && rendersCanary(c, x, c.canary)
      ? [{ x, segs, flash: flashSlot(c, line, i + 1, c.canary) }]
      : []
  })
  return { lineage, sightings, reads: sightings.flatMap(r => (r.flash ? [] : [r.x])) }
}

export const siteId = (page: PrgPage): string => page.segments[page.index]!

/** The node's PRG site: its id page, the lineage it is read on, and (1a / filled / wizard) its pinned readback. */
export interface PrgSite extends Omit<LineageReads, 'sightings'> {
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
export type PrgIdCustody =
  | { readonly kind: 'minted_token' }
  | { readonly kind: 'namespace_label'; readonly prefix: readonly string[] }

/** The node's PRG source: its site plus the id's custody, decided once here and read by every arm. */
export interface PrgSource extends PrgSite {
  readonly custody: PrgIdCustody
}

const idCustody = (page: PrgPage): PrgIdCustody =>
  isRouteWord(siteId(page))
    ? { kind: 'namespace_label', prefix: page.segments.slice(0, page.index) }
    : { kind: 'minted_token' }

/** The PRG-created node with the custody of its id. */
export type CustodiedPrg = PrgCreated & { readonly custody: PrgIdCustody }

const assertNeverCustody = (custody: never): never => {
  throw new Error(`unhandled PRG id custody: ${JSON.stringify(custody)}`)
}

/** The probe path `segs` sits inside the id's custody: anywhere for a minted token, else at the owner's exact prefix. */
export function custodyAdmits(custody: PrgIdCustody, segs: readonly string[]): boolean {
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

/**
 * A named non-owner principal (anonymous included) named `id` at a point neither surely before `after` nor surely after
 * `at`: the window {@link freshPrgMint} of the create `after` leaves open (it vets every exchange not surely after it).
 */
const namedBetween = (
  c: PrgSealedCase,
  id: string,
  after: BindingExchange,
  at: BindingExchange,
): boolean =>
  c.ledger.some(
    e =>
      e.principal !== c.owner &&
      !surelyBefore(c.view, e, after) &&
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
export function prgSource(c: PrgSealedCase, mint: BindingExchange): PrgSource | null {
  const site = firstPrgSite(c, mint)
  return site === null ? null : { ...site, custody: idCustody(site.page) }
}

/**
 * P1-8: the create's own PRG site may start the leg. A path id (`/notes/<id>`) is the `Location`'s own declaration of the
 * node. An F-18 query value (the site index lies past the `Location` path) may equally be a toast, flash or request
 * nonce (`/dashboard?toast=<hex>`), so it is the node's id only once a non-flash owner lineage readback of the
 * `Location` path selects it in its ONE query / form slot ({@link selectorKey}); unread, it is no source and the later
 * sources, the HTML fallbacks and the sealed creation bracket decide (it never refuses them as a final PRG).
 */
function directSite(
  c: PrgSealedCase,
  mint: BindingExchange,
  reads: readonly BindingExchange[],
): PrgPage | null {
  const site = redirectSite(c.view, mint)
  if (site === null || !freshPrgMint({ ...c, mint, sites: [site] })) return null
  if (site.index !== prgLocationSegments(c.view, mint)?.length) return site
  const route = site.segments.slice(0, site.index)
  const id = siteId(site)
  const planes = (f: PkFact) => addressSlotsOf(f.x.request)
  const anchored = reads.some(x => {
    const segs = pathOf(x)
    return (
      segs !== null &&
      sameSegments(segs, route) &&
      selectorKey(pkFact(x), pkFact(x), id, planes) !== null
    )
  })
  return anchored ? site : null
}

function firstPrgSite(c: PrgSealedCase, mint: BindingExchange): PrgSite | null {
  const line = lineageReads(c, mint)
  const { lineage, reads } = line
  const direct = directSite(c, mint, reads)
  if (direct !== null) return { page: direct, lineage, reads, at: null }
  const coll = collectionPage(c.view, mint, line.sightings)
  if (coll !== null && freshPrgMint({ ...c, mint, sites: coll.sites }))
    return { page: coll.page, lineage, reads, at: coll.at }
  return filledSource(c, mint) ?? wizardSource(c, mint, line)
}

/**
 * FL-ANCHOR-ID: every value the readback `x` of the node's page references at the node's own path slot other than `id`
 * (`/entries/<other>` on the page of `/entries/<node>`): a sibling record, or static chrome no wire fact tells apart
 * from one. `null` (undecidable, fail closed): an unreadable body, an undecidable attribute plane, an unparsable
 * reference, or a reference path carrying a character reference (`&`: its raw and decoded spellings differ) or an
 * undecodable escape.
 *
 * No reference at the slot is exempt as a "route": a character class never separates a route word from a record id (a
 * minted hex token without a digit, a slug), and a create's own target path is attested only as where the canary was
 * sent (a record path accepts POSTs too). Nor is a reference on another origin: an absolute link spelled with a host
 * alias of the app (`localhost` for `127.0.0.1`, a configured public host) addresses the same records, so every
 * origin's decoded path is read (as `refSegments` does).
 */
export function siblingSlotValues(
  view: BindingView,
  x: BindingExchange,
  page: PrgPage,
  id: string,
): ReadonlySet<string> | null {
  const body = responseTextOf(view, x)
  const from = URL.parse(x.request.target, x.origin)
  if (body.kind !== 'text' || from === null) return null
  const plane = decodeHtmlAttrPlane(body.text)
  if (plane.kind === 'undecidable') return null
  const prefix = page.segments.slice(0, page.index)
  const out = new Set<string>()
  for (const a of plane.attrs) {
    if (!URL_ATTRS.has(a.name)) continue
    if (a.value.split('#', 1)[0]!.split('?', 1)[0]!.includes('&')) return null
    const url = URL.parse(a.value.trim(), from)
    const segs = url === null ? null : requestPathSegments(url.pathname)
    if (segs === null) return null
    const slot = segs.length > page.index && sameSegments(segs.slice(0, page.index), prefix)
    if (slot && segs[page.index] !== id) out.add(segs[page.index]!)
  }
  return out
}

const sameSet = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  a.size === b.size && [...a].every(v => b.has(v))
const queryOf = (x: BindingExchange): string => {
  const q = x.request.target.indexOf('?')
  return q < 0 ? '' : x.request.target.slice(q)
}

/**
 * P38 two-create differential injectivity witness: the anchoring readback `at` of the node's page references values
 * `s` at the node's id slot ({@link siblingSlotValues}), and the page still renders one record by its id. The owner's
 * lineage holds ONE later create `mint2` of the same operation, origin and path sending a host-minted witness canary
 * `c2` (`PrgWitnessCustody`; never the victim canary) that only it sent before every other sighting of `c2`
 * (no non-owner ever sent it), redirecting fresh ({@link freshPrgMint}) to a page of the identical shape at ANOTHER id
 * `id2` (vetted under `mint2`'s own id scope, as `id1` is under its create's) that no non-owner named at a point
 * neither surely before `mint2` nor surely after its readback ({@link namedBetween}). After `mint2`, a non-flash owner
 * read `r1` of `at`'s exact target renders the canary and never `c2`, a non-flash owner read `r2` of the same target
 * at `id2` renders `c2` and never the canary, and `at`, `r1` and `r2` reference the SAME slot values, none of them
 * either id. So the page's record content is a function of the id while every slot reference is id-independent chrome:
 * a shared board (one id), a sharded board (its listed siblings differ per board) and a page listing the other create
 * fail the witness. No route word or character class is exempt.
 */
export function prgDisjointCreateWitness(
  c: PrgSealedCase,
  src: PrgSite,
  mint: BindingExchange,
  at: BindingExchange,
  s: ReadonlySet<string>,
): boolean {
  const { page, lineage, reads } = src
  const k = page.index
  const id1 = siteId(page)
  const atSegs = pathOf(at)
  const mintSegs = pathOf(mint)
  if (
    atSegs === null ||
    mintSegs === null ||
    atSegs.length <= k ||
    atSegs[k] !== id1 ||
    !sameSegments(atSegs.slice(0, k), page.segments.slice(0, k))
  )
    return false
  // `line[0]` is never read: a witness read follows `mint2`, a mutation on the lineage.
  const line = [mint, ...lineage]
  const witnessed = (c2: string): boolean => {
    if (c2 === c.canary || requestCarries(mint.request, c2) !== 'absent') return false
    const sends = c.ledger.filter(e => requestCarries(e.request, c2) !== 'absent')
    const mint2 = lineage.find(e => !isRead(e) && requestCarries(e.request, c2) === 'present')
    if (
      mint2 === undefined ||
      sends.some(
        e => e !== mint2 && (e.principal !== c.owner || !surelyBefore(c.view, mint2, e)),
      ) ||
      c.ledger.some(
        e =>
          e !== mint2 &&
          !surelyBefore(c.view, mint2, e) &&
          responseCarries(c.view, e, c2) !== 'absent',
      ) ||
      mint2.origin !== mint.origin ||
      !surelyBefore(c.view, mint, mint2) ||
      !sameOperation(mint, mint2, true) ||
      !sameSegments(pathOf(mint2) ?? [], mintSegs) ||
      requestCarries(mint2.request, c.canary) !== 'absent' ||
      responseCarries(c.view, mint2, c2) !== 'absent' ||
      !nonJsonCreate(c.view, mint2)
    )
      return false
    const page2 = redirectSite(c.view, mint2)
    const id2 = page2 === null ? null : siteId(page2)
    if (
      page2 === null ||
      id2 === null ||
      page2.index !== k ||
      foldIdentityText(id2) === foldIdentityText(id1) ||
      !sameSegments(page2.segments.slice(0, k), page.segments.slice(0, k)) ||
      !sameSegments(page2.segments.slice(k + 1), page.segments.slice(k + 1)) ||
      !freshPrgMint({ ...c, mint: mint2, sites: [page2] })
    )
      return false
    const segs2 = atSegs.map((seg, i) => (i === k ? id2 : seg))
    const later = lineage.flatMap((x, i) =>
      x.origin === mint.origin && isRead(x) && surelyBefore(c.view, mint2, x)
        ? [{ x, i: i + 1 }]
        : [],
    )
    const r1s = later.flatMap(({ x }) =>
      reads.includes(x) &&
      x.request.target === at.request.target &&
      requestCarries(x.request, c2) === 'absent' &&
      responseCarries(c.view, x, c2) === 'absent'
        ? [x]
        : [],
    )
    const r2s = later.flatMap(({ x, i }) =>
      sameSegments(pathOf(x) ?? [], segs2) &&
      queryOf(x) === queryOf(at) &&
      rendersCanary(c, x, c2) &&
      !flashSlot(c, line, i, c2) &&
      requestCarries(x.request, c.canary) === 'absent' &&
      responseCarries(c.view, x, c.canary) === 'absent' &&
      !namedBetween(c, id2, mint2, x)
        ? [x]
        : [],
    )
    const chrome = (x: BindingExchange, p: PrgPage, id: string, other: string): boolean => {
      const t = siblingSlotValues(c.view, x, p, id)
      return t !== null && sameSet(t, s) && !t.has(other)
    }
    return (
      !s.has(id2) &&
      r1s.some(r1 => chrome(r1, page, id1, id2)) &&
      r2s.some(r2 => chrome(r2, page2, id2, id1))
    )
  }
  return c.prg.witnessCanaries.some(witnessed)
}
