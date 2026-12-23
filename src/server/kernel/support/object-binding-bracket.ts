/**
 * OB-W1B: the HTML / list creation bracket `(L0, L1)` of the k2 object-binding graph (pure k2 support).
 *
 * An owner create whose response names no id (a form POST answered by a redirect) binds the minted id through two owner
 * reads of ONE list page: `L0` surely before the create, `L1` surely after it, both before the probe. The id binds
 * only when every leg holds on sealed wire facts:
 *   - order: `L0 < mint < L1 < probe` in host order (an `L0` after the mint never brackets it); `L0` / `L1` are 2xx
 *     replay-safe owner reads on ONE owner read plane (`sameOwnerReadPlane`: principal, tenant, origin, recorded
 *     credential and the whole request equal); the mint is an owner non-replay-safe request that typed the canary,
 *     answered 2xx or a Post-Redirect-Get (`prgLocation`: a same-origin, non-login-sink 302 / 303; any other 3xx,
 *     or a redirect to a login page, never shows a create);
 *   - no intruding mutation: ANY other non-replay-safe exchange, by anyone, whatever its status (a 4xx may still have
 *     committed a row), not surely outside `(L0, L1)` refutes (it may have created the row the list shows);
 *   - small integers: a per-role integer id (`isSmallIntKey`) binds only when the prober's tenant was never served it
 *     (`perTenantCollision`) and the prober's same operation on a never-issued integer was refused
 *     (`unissuedIntRefusal`), so the prober's own same-numbered row never stands in for principal_b's;
 *   - freshness: `L0` shows neither the canary nor the id; no request before `L1` names the id; no response but the
 *     mint's and `L1`'s shows it before `L1`; no non-owner 2xx response shows it before the probe;
 *   - exactly one new id: every link (`href` / `action` / `src` / `formaction`, resolved against the page URL; a
 *     `<base>` or an unresolvable link fails closed) is read as an address, and in every slot role the id fills on
 *     `L1`, `ids(L0) ⊆ ids(L1)` (a row that left the page means the list shifted or changed) and the values `L1` shows
 *     and `L0` did not are exactly `{ id }` (two new rows never bind either);
 *   - no record bleed: the smallest `L1` element enclosing every link to the id and every canary occurrence
 *     ({@link enclosingSpan} over the balanced {@link htmlElementSpans} tree) holds no other value of those roles, so
 *     the canary sits in the new id's own record and never in a neighbouring one.
 *
 * OB R5 ledger crosswalk: the sealed host binding ledger's principal keys live in host custody space, so every cited
 * exchange crosses into the kernel only through the sealed `principals` custody ({@link ledgerOwnerRow}): one custody
 * record naming the observation's owner, a kernel row of the kernel owner, and the same recorded credential fingerprint.
 *
 * OB R6 Primitive 2 ({@link ledgerBracketOrigin}): the graph's `list_bracket_created` origin of a node is built from the
 * ONE sealed `bracket_span` on the node's mint whose `L0`, mint and `L1` all cross into the kernel as the owner's and
 * whose `L0` / `L1` sent one broker-attested credential ({@link sameWireCredential}: the custody `wireHeaders` the host
 * seals from the broker's `wireRequest`, never script-authored headers); every wire leg is then re-proved here
 * ({@link bindCreationBracket}).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { decodeHtmlWireCharRefs } from '../../core/http/html-wire-codec.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import type { SealedBindingPrincipal, SealedHostBindingLedger } from './binding-ledger-types.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { enclosingSpan, htmlElementSpans } from './html-element-spans.ts'
import { extractRequestAddressSurface, requestPathSegments } from './object-address.ts'
import { foldRequestHeaders } from './object-address-planes.ts'
import { prgLocation } from './object-binding-containment.ts'
import { URL_ATTRS, sameOwnerReadPlane } from './object-binding-controls.ts'
import { exchangeAuthHeaderPredicate } from './request-credentials.ts'
import {
  isSmallIntKey,
  perTenantCollision,
  responseShowsKey,
  unissuedIntRefusal,
} from './object-binding-scope.ts'
import {
  exchangeOf,
  isSuccess,
  rejected,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type {
  BindingExchange,
  BindingRejection,
  BindingView,
  OriginProvenance,
} from './object-binding-types.ts'

export type BracketOrigin = Extract<OriginProvenance, { readonly kind: 'list_bracket_created' }>

export interface BracketCase {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly canary: string
  readonly origin: BracketOrigin
}

export interface BracketProof {
  readonly kind: 'bracketed'
  readonly key: AttestedObjectId
  readonly mint: BindingExchange
  /** `L1`: the owner read that anchors the canary on the id's own record. */
  readonly listAfter: BindingExchange
}

const unbound = (why: string): BindingRejection =>
  rejected('victim_object_binding_missing', `creation bracket: ${why}`)

/** The resolved link a slot was read off: its raw path segments, folded path slot values, and whether it is path-only. */
interface LinkHref {
  readonly segments: readonly string[]
  readonly folded: readonly string[]
  readonly pathOnly: boolean
}

interface PageLink {
  /** The address slot role: plane, position and the folded static prefix before it. */
  readonly role: string
  readonly value: string
  readonly at: readonly [number, number]
  readonly href: LinkHref
}

interface Page {
  readonly text: string
  readonly links: readonly PageLink[]
  readonly spans: NonNullable<ReturnType<typeof htmlElementSpans>>
}

/** One link's address slots, `null` when it cannot be resolved as a same-scheme URL. */
function linkSlots(raw: string, base: URL, at: readonly [number, number]): PageLink[] | null {
  const value = decodeHtmlWireCharRefs(raw).trim()
  if (value === '' || value.startsWith('#')) return []
  let url: URL
  try {
    url = new URL(value, base)
  } catch {
    return null
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return []
  if (url.origin !== base.origin) return []
  const target = `${url.pathname}${url.search}`
  const surface = extractRequestAddressSurface({
    method: 'GET',
    target,
    headers: foldRequestHeaders({}),
    attestedAuthHeaders: [],
    body: null,
  })
  const segments = requestPathSegments(target)
  if (surface.kind !== 'decoded' || segments === null) return null
  const folded = [...segments]
  for (const s of surface.slots) if (s.carrier.plane === 'path') folded[s.carrier.index] = s.folded
  const href: LinkHref = { segments, folded, pathOnly: url.search === '' }
  return surface.slots.flatMap(s => {
    const c = s.carrier
    if (c.plane === 'path')
      return [
        {
          role: JSON.stringify([
            'path',
            c.index,
            segments.slice(0, c.index).map(x => x.toLowerCase()),
          ]),
          value: s.folded,
          at,
          href,
        },
      ]
    if (c.plane === 'query')
      return [{ role: JSON.stringify(['query', c.foldedKey]), value: s.folded, at, href }]
    return []
  })
}

/** The page's element tree and every link slot; `null` on unbalanced markup, a `<base>`, or an unresolvable link. */
function pageOf(view: BindingView, x: BindingExchange): Page | null {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return null
  const spans = htmlElementSpans(body.text)
  if (spans === null || spans.some(s => s.name === 'base')) return null
  let base: URL
  try {
    base = new URL(x.request.target, x.origin)
  } catch {
    return null
  }
  const links: PageLink[] = []
  for (const s of spans)
    for (const a of s.attributes) {
      if (!URL_ATTRS.has(a.name)) continue
      const slots = linkSlots(a.value, base, [a.at, a.at + a.value.length])
      if (slots === null) return null
      links.push(...slots)
    }
  return { text: body.text, links, spans }
}

/**
 * The member slot role of the mint's own collection: the path slot right below the mint's request path, on the page's
 * origin (`POST /notes` -> `/notes/<id>`; `null`: another origin or an undecodable path).
 */
function mintMemberRole(
  mint: BindingExchange,
  page: BindingExchange,
): { readonly role: string; readonly index: number } | null {
  let at: URL
  let base: URL
  try {
    at = new URL(mint.request.target, mint.origin)
    base = new URL(page.request.target, page.origin)
  } catch {
    return null
  }
  const collection = requestPathSegments(`${at.pathname}${at.search}`)
  if (at.origin !== base.origin || collection === null) return null
  const role = JSON.stringify(['path', collection.length, collection.map(x => x.toLowerCase())])
  return { role, index: collection.length }
}

/**
 * K2: a fresh `L1` slot that is not the member id itself credits only as a path-only sub-link of the new member
 * (`[...collection, id, ...rest]`: its member slot is `id`) whose exact template exists on `L0` for an older member
 * (`[...collection, oldId, ...rest]` verbatim, `oldId !== id`): the per-row action links (`/notes/<id>/edit`) every row
 * of the list already carried. A query, an unrelated path (`/users/77`), or a tail no older row carried (a capability
 * token `/notes/<id>/<readKey>`) never matches, and an empty `L0` carries no template.
 */
function templatedMemberSubLink(
  href: LinkHref,
  member: { readonly role: string; readonly index: number },
  id: string,
  before: readonly PageLink[],
): boolean {
  const n = member.index
  if (!href.pathOnly || href.segments.length <= n + 1 || href.folded[n] !== id) return false
  const memberRole = JSON.stringify([
    'path',
    n,
    href.segments.slice(0, n).map(x => x.toLowerCase()),
  ])
  if (memberRole !== member.role) return false
  return before.some(
    l =>
      l.href.pathOnly &&
      l.href.segments.length === href.segments.length &&
      l.href.folded[n] !== id &&
      l.href.segments.every((seg, i) => i === n || seg === href.segments[i]),
  )
}

/**
 * OB R7-3: the ONE id `L1` newly shows over `L0`, the credit candidate of `object-binding-bracket-credit.ts` (`null` on
 * any doubt): both are complete, balanced pages ({@link pageOf}) and, over every slot role, the values `L1` shows and
 * `L0` did not are exactly one value (slot-role agreement), spelled as its own object key.
 *
 * OB R9 mint custody: a value newly LINKED on `L1` is not yet newly MINTED. A silent create whose new row links only a
 * pre-existing object (the assignee's profile `/users/77`, the shared folder `/folders/9`) shows exactly one new value
 * too. So every `L1` link slot carrying the id must be the member slot of the mint's own collection
 * ({@link mintMemberRole}: `POST /notes` mints `/notes/<id>`); a reference into any other collection, a query slot or
 * a deeper slot never credits. Candidate only: {@link bindCreationBracket} re-proves every leg of the bracket on it.
 */
export function bracketFreshId(
  view: BindingView,
  l0: BindingExchange,
  mint: BindingExchange,
  l1: BindingExchange,
): AttestedObjectId | null {
  const before = pageOf(view, l0)
  const after = pageOf(view, l1)
  const member = mintMemberRole(mint, l1)
  if (before === null || after === null || member === null) return null
  const old = new Set(before.links.map(l => JSON.stringify([l.role, l.value])))
  const fresh = after.links.filter(l => !old.has(JSON.stringify([l.role, l.value])))
  // K2: exactly ONE fresh member id; every other fresh slot is a templated path-only sub-link of that member.
  const ids = new Set(fresh.flatMap(l => (l.role === member.role ? [l.value] : [])))
  const [id] = ids
  const key = ids.size === 1 ? objectBindingKey(victimPrivateObjectHandle(id!)) : null
  if (key === null || key !== id) return null
  const subLinked = fresh.every(
    l => l.role === member.role || templatedMemberSubLink(l.href, member, key, before.links),
  )
  if (!subLinked) return null
  return after.links.every(l => l.value !== key || l.role === member.role) ? key : null
}

/** Every raw occurrence range of `needle` in `text`. */
function occurrences(text: string, needle: string): (readonly [number, number])[] {
  const out: (readonly [number, number])[] = []
  for (let at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1))
    out.push([at, at + needle.length])
  return out
}

/** The order, intruder and freshness legs of the bracket (see the module header). */
function bracketWire(
  c: BracketCase,
  key: AttestedObjectId,
  l0: BindingExchange,
  mint: BindingExchange,
  l1: BindingExchange,
): BindingRejection | null {
  const v = c.view
  const ownerRead = (x: BindingExchange): boolean =>
    x.principal === c.owner && isReplaySafeReadMethod(x.request.method) && isSuccess(statusOf(v, x))
  if (!ownerRead(l0) || !ownerRead(l1)) return unbound('L0 / L1 are not 2xx owner reads')
  if (!sameOwnerReadPlane(v, c.ledger, l0, l1))
    return unbound('L0 / L1 are not one owner read plane of one list')
  const s = statusOf(v, mint)
  if (
    mint.principal !== c.owner ||
    isReplaySafeReadMethod(mint.request.method) ||
    (!isSuccess(s) && prgLocation(v, mint) === null)
  )
    return unbound('the mint is not an owner create')
  if (!surelyBefore(v, l0, mint)) return unbound('L0 is not surely before the mint')
  if (!surelyBefore(v, mint, l1) || !surelyBefore(v, l1, c.probe))
    return unbound('the mint / L1 / probe are not in host order')
  if (
    requestCarries(mint.request, c.canary) !== 'present' ||
    requestCarries(mint.request, key) !== 'absent'
  )
    return unbound('the mint did not type the canary, or named the id itself')
  if (responseCarries(v, l0, c.canary) !== 'absent' || responseShowsKey(v, l0, key) !== 'absent')
    return unbound('L0 already shows the canary or the id')
  const intruder = c.ledger.some(
    m =>
      m !== mint &&
      m !== c.probe &&
      !isReplaySafeReadMethod(m.request.method) &&
      !surelyBefore(v, m, l0) &&
      !surelyBefore(v, l1, m),
  )
  if (intruder) return unbound('a possibly-committed mutation intrudes in (L0, L1)')
  for (const x of c.ledger) {
    if (x === c.probe || surelyBefore(v, c.probe, x)) continue
    const preL1 = x !== l1 && !surelyBefore(v, l1, x)
    if (preL1 && requestCarries(x.request, key) !== 'absent')
      return unbound('a request named the id before L1')
    if (preL1 && x !== mint && responseShowsKey(v, x, key) !== 'absent')
      return unbound('a response showed the id before L1')
    if (
      x.principal !== c.owner &&
      isSuccess(statusOf(v, x)) &&
      responseShowsKey(v, x, key) !== 'absent'
    )
      return unbound('a non-owner was shown the id before the probe')
  }
  if (!isSmallIntKey(key)) return null
  return (
    perTenantCollision(v, c.ledger, c.probe, key) ??
    unissuedIntRefusal(v, c.ledger, c.probe, key)?.rejection ??
    null
  )
}

/** Binds the bracketed create's id to the owner's canary, or names the failing leg (see the module header). */
export function bindCreationBracket(c: BracketCase): BracketProof | BindingRejection {
  const o = c.origin
  const key = o.mintedId === null ? null : objectBindingKey(victimPrivateObjectHandle(o.mintedId))
  const [l0, mint, l1] = [o.listBefore, o.mintRef, o.listAfter].map(r => exchangeOf(c.ledger, r))
  if (key === null || l0 == null || mint == null || l1 == null)
    return unbound('L0, mint and L1 must be sealed ledger exchanges naming an id')
  const wire = bracketWire(c, key, l0, mint, l1)
  if (wire !== null) return wire
  const before = pageOf(c.view, l0)
  const after = pageOf(c.view, l1)
  if (before === null || after === null)
    return unbound('L0 / L1 are not complete, balanced HTML pages')
  const idLinks = after.links.filter(l => l.value === key)
  const roles = new Set(idLinks.map(l => l.role))
  if (roles.size === 0) return unbound('no L1 link addresses the id')
  for (const role of roles) {
    const old = new Set(before.links.flatMap(l => (l.role === role ? [l.value] : [])))
    const now = new Set(after.links.flatMap(l => (l.role === role ? [l.value] : [])))
    if ([...old].some(id => !now.has(id))) return unbound('an L0 id left the slot role on L1')
    const fresh = new Set([...now].filter(id => !old.has(id)))
    if (fresh.size !== 1) return unbound(`${fresh.size} new ids fill the id's slot role on L1`)
  }
  const canaryAt = occurrences(after.text, c.canary)
  if (canaryAt.length === 0 || !carriesCanaryBytes(after.text, c.canary))
    return unbound('L1 does not show the canary verbatim')
  const [lo, hi] = enclosingSpan(after.spans, after.text.length, [
    ...canaryAt,
    ...idLinks.map(l => l.at),
  ])
  const bleed = after.links.some(
    l => roles.has(l.role) && l.value !== key && l.at[0] >= lo && l.at[1] <= hi,
  )
  if (bleed) return unbound('record bleed: the canary record also holds another id')
  return { kind: 'bracketed', key, mint, listAfter: l1 }
}

/** What the ledger readers need: the sealed rows, the kernel owner, the sealed ledger and its exchange-id resolver. */
export interface LedgerCustodyCase {
  readonly ledger: readonly BindingExchange[]
  /** The kernel owner's custody key (kernel principal space, never the ledger's host persona key). */
  readonly owner: PrincipalCustodyKey
  readonly sealed: SealedHostBindingLedger
  /** The sealed ref of one host exchange id the binding ledger cites (`null`: unknown or ambiguous in this view). */
  readonly refOf: (exchangeId: string) => AttestedExchangeRef | null
}

/** The ONE sealed custody record of ledger-cited exchange `exchangeId` (`null`: none, or recorded twice). */
function sealedCustodyOf(
  sealed: SealedHostBindingLedger,
  exchangeId: string,
): SealedBindingPrincipal | null {
  const hits = sealed.principals.filter(p => p.span.exchangeId === exchangeId)
  return hits.length === 1 ? hits[0]! : null
}

/**
 * The kernel row of ledger-cited exchange `exchangeId` when the sealed ledger's own custody of it names `ledgerOwner`
 * (the observation's host principal), the row is the kernel owner's, and both record the same non-blank credential
 * fingerprint (`null`: any leg fails, so the observation never crosses into the kernel).
 */
export function ledgerOwnerRow(
  c: LedgerCustodyCase,
  exchangeId: string,
  ledgerOwner: PrincipalCustodyKey,
): BindingExchange | null {
  const custody = sealedCustodyOf(c.sealed, exchangeId)
  const ref = c.refOf(exchangeId)
  const row = ref === null ? undefined : c.ledger.find(x => x.ref === ref)
  const fp = custody?.credentialFingerprint?.trim() || null
  return custody !== null &&
    row !== undefined &&
    custody.principal === ledgerOwner &&
    row.principal === c.owner &&
    fp !== null &&
    fp === row.credentialFingerprint
    ? row
    : null
}

/**
 * The credential plane `row` (ledger-cited exchange `exchangeId`) sent as the broker attested it: its sealed custody's
 * `wireHeaders` lines on credential carriers, sorted (`null`: no custody, no attested credential line, a blank value,
 * a duplicate-key header plane, or a credential header on the row the broker never attested adding: script-authored).
 */
function brokerCredential(
  sealed: SealedHostBindingLedger,
  exchangeId: string,
  row: BindingExchange,
): string | null {
  const custody = sealedCustodyOf(sealed, exchangeId)
  const plane = row.request.headers
  if (custody === null || plane.kind !== 'folded') return null
  const isCredential = exchangeAuthHeaderPredicate(row.request)
  const lines = custody.wireHeaders
    .filter(h => isCredential(h.name))
    .map(h => JSON.stringify([h.name.trim().toLowerCase(), h.value]))
    .sort()
  const attested = new Set(custody.wireHeaders.map(h => h.name.trim().toLowerCase()))
  const authored = [...plane.entries.keys()].some(n => isCredential(n) && !attested.has(n))
  const blank = custody.wireHeaders.some(h => isCredential(h.name) && h.value.trim() === '')
  return lines.length === 0 || blank || authored ? null : JSON.stringify(lines)
}

/** `L0` / `L1` sent one broker-attested credential plane ({@link brokerCredential}), equal line for line. */
function sameWireCredential(
  sealed: SealedHostBindingLedger,
  before: readonly [string, BindingExchange],
  after: readonly [string, BindingExchange],
): boolean {
  const a = brokerCredential(sealed, ...before)
  return a !== null && a === brokerCredential(sealed, ...after)
}

/** The bracket origin's case: the legs case's sealed run, its sealed binding ledger and exchange-id resolver. */
export interface LedgerBracketCase {
  readonly ledger: readonly BindingExchange[]
  readonly owner: PrincipalCustodyKey
  readonly bindingLedger:
    | { readonly kind: 'sealed'; readonly ledger: SealedHostBindingLedger }
    | { readonly kind: 'absent' }
  readonly refOf: (exchangeId: string) => AttestedExchangeRef | null
}

/**
 * OB R6 Primitive 2: the `list_bracket_created` origin of `node` minted at `mint`, from the ONE sealed `bracket_span`
 * on `mint` whose `L0`, mint and `L1` cross into the kernel as the owner's ({@link ledgerOwnerRow}) and whose `L0` /
 * `L1` sent one broker-attested credential ({@link sameWireCredential}); `null`: no ledger, no such bracket, or two
 * (ambiguous: fail closed). Veto polarity: the ledger only names the bracket, the graph re-proves every wire leg
 * ({@link bindCreationBracket}: host order, intruding writes, freshness, one new id, record bleed). `node === null`
 * (OB R7-3 credit): the span alone, before its id is read off `L0` / `L1` ({@link bracketFreshId}).
 */
export function ledgerBracketOrigin(
  c: LedgerBracketCase,
  mint: BindingExchange,
  node: AttestedObjectId | null,
): BracketOrigin | null {
  if (c.bindingLedger.kind === 'absent') return null
  const k: LedgerCustodyCase = { ...c, sealed: c.bindingLedger.ledger }
  const origins = k.sealed.entries.flatMap(({ observation: o }): BracketOrigin[] => {
    if (o.kind !== 'bracket_span') return []
    const [l0, m, l1] = [o.listBefore, o.create, o.listAfter].map(id =>
      ledgerOwnerRow(k, id, o.owner),
    )
    if (l0 == null || m == null || l1 == null || m.ref !== mint.ref) return []
    if (!sameWireCredential(k.sealed, [o.listBefore, l0], [o.listAfter, l1])) return []
    const { ref: listBefore } = l0
    return [
      {
        kind: 'list_bracket_created',
        listBefore,
        mintRef: m.ref,
        listAfter: l1.ref,
        mintedId: node,
      },
    ]
  })
  return origins.length === 1 ? origins[0]! : null
}
