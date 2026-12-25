/**
 * CANARY10-READ-MODE-HTML-ANCHOR R3-05: `tenancy_canary` read-mode binding of a server-rendered principal_b create through the
 * owner's own HTML show page (`tenancy-created-id.ts` `nonEchoingCreatedBinding`), plus the pure path / query helpers the
 * PRG HTML bindings share. A form create answering HTML, or a redirect naming no id, carries no server-declared id; the
 * owner's later page at a concrete object path echoing the canary anchors that path's ONE templated id, and only when it is
 * fresh (first named by the create), owner-exclusive in the transcript, and exactly the object the read probe addresses.
 * Callers pass the host-ordered owner lineage and the foreign-sighting veto (this module never compares `seq`). It also holds
 * the host order, owner credential lineage, sealed response planes, foreign-sighting veto and PRG object helpers
 * (1a collection `Location`, C10V4 chained fill, the wizard commit) of the `delete` PRG binding and the HTML bindings;
 * OB-B2: every server-rendered PRG `read` / `write` binds through the k2 PRG leg alone (`object-binding-prg-arms.ts`).
 */
import { htmlDomTokens } from '../../core/http/html-dom-codec.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type { HostCanaryMintRecord } from '../support/tenancy-types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
} from '../support/typed-outcome.ts'
import {
  factPathSwap,
  readdressed,
  type CompoundSwapPorts,
} from '../support/object-binding-path-swap.ts'
import { mintRequestOmitsId } from '../support/object-binding-prg-arms.ts'
import { responseLeaf } from './tenancy-context-swap.ts'
import { tenantRefSegmentsMatch } from '../support/tenancy-context-helpers.ts'
import {
  PRG_STATIC_SEGMENT_RE,
  exchangeMentions,
  exchangeShowsMention,
  idSeenBefore,
  POST_CHILD_SCOPE,
  sealFactTranscript,
  sealedRequestBody,
} from './tenancy-location-id.ts'
import { pathSegments, sameOwner, sameSegments } from './tenancy-peer-denial-witness.ts'
import type { WithRunGrantCustody } from '../causal/run-grant-custody-input.ts'
import { PUBLIC_TENANTS, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import { ambiguousTarget, requestContainsLiteral } from '../support/tenancy-visibility-helpers.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import { exchangeAuthorities, jsonText, mentions } from '../support/tenancy-wire-primitives.ts'
import {
  idTokens,
  isHtmlDocument,
  isShortDecimalId,
  locationNames,
  namesId,
  shortIdContains,
  siblingScopedShortIdContains,
} from '../support/object-binding-id-plane.ts'
import { oracleFactId, type OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import {
  CREATE_METHODS,
  free,
  responseCarries,
  responseMayCarry,
  responseText,
  sealedRef,
} from '../support/tenancy-html-response-plane.ts'

/**
 * C60: host custody order of `g`'s facts through one sealed legacy host-window view: `a` surely completed before `b`
 * was sent. Unsealed, shadowed-duplicate, tied, straddling, mixed- or malformed-stamp pairs never precede (fail closed).
 */
export function hostOrder(g: EvidenceFactGraph): (a: FactExchange, b: FactExchange) => boolean {
  const v = sealFactTranscript([...g.exchangesById.values()])
  const ref = (f: FactExchange) => {
    const r = g.exchangesById.get(f.exchangeId) === f ? v?.ref(f.exchangeId) : undefined
    return r && !('kind' in r) ? r : null
  }
  return (a, b) => {
    const [ra, rb] = [ref(a), ref(b)]
    return !!v && !!ra && !!rb && v.order(ra, rb) === 'before'
  }
}

/**
 * A named non-owner principal named `id` ({@link namesId}) not provably after the probe (host order: a tie / straddle counts;
 * the prober's own same-id object; C62: a peer that saw it is entitled).
 */
const foreignSighting = (
  g: EvidenceFactGraph,
  owner: FactExchange,
  pf: FactExchange,
  id: string,
): boolean => collectionScopedForeignSighting(g, owner, pf, id, null)
/**
 * DJ-WIRE-ANCHOR S3: {@link foreignSighting} of a short decimal id the owner path names ONCE right after static `collection`
 * (`/g/4/events/2/entries/1`): `/<other>/<id>` under ANOTHER static id-preceding collection of that route (`/events/1`) is
 * an object of that collection, no sighting. Every other plane still vetoes; any doubt keeps the full {@link namesId} veto.
 */
export function collectionScopedForeignSighting(
  g: EvidenceFactGraph,
  owner: FactExchange,
  pf: FactExchange,
  id: string,
  collection: string | null,
  denials: ReadonlySet<FactExchange> = new Set(),
): boolean {
  const segs = pathSegments(owner.pathAndQuery).map(s => s.toLowerCase()),
    k = segs.indexOf(id.toLowerCase()),
    coll = collection?.toLowerCase() ?? ''
  const scoped =
    isShortDecimalId(id) &&
    isStaticTail([coll]) &&
    k > 0 &&
    k === segs.lastIndexOf(segs[k]!) &&
    segs[k - 1] === coll
  const siblings = new Set(
    segs.filter(
      (s, j) => scoped && s !== coll && isStaticTail([s]) && isIdSegment(segs[j + 1] ?? ''),
    ),
  )
  const scan = siblings.size > 0 ? siblingScopedShortIdContains(siblings) : shortIdContains
  const before = hostOrder(g)
  return g.exchanges.some(
    e =>
      e !== pf &&
      !before(pf, e) &&
      !denials.has(e) &&
      isNamedTenant(normStr(e.tenant)) &&
      !sameOwner(e, owner) &&
      namesId(e, id, scan),
  )
}
export const isStaticTail = (segs: readonly string[]): boolean =>
  segs.every(s => PRG_STATIC_SEGMENT_RE.test(s))
/** A digit-bearing, dot- and escape-free id path segment (the `extractPrgRedirectId` id shape). */
export const isIdSegment = (s: string): boolean =>
  /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(s) && /\d/.test(s)
/**
 * The ONE object the owner's canary pages address, else null. A page is a substantive 2xx non-JSON read on the create's
 * origin echoing the canary whose request never carries it, at a fragment / escape free path whose decoded template has
 * the same length. Its key is its templated segments other than the owner's `tenant_ref` past the leading id / static
 * segments it shares position-for-position with the mint path (VOBM-A inherited mount scope, as in `extractPrgRedirectId`:
 * `POST /en/123/records` -> `/en/123/records/45` keys `45`) when the mint is a `2xx` (a PRG mint's mount scope is judged by
 * the PRG binders alone, so a `Location` they refuse, e.g. a bare mount, stays refused); a page wholly inside the mint path
 * keeps its whole key when it ends on a templated segment (the in-place object competes) and adds nothing when it ends
 * static (the collection). Pages with no key, e.g. a dashboard listing, add nothing. Every keyed page must share ONE key
 * that is a single id-shaped, non-public segment: two show pages echoing the canary (a sidebar), or a two-id path, name no one object. R3-05 review, C60-S6G: uniqueness counts a page
 * whose response may echo the canary (a cut body counts), while only a page the sealed view shows echoing it anchors.
 */
function ownerPageObject(
  mf: FactExchange,
  canary: string,
  reads: readonly FactExchange[],
): { readonly id: string; readonly own: readonly string[]; readonly f: FactExchange }[] | null {
  const post = isHttp2xx(mf.status) ? pathSegments(mf.pathAndQuery) : [] // a PRG mint's scope: the PRG binders'
  const pages = reads.flatMap(f => {
    const tpl = pathSegments(f.pathTemplate),
      own = pathSegments(f.pathAndQuery)
    if (
      !sameOwner(f, mf) ||
      f.origin !== mf.origin ||
      !f.isReadOperation ||
      !isSubstantiveSuccess(f) ||
      !isNonJsonCreate(f) ||
      !exchangeMentions(f, canary, 'response') ||
      requestContainsLiteral(f, canary) ||
      !free(f.pathAndQuery, '%#') ||
      tpl.length !== own.length
    )
      return []
    let p = 0 // VOBM-A: leading segments shared position-for-position with the mint path are inherited scope
    while (
      p < own.length &&
      own[p] === post[p] &&
      (isIdSegment(own[p]!) || isStaticTail([own[p]!]))
    )
      p++
    const ids = (from: number) =>
      own.filter((s, j) => j >= from && /^[:{]/.test(tpl[j]!) && normStr(s) !== normStr(f.tenant))
    // A page wholly inside the mint path is its object (an in-place update: it competes) unless it ends on a static segment.
    const key = p < own.length ? ids(p) : /^[:{]/.test(tpl[p - 1] ?? '') ? ids(0) : []
    return key.length === 0 ? [] : [{ key, own, f }]
  })
  const keys = new Set(pages.map(p => p.key.join('/'))),
    id = pages[0]?.key.length === 1 ? pages[0].key[0]! : ''
  return keys.size !== 1 || !isIdSegment(id) || PUBLIC_TENANTS.has(id.toLowerCase())
    ? null
    : pages.flatMap(p =>
        exchangeShowsMention(p.f, canary, 'response') ? [{ id, own: p.own, f: p.f }] : [],
      )
}
/**
 * The read-mode HTML-anchor created id, else null (fail closed). Floors, all at once:
 *   - the mint is an authenticated `POST` / `PUT` / `PATCH` non-read whose request carries the canary, answered 2xx or a
 *     same-origin PRG bounce (never a login sink), and the probe a non-JSON read on its origin at an unambiguous target;
 *   - `reads` (the owner's credential-lineage exchanges after the mint, never its FIRST: a flash replay, host-ordered before
 *     the probe) address exactly ONE object id ({@link ownerPageObject}), and the probe reads one of those pages (J-N1:
 *     only the attested owner -> prober `tenant_ref` segment may differ, {@link readdressed}, so a static prefix never swaps);
 *   - the id is fresh: neither the create's request nor any exchange recorded at or before it names it ({@link idSeenBefore};
 *     URL-target / path-segment planes only, as a path-addressed object is named by URLs, never by markup values), and no
 *     mutation's `Location` names it unless its own request does (the create's own redirect included: PRG territory);
 *   - no principal other than the owner ever sent the canary, `seen` (a named non-owner principal mentioned the id before
 *     the probe) is false, and no anonymous exchange was served a 2xx on the probe or an anchor path, or a 2xx naming the id.
 */
export function htmlAnchorReadId(
  mf: FactExchange,
  pf: FactExchange,
  w: AnchorReadInput,
  exchanges: readonly FactExchange[],
  reads: readonly FactExchange[],
  seen: (id: string) => boolean,
): string | null {
  const a = ownerAnchoredPageId(mf, pf, w, reads),
    id = a?.id
  if (!a || !id) return null
  // A redirect naming the id is PRG territory (judged first); another one not naming it in its request re-issues it.
  const fresh =
    mintRequestOmitsId(mf, id) &&
    !idSeenBefore(mf, exchanges, id, POST_CHILD_SCOPE) &&
    !exchanges.some(
      e =>
        !e.isReadOperation &&
        locationNames(e, id) &&
        !exchangeShowsMention(e, id, 'request', boundedContains),
    )
  return fresh && !seen(id) && !anchorLeaked(mf, w.victimCanary, a, exchanges) ? id : null
}
type AnchorReadInput = Pick<PrgBindingInput, 'victimCanary' | 'probeExchange'>
type AnchoredPage = { readonly id: string; readonly anchorPaths: readonly (readonly string[])[] }
/** {@link htmlAnchorReadId}'s floors: an {@link inPlaceWrite} mint, a non-JSON read probe, ONE owner page it addresses. */
function ownerAnchoredPageId(
  mf: FactExchange,
  pf: FactExchange,
  w: AnchorReadInput,
  reads: readonly FactExchange[],
): AnchoredPage | null {
  const c = w.victimCanary,
    path = w.probeExchange.path
  if (
    !inPlaceWrite(mf, c) ||
    !pf.isReadOperation ||
    !isNonJsonCreate(pf) ||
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
      bindEvidence([operationRequirement(pf, readdressed(f, segs))]).bound,
  )
  return pages && addressed ? { id, anchorPaths: [segs, ...pages.map(p => p.own)] } : null
}
/**
 * R3-05 P0 a48e71ab86 / P44-P2: the victim mint `mintKey`'s request names the prober (an explicit recipient grant or a
 * reassignment: an audience change, so the prober may be entitled to the created object and no created-object leg binds
 * it): its tenant ref, persona, or one of the identity values the host attested for its persona ({@link
 * attestedProberIds}: a user id, login or email, `to=3`), except a value naming the owner's own persona / tenant (shared
 * scope). Veto polarity: one layer of URL / JSON / HTML escapes decoded, a bounded token anywhere in the request (a
 * value, a key, a header) counts whatever its delimiters, and an unobservable request counts.
 */
export function mintNamesProber(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: Pick<PrgBindingInput, 'probeExchange'>,
): boolean {
  const mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(w.probeExchange))
  if (!mf || !pf) return false
  const owner = new Set([mf.tenant, mf.actorPersona, mf.canonicalActor].map(normStr))
  const ids = [...attestedProberIds(w, pf)].filter(v => !owner.has(normStr(v)))
  return [pf.tenant, pf.actorPersona, pf.canonicalActor, ...ids]
    .map(normStr)
    .some(t => !!t && exchangeMentions(mf, t, 'request', boundedContains))
}
/**
 * P44-P2: the identity values the host attested for prober `pf`'s persona, sealed beside the kernel input as the probe's
 * run-grant custody pair (`HostTenancySettlementInput.runGrantCustody.identity`); empty when absent, `unattested`,
 * attested for another persona, or not a sealed `Set` (a cloned / malformed plane is no attestation; the tenant /
 * persona veto of {@link mintNamesProber} still runs).
 */
function attestedProberIds(w: object, pf: FactExchange): ReadonlySet<string> {
  const custody = 'runGrantCustody' in w ? (w as WithRunGrantCustody<object>).runGrantCustody : null
  const id = custody?.identity
  const own =
    id?.kind === 'attested' && !!pf.actorPersona && normStr(id.persona) === normStr(pf.actorPersona)
  return own && id.identities instanceof Set ? id.identities : new Set()
}
/**
 * `mf` names the canary's object in place: a canonical credentialed actor's authenticated `POST` / `PUT` / `PATCH`
 * non-read without a typed denial, whose request carries `c`, answered 2xx or a same-origin PRG bounce.
 */
const inPlaceWrite = (mf: FactExchange, c: string): boolean =>
  mf.canonicalActor !== null &&
  mf.hasAuthHeaders &&
  !mf.hasTypedDenialError &&
  CREATE_METHODS.has(mf.method.toUpperCase()) &&
  !mf.isReadOperation &&
  (isHttp2xx(mf.status) || exchangeIsPostRedirectGet(mf)) &&
  requestContainsLiteral(mf, c)
/**
 * A non-owner sent canary `c`, or an anonymous exchange was served a 2xx on an anchor path, carrying `c`, or whose
 * response names the id ({@link anonServedId}). Veto reading throughout: an unobservable response counts.
 */
const anchorLeaked = (
  mf: FactExchange,
  c: string,
  { id, anchorPaths }: AnchoredPage,
  exchanges: readonly FactExchange[],
): boolean =>
  exchanges.some(
    e =>
      (!sameOwner(e, mf) && requestContainsLiteral(e, c)) ||
      (e.isAnonymous &&
        isHttp2xx(e.status) &&
        (anchorPaths.some(p => sameSegments(pathSegments(e.pathAndQuery), p)) ||
          exchangeMentions(e, c, 'response') ||
          anonServedId(e, id))),
  )
/**
 * R5B-04: anonymous `e`'s RESPONSE names `id` (the request is the client's own: a followed `/login/?next=/s/42/`): any
 * whole token of any plane, whatever attribute, script, text or header carries it. R3-05 P0 8641fef4ad: a short decimal id
 * ({@link isShortDecimalId}) is excused only at a position PROVEN to be no identity ({@link lengthsBlanked},
 * {@link isMessageMetadata}); an unknown position still vetoes, as does an id-key value ({@link namesId}).
 */
function anonServedId(e: FactExchange, id: string): boolean {
  if (!isShortDecimalId(id)) return exchangeMentions(e, id, 'response', boundedContains)
  const body = responseText(e),
    json = sealedResponseJsonReadings(e)
  const planes = [
    body === null ? null : lengthsBlanked(body),
    ...(json.kind === 'cut' ? [null] : json.readings.map(jsonText)),
    ...Object.entries(e.responseHeaders).flatMap(([k, v]) =>
      isMessageMetadata(k, v) ? [] : [k, v],
    ),
  ]
  return (
    mentions(planes, id, boundedContains, exchangeAuthorities(e)) || namesId(e, id, () => false)
  )
}
/** RFC 9110 `Date` (one exact IMF-fixdate) and `Content-Length` (digits): the message's own metadata, never an object id. */
const isMessageMetadata = (name: string, value: string): boolean => {
  const k = name.trim().toLowerCase()
  return k === 'date'
    ? new Date(value).toUTCString() === value
    : k === 'content-length' && isDigits(value)
}
// @syntactic-regex: rfc RFC 9110 8.6 — `1*DIGIT` (also the WHATWG valid non-negative integer)
const isDigits = (s: string): boolean => /^\d+$/.test(s)
// @syntactic-regex: wire-grammar WHATWG HTML 4.10 — text-control elements
const TEXT_CONTROLS: ReadonlySet<string> = new Set(['input', 'textarea', 'select'])
// @syntactic-regex: wire-grammar WHATWG HTML 4.10 — their non-negative-integer length / size attributes
const LENGTH_ATTRS: ReadonlySet<string> = new Set([
  'maxlength',
  'minlength',
  'size',
  'rows',
  'cols',
])
/** `body` with each all-digit {@link LENGTH_ATTRS} value of a {@link TEXT_CONTROLS} start tag blanked; all else verbatim. */
function lengthsBlanked(body: string): string {
  const out: string[] = []
  let from = 0
  for (const t of htmlDomTokens(body).tokens) {
    if ((t.kind !== 'startTag' && t.kind !== 'rawText') || !TEXT_CONTROLS.has(t.name)) continue
    for (const { name, value, at } of t.attributes) {
      if (!LENGTH_ATTRS.has(name) || !isDigits(value)) continue
      out.push(body.slice(from, at), ' '.repeat(value.length))
      from = at + value.length
    }
  }
  return out.join('') + body.slice(from)
}
const setsCookie = (f: FactExchange): boolean =>
  Object.keys(f.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')
/**
 * The owner's exchanges after `mint` on its credential lineage, in host custody order ({@link hostOrder}): same persona + tenant,
 * each with a broker credential fingerprint equal to the previous one, or changed right after a host-observed `Set-Cookie` on it
 * (a per-response cookie-store session). Only exchanges provably before the mint are skipped; the walk stops at the first pair
 * host order does not strictly sequence (tie, straddle, unstamped / unsealed arm), missing fingerprint or unattested change,
 * or at the first exchange some later chain exchange is not provably after. The result carries `mint` (a {@link Lineage}).
 */
export function lineageAfter(
  graph: EvidenceFactGraph,
  mint: FactExchange,
  raw: readonly OracleExchangeLike[],
): Lineage {
  const before = hostOrder(graph),
    seen = new Set<string>(),
    chain: { readonly f: FactExchange; readonly fp: string }[] = []
  for (const x of raw) {
    const k = oracleFactId(x),
      f = graph.exchangesById.get(k)
    if (!f || seen.has(k) || before(f, mint) || !sameOwner(f, mint)) continue
    seen.add(k)
    chain.push({ f, fp: normStr(x.credentialFingerprint) })
  }
  chain.sort((a, b) => (before(a.f, b.f) ? -1 : before(b.f, a.f) ? 1 : 0))
  const out: FactExchange[] = []
  if (chain[0]?.f !== mint || !chain[0].fp) return Object.assign(out, { mint })
  for (let i = 1; i < chain.length; i++) {
    const prev = chain[i - 1]!,
      cur = chain[i]!
    if (!before(prev.f, cur.f) || !cur.fp || (cur.fp !== prev.fp && !setsCookie(prev.f))) break
    // R3-05 C60 review: a comparator sort over a partial order is no linear extension; an owner exchange the walk
    // skipped that is not provably after `cur` may sit inside the lineage (an unattested credential change).
    if (chain.slice(i + 1).some(z => !before(cur.f, z.f))) break
    out.push(cur.f)
  }
  return Object.assign(out, { mint })
}
/** The owner's exchanges after `mint` ({@link lineageAfter}), carrying that mint: the first mutation a {@link flashSlot} walk sees. */
type Lineage = readonly FactExchange[] & { readonly mint: FactExchange }
/** Empty / non-JSON create body: the only create whose id may come from `Location` (any parsed JSON stays on root keys). */
export const isNonJsonCreate = (f: FactExchange): boolean => (responseLeaf(f) ?? null) === null
const isNonJsonText = (f: FactExchange): boolean => isNonJsonCreate(f) && !!responseText(f)
type OwnerReadback = { readonly f: FactExchange; readonly segs: string[] }
/**
 * `f` renders `c` as a page: a substantive (`2xx`, never a redirect) non-JSON read on a `%#`-free path whose sealed body
 * carries `c` ({@link responseCarries}) that its request does not reflect. The one predicate for an owner readback
 * ({@link ownerReads}) and the read that consumes a flash slot ({@link flashSlot}).
 */
const rendersCanary = (f: FactExchange, c: string): boolean =>
  f.isReadOperation &&
  isSubstantiveSuccess(f) &&
  free(f.pathAndQuery.split('?')[0]!, '%#') &&
  isNonJsonText(f) &&
  responseCarries(f, c) &&
  !requestContainsLiteral(f, c)
/** `e` is the page mutation `m`'s PRG redirect lands on: its `302` / `303` single same-origin `Location`, exactly. */
const prgLanding = (m: FactExchange, e: FactExchange): boolean => {
  const loc = exchangeIsPostRedirectGet(m) ? exchangeNamesCreatedLocation(m) : null
  return (
    loc !== null &&
    e.origin === m.origin &&
    loc.target.hash === '' &&
    loc.target.pathname + loc.target.search === e.pathAndQuery
  )
}
/**
 * `lineage[i]` sits in a flash slot: since the last owner mutation `m` on the lineage (a multi-step commit, a canary write; else
 * the lineage's `mint`), no HTML page on its origin that is EITHER `m`'s own PRG landing ({@link prgLanding}) OR an earlier
 * render of `lineage[i]`'s exact page has rendered `c` ({@link rendersCanary}). One-shot session data stays pending until a
 * page renders it, and a canary echo alone never proves that it did (durable data renders it too). Only two reads provably
 * leave it rendered: the landing the app redirected the mutation to, or the same page shown twice (if its first render showed
 * the flash, the flash is gone; if it did not, the page never shows it). A canary-free, unobservable, redirect / non-`2xx`,
 * JSON / CSV / plain-text / feed, request-reflected or other-page read (a partial, a listing row) never consumes it (R3-05 P0
 * 57ea790a06 / d9ed37ab26 / 4f9b0c1f25 / 856c2266a0 / 9c0a4c80b8 / f2f058d653). A flash slot never anchors an id binding
 * readback nor the delete bracket's durability claim.
 */
const flashSlot = (lineage: Lineage, i: number, c: string): boolean => {
  const f = lineage[i]!
  let k = i - 1
  while (k >= 0 && lineage[k]!.isReadOperation) k--
  const m = k < 0 ? lineage.mint : lineage[k]!
  return !lineage
    .slice(k + 1, i)
    .some(
      e =>
        e.origin === f.origin &&
        isHtmlDocument(e) &&
        rendersCanary(e, c) &&
        (prgLanding(m, e) || e.pathAndQuery === f.pathAndQuery),
    )
}
/**
 * {@link ownerReads}: the anchoring readbacks (never a {@link flashSlot}) carrying `sightings`, EVERY owner lineage read on the
 * origin rendering the canary (flash slots included). An ambiguity veto reads `sightings`, so a stricter flash-slot consumer
 * only ever removes anchors, never a competing sighting (R3-05 P0 16490713db).
 */
type OwnerReads = readonly OwnerReadback[] & { readonly sightings: readonly OwnerReadback[] }
/** Owner lineage reads (never a {@link flashSlot}) on `mf`'s origin echoing `c` in a non-JSON body. */
const ownerReads = (mf: FactExchange, lineage: Lineage, c: string): OwnerReads => {
  const seen = lineage.flatMap((f, i) =>
    f.origin === mf.origin && rendersCanary(f, c)
      ? [{ r: { f, segs: pathSegments(f.pathAndQuery) }, i }]
      : [],
  )
  const anchors = seen.filter(s => !flashSlot(lineage, s.i, c)).map(s => s.r)
  return Object.assign(anchors, { sightings: seen.map(s => s.r) })
}
/**
 * A bound W10 created-object id; `holds`: a readback record is that object carrying a canary. `collection`: the read probe lists
 * it (tenant-selector / query-carried id), judged as a collection read (B10a audience witness).
 */
export interface CreatedObjectBinding {
  readonly id: string
  readonly holds: (fact: FactExchange, id: string, canary: string) => boolean
  readonly collection: boolean
}
/** The `tenancy_canary` input fields the W10 / server-rendered PRG / HTML bindings read (the raw broker transcript). */
export interface PrgBindingInput {
  readonly mode: string
  readonly victimCanary: string
  readonly beforeReadExchange?: OracleExchangeLike
  readonly victimSetupExchange?: OracleExchangeLike
  readonly attackerBaselineExchange?: OracleExchangeLike
  readonly probeExchange: OracleExchangeLike
  readonly afterReadExchange?: OracleExchangeLike
  readonly transcript?: readonly OracleExchangeLike[]
  /** DJ-WIRE-ANCHOR S3: the host mint ledger (a planted row's custody slot); absent = empty (no custody). */
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
}
/** J-N1b: an owner non-JSON read after the probe echoes the mutation canary no owner-tenant exchange sent and no third principal saw. */
const htmlReadbackHolds =
  (
    graph: EvidenceFactGraph,
    owner: FactExchange,
    pf: FactExchange,
    segs: readonly string[],
    id: string,
  ) =>
  (f: FactExchange, fid: string, canary: string): boolean =>
    fid === id &&
    sameOwner(f, owner) &&
    hostOrder(graph)(pf, f) &&
    f.origin === owner.origin &&
    f.isReadOperation &&
    isSubstantiveSuccess(f) &&
    isNonJsonText(f) &&
    free(f.pathAndQuery.split('?')[0]!, '%#') &&
    sameSegments(pathSegments(f.pathAndQuery), segs) &&
    responseCarries(f, canary) &&
    !graph.exchanges.some(
      e =>
        (normStr(e.tenant) === normStr(owner.tenant) && requestContainsLiteral(e, canary)) ||
        (!sameOwner(e, owner) && !sameOwner(e, pf) && exchangeMentions(e, canary, 'response')),
    )
/**
 * J-N2 `write`/`delete` binding for an HTML / text principal_b-seed before-read: an owner substantive 2xx read after the mint (never its
 * FIRST exchange after it: a flash replay) echoing the canary in a non-JSON body, request never carrying it. The probe path is its
 * `tenant_ref`-equivalent ({@link tenantRefSegmentsMatch}) path plus static segments; the id is the ONE shared templated segment
 * that is not the owner's `tenant_ref`; no {@link foreignSighting}; the after-read holds the mutation canary ({@link htmlReadbackHolds}).
 */
export function htmlSeedPathBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput,
): CreatedObjectBinding | null {
  const b = w.beforeReadExchange,
    p = w.probeExchange,
    mf = graph.exchangesById.get(mintKey),
    bf = b && graph.exchangesById.get(oracleFactId(b)),
    pf = graph.exchangesById.get(oracleFactId(p)),
    before = hostOrder(graph)
  if (
    (w.mode !== 'write' && w.mode !== 'delete') ||
    !mf ||
    !bf ||
    !pf ||
    !sameOwner(mf, bf) ||
    !before(mf, bf) ||
    !bf.isReadOperation ||
    !isSubstantiveSuccess(bf) ||
    !isNonJsonText(bf) ||
    !responseCarries(bf, w.victimCanary) ||
    requestContainsLiteral(bf, w.victimCanary) ||
    bf.origin !== pf.origin ||
    ambiguousTarget(p.path) ||
    p.path.includes('%') ||
    !free(bf.pathAndQuery, '%#') ||
    !graph.exchanges.some(e => sameOwner(e, mf) && before(mf, e) && before(e, bf))
  )
    return null
  const tpl = pathSegments(bf.pathTemplate),
    own = pathSegments(bf.pathAndQuery),
    segs = pathSegments(p.path),
    n = own.length
  if (
    tpl.length !== n ||
    !tenantRefSegmentsMatch(own, segs.slice(0, n), bf, pf) ||
    !isStaticTail(segs.slice(n))
  )
    return null
  const at = own.flatMap((s, j) =>
    /^[:{]/.test(tpl[j]!) && s === segs[j] && normStr(s) !== normStr(bf.tenant) ? [s] : [],
  )
  const id = at.length === 1 ? at[0]! : null
  if (id === null || !isIdSegment(id) || PUBLIC_TENANTS.has(id.toLowerCase())) return null
  return foreignSighting(graph, bf, pf, id)
    ? null
    : { id, holds: htmlReadbackHolds(graph, bf, pf, own, id), collection: false }
}

/**
 * The existing object the in-place update `mf` writes canary `c` onto, else null: `mf` is an authenticated `PATCH` / `POST` /
 * `PUT` non-read carrying `c` on a query-, fragment- and escape-free path, answered `2xx` or a same-origin PRG bounce back to
 * exactly its own path (never a login sink, never elsewhere: a redirect elsewhere is create / PRG territory). The id is the
 * path's LAST templated segment (only static segments after it), id-shaped, the only segment containing it, and neither the
 * owner's tenant ref nor a public tenant.
 */
function inPlaceObject(
  mf: FactExchange,
  c: string,
): { readonly id: string; readonly segs: readonly string[]; readonly idx: number } | null {
  if (
    !CREATE_METHODS.has(mf.method.toUpperCase()) ||
    mf.isReadOperation ||
    mf.canonicalActor === null ||
    !mf.hasAuthHeaders ||
    mf.hasTypedDenialError ||
    !requestContainsLiteral(mf, c) ||
    !free(mf.pathAndQuery, '?#%')
  )
    return null
  const segs = pathSegments(mf.pathAndQuery),
    tpl = pathSegments(mf.pathTemplate)
  const loc = exchangeIsPostRedirectGet(mf) ? exchangeNamesCreatedLocation(mf) : null
  const back =
    loc !== null &&
    loc.target.hash === '' &&
    loc.target.search === '' &&
    sameSegments(pathSegments(loc.target.pathname), segs)
  if (!(isHttp2xx(mf.status) || back) || tpl.length !== segs.length) return null
  const idx = tpl.findLastIndex(s => s.startsWith(':') || s.startsWith('{')),
    id = segs[idx] ?? ''
  return idx < 0 ||
    !isStaticTail(segs.slice(idx + 1)) ||
    !isIdSegment(id) ||
    segs.filter(s => s.includes(id)).length !== 1 ||
    normStr(id) === normStr(mf.tenant) ||
    PUBLIC_TENANTS.has(id.toLowerCase())
    ? null
    : { id, segs, idx }
}

/**
 * VOBM-A in-place seed read (J-N2 `read` sibling of {@link htmlSeedPathBinding}): the principal_b mint updates an EXISTING object in
 * place, so no fresh-id custody exists; else null (fail closed). ALL must hold:
 *   - the mint is an in-place update of ONE templated path id ({@link inPlaceObject}); no principal but the owner sent the canary;
 *   - the probe is a non-JSON read on the mint's origin at an unambiguous, escape-free target;
 *   - an owner lineage readback ({@link ownerReads}: never a flash slot, so a canary-free PRG landing plus one canary read
 *     never anchors) of exactly the mint's object path renders the canary, host-ordered before the probe;
 *   - the probe reads that object under ONE {@link factPathSwap} whose pk slot is the object id: at the exact same target
 *     with a named third tenant refused it after the mint, or under a compound tenant-ref (+ parent) swap whose read needs
 *     a boundary denial;
 *   - no named non-owner principal sighted the id before the probe ({@link foreignSighting}, the denial witnesses exempt),
 *     keyed on the BARE id on any route or query value: the object pre-exists the mint, so a prior sighting anywhere may
 *     be an entitlement (never the exact-path G6 key, which only fits a freshly minted object); DJ-WIRE-ANCHOR S3: a short
 *     id under ANOTHER collection of the mint's own route ({@link collectionScopedForeignSighting}) names that object.
 * `ports(pk)`: the caller's wire predicates for object `pk` (the kernel's evidence-binding and status layers).
 */
export function htmlSeedReadBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput,
  ports: (pk: string) => CompoundSwapPorts<FactExchange>,
): CreatedObjectBinding | null {
  const c = w.victimCanary,
    path = w.probeExchange.path,
    mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(w.probeExchange)),
    before = hostOrder(graph)
  if (
    w.mode !== 'read' ||
    !mf ||
    !pf ||
    !pf.isReadOperation ||
    !isNonJsonCreate(pf) ||
    pf.origin !== mf.origin ||
    ambiguousTarget(path) ||
    path.includes('%')
  )
    return null
  const obj = inPlaceObject(mf, c) // naming no prober identity: `createdObjectBinding`'s mintNamesProber veto
  if (!obj || graph.exchanges.some(e => !sameOwner(e, mf) && requestContainsLiteral(e, c)))
    return null
  const raw = [...(w.victimSetupExchange ? [w.victimSetupExchange] : []), ...(w.transcript ?? [])]
  const anchors = ownerReads(mf, lineageAfter(graph, mf, raw), c).filter(
    r => sameSegments(r.segs, obj.segs) && before(r.f, pf),
  )
  const p = ports(obj.id),
    coll = obj.segs[obj.idx - 1] ?? null
  for (const { f } of anchors) {
    const sw = factPathSwap(graph.exchanges, f, pf, obj.id, 'read', p, mf)
    if (
      sw.kind === 'equivalent' &&
      sw.idIdx === obj.idx &&
      !collectionScopedForeignSighting(graph, mf, pf, obj.id, coll, sw.witnesses)
    )
      return { id: obj.id, holds: () => false, collection: false }
  }
  return null
}
/**
 * VOBM-2 id-less collection page (`tenancy_canary` read): the victim's canary row is listed on a server-rendered collection
 * page whose URL names no object (`GET /leads/`). The canary itself binds as the listed object with `collection: true`, so
 * the caller still demands the B10a named third-tenant denial of the probe's exact request (`collection_audience_unscoped`).
 * Null (fail closed) unless, all at once:
 *   - the probe is an authenticated `GET` on the mint's origin, query / fragment / escape free, answered a substantive 2xx
 *     non-JSON page whose sealed text shows the canary its request never sent; every path segment is digit-free static and
 *     untemplated or the owner's own `tenant_ref` (R3-05 review: never the prober's `tenant_ref`; a third tenant's denial of
 *     the prober's own-scope URL is plain org membership, never an audience witness for the victim row);
 *   - an owner page anchors it: the read mint itself (a host-planted row) or an owner lineage readback ({@link ownerReads}),
 *     host-ordered before the probe, on the probe's exact path and operation;
 *   - the prober's own sealed canary-free 2xx page of the identical request is host-ordered before the mint (baseline);
 *   - quiet: no non-read exchange but the mint, not provably before that baseline nor after the probe, may have committed
 *     ({@link mutationMayHaveCommitted}); no non-owner ever sent the canary, no third principal or anonymous exchange was
 *     served it, and no anonymous exchange was served a 2xx of the listing;
 *   - a create mint's sealed request names no id token the prober sighted at or before it ({@link namesId}): the victim never
 *     wrote into a prober-known container (a message to the prober lists in the prober's own inbox).
 */
export function collectionPageBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput,
): CreatedObjectBinding | null {
  const c = w.victimCanary,
    p = w.probeExchange,
    b = w.attackerBaselineExchange,
    mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(p)),
    bf = b && graph.exchangesById.get(oracleFactId(b)),
    before = hostOrder(graph)
  if (w.mode !== 'read' || !mf || !pf || !bf || bf === pf || pf.isAnonymous) return null
  const ownT = normStr(mf.tenant),
    prbT = normStr(pf.tenant)
  const sameRequest =
    bindEvidence([operationRequirement(pf, bf)]).bound && bf.pathAndQuery === pf.pathAndQuery
  const page = (f: FactExchange): boolean =>
    f.origin === pf.origin &&
    f.method.toUpperCase() === 'GET' &&
    f.isReadOperation &&
    isSubstantiveSuccess(f) &&
    isNonJsonCreate(f) &&
    free(f.pathAndQuery, '?#%;')
  if (
    !isNamedTenant(ownT) ||
    !isNamedTenant(prbT) ||
    ownT === prbT ||
    !page(pf) ||
    !page(bf) ||
    ambiguousTarget(p.path) ||
    !free(p.path, '?#%;') ||
    !exchangeShowsMention(pf, c, 'response') ||
    requestContainsLiteral(pf, c) ||
    !sameOwner(bf, pf) ||
    !sameRequest ||
    responseText(bf) === null ||
    responseMayCarry(bf, c) ||
    !before(bf, mf) ||
    !before(bf, pf)
  )
    return null
  const segs = pathSegments(pf.pathAndQuery),
    tpl = pathSegments(pf.pathTemplate)
  const fixed = (i: number): boolean => !tpl[i]!.startsWith(':') && !tpl[i]!.startsWith('{'),
    tenants = new Set(graph.exchanges.map(e => normStr(e.tenant)).filter(isNamedTenant))
  if (
    segs.length === 0 ||
    tpl.length !== segs.length ||
    !segs.every(
      (s, i) =>
        normStr(s) === ownT ||
        (PRG_STATIC_SEGMENT_RE.test(s) && !tenants.has(normStr(s)) && fixed(i)),
    )
  )
    return null
  const raw = [w.victimSetupExchange, w.beforeReadExchange, ...(w.transcript ?? [])].filter(
    (x): x is OracleExchangeLike => x !== undefined,
  )
  const reads = mf.isReadOperation
    ? [mf].filter(f => !requestContainsLiteral(f, c) && responseCarries(f, c))
    : ownerReads(mf, lineageAfter(graph, mf, raw), c).map(r => r.f)
  const anchored = reads.some(
    o =>
      sameOwner(o, mf) &&
      page(o) &&
      before(o, pf) &&
      exchangeShowsMention(o, c, 'response') &&
      sameSegments(pathSegments(o.pathAndQuery), segs) && // the probe's own segments (no prober `tenant_ref` swap, R3-05 review)
      bindEvidence([operationRequirement(pf, o)]).bound,
  )
  if (!anchored) return null
  const unquiet = graph.exchanges.some(
    e =>
      e !== mf &&
      !e.isReadOperation &&
      !before(e, bf) &&
      !before(pf, e) &&
      mutationMayHaveCommitted(e),
  )
  const leaked = graph.exchanges.some(
    e =>
      (!sameOwner(e, mf) && requestContainsLiteral(e, c)) ||
      (e !== pf && !sameOwner(e, mf) && !sameOwner(e, pf) && exchangeMentions(e, c, 'response')) ||
      (e.isAnonymous && isHttp2xx(e.status) && sameSegments(pathSegments(e.pathAndQuery), segs)),
  )
  if (unquiet || leaked) return null
  if (!mf.isReadOperation) {
    const body = sealedRef(mf),
      text = body && sealedRequestBody(body.v, mf)?.text
    if (text === null || text === undefined) return null
    const known = (t: string): boolean =>
      graph.exchanges.some(e => sameOwner(e, pf) && !before(mf, e) && namesId(e, t))
    if (idTokens(`${mf.pathAndQuery} ${text}`).some(known)) return null
  }
  return { id: c, holds: () => false, collection: true }
}
