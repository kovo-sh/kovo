/**
 * P2-2C P-2b-2: the E7 visibility, audience, entitlement and anonymous-control gates of the `tenancy_canary` causal
 * effect (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM). Every gate only vetoes, so wiring it never opens a confirm.
 *  - `victim_anchor_public_or_shared`: principal_b's anchor declares an audience (a fact-graph share signal, a grant
 *    route, or a share-vocabulary / visibility key with a non-private value in its request or response; no wire-refuted
 *    strip, so every server default vetoes); a grant in the round took effect; or an anonymous / third named tenant's
 *    response may hold the seed.
 *  - `attacker_already_entitled` (E2): principal_a's tenant was served the seed on another target.
 *  - `missing_same_object_anon_control`: the anonymous control misses the read target's concrete object.
 *  - `collection_audience_unscoped` (B10a, `read`): a probe naming no id the anchor minted is an unaddressed listing and
 *    needs a named third tenant's authenticated `403` / `404` of its exact request after the anchor (a `401` never scopes).
 *    P-2b-5: a planted anchor also mints the id of its canonical `Location`; a live anchor (a read) names its object.
 * Only k2 leaves are read; `../../oracles/tenancy-visibility.ts` is the frozen v1 reference (read-only), whose five
 * R3-05 vetoes are kept verbatim: the exact-match conjunct beside the case-folded custody carrier (`servedMayHold`), the
 * raw-byte body bind (`sameConcreteObject`, byte-identical bodies), the fail-closed scan ceiling (`scanEntries`), the GraphQL
 * partial-data grant (`gqlSurvivingData`), and a read-only empty `GET .../share` listing never vetoing (a safe read is a
 * grant only when its answer declares an audience; GET redemptions stay the P-2b-1 grant window's).
 */
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { safeSerialize } from '../../fact-graph/oracle-fact-adapter.ts'
import { detectShareOrGrantSignals, sealedMayHaveLanded } from '../../fact-graph/predicates.ts'
import type { FactExchange } from '../../fact-graph/types.ts'
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import { custodyWitness, isOpaqueCustodyValue } from '../../support/custody-token.ts'
import { bindEvidence, operationRequirement } from '../../support/evidence-binding.ts'
import { requestCarriesCanary } from '../../support/formatted-canary-custody.ts'
import { isGrantRouteWord } from '../../support/tenancy-third-party-reach.ts'
import {
  isMethodOverridden,
  reqHeaderKey,
  safeReadGrantVerb,
  sameConcreteTarget,
  sealedRequestOf,
  sing,
  splitKeyTokens,
  visibilityKeyPolarity,
  visibilityValueIsPublic,
  type Nouns,
} from '../../support/tenancy-visibility-helpers.ts'
import { isNamedTenant, normStr } from '../../support/tenant-identity.ts'
import {
  foldStatus,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { decodeComponentOrNull, MAX_WIRE_BODY_CHARS } from '../../wire-leaves.ts'
import {
  documentOf,
  isAnonymous,
  requestCarries,
  wireDenied,
} from '../effects/read-disclosure-effect.ts'

export type TenancyVisibilityGateReject =
  | 'victim_anchor_public_or_shared'
  | 'attacker_already_entitled'
  | 'missing_same_object_anon_control'
  | 'collection_audience_unscoped'
/** One judged `tenancy_canary` round (the effect's arms; `round`: every cited and host-declared window arm). */
interface TenancyVisibilityRound {
  readonly mode: 'read' | 'write' | 'delete'
  readonly seed: string
  readonly anchor: CustodyArm
  readonly probe: CustodyArm
  /** The anonymous control's target: the probe (`read`, `delete`) or principal_b's readback (`write`). */
  readonly close: CustodyArm
  readonly anonControl: CustodyArm
  readonly round: readonly CustodyArm[]
}
const isAlnum = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
/** `id` occurs in `text` as a whole token (no ASCII letter or digit directly on either side). */
function tokenIn(text: string, id: string): boolean {
  for (let i = text.indexOf(id); i >= 0; i = text.indexOf(id, i + 1))
    if (!isAlnum(text[i - 1]) && !isAlnum(text[i + id.length])) return true
  return false
}
/**
 * How `requestNames` reads a request: `veto` (`anchorSent`: an unread body, a JSON `\u` escape or an undecodable escape
 * may name it), `credit` (exact, every plane), or `address` (exact, the request target and body only: c60-5029b44728
 * item 5, an ambient header value such as `Accept-Language`, `Referer` or a cookie selects no object, so a listing that
 * omits the id resolves to the server's own default however its headers spell a server-defaulted leaf).
 */
type NamePolarity = 'veto' | 'credit' | 'address'
/** `arm`'s request names `id` as a whole token (path, a header value or the body; raw or percent-decoded). */
function requestNames(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  id: string,
  polarity: NamePolarity,
): boolean {
  const veto = polarity === 'veto'
  const body = p.view.rawBodyText(arm.ref, 'request')
  if (veto && 'kind' in body && body.suffix !== 'envelope_absent') return true
  const bodyText = 'kind' in body ? '' : p.view.read(body)
  if (veto && bodyText.includes('\\u')) return true
  const headers = polarity === 'address' ? [] : Object.values(arm.fact.requestHeaders)
  const planes = [arm.fact.pathAndQuery, ...headers, bodyText]
  return planes.some(text => {
    if (tokenIn(text, id)) return true
    if (!text.includes('%')) return false
    const decoded = decodeComponentOrNull(text)
    return decoded === null ? veto : tokenIn(decoded, id)
  })
}
export const anchorSent = (p: FactEvidenceProjection, arm: CustodyArm, id: string): boolean =>
  requestNames(p, arm, id, 'veto')
/**
 * Veto polarity: `arm`'s response (body, decoded record or a header) may hold `value`: an unread body may unless a refusal
 * sent none; an exact match, or a custody carrier that cannot witness absence at any decode depth (the exact match is a
 * conjunct beside the case-folded carrier, never assumed from it: v1 `servedCustodyMayHold`).
 */
function servedMayHold(p: FactEvidenceProjection, arm: CustodyArm, value: string): boolean {
  const body = p.view.rawBodyText(arm.ref, 'response')
  if ('kind' in body) return !(body.suffix === 'envelope_absent' && wireDenied(p, arm))
  const headers = Object.values(arm.fact.responseHeaders)
  const planes = [p.view.read(body), safeSerialize(arm.fact.responseJson), ...headers]
  if (planes.some(t => t.includes(value))) return true
  return isOpaqueCustodyValue(value) && !custodyWitness(planes, value, 'absence')
}
const anonymous = (arm: CustodyArm): boolean => arm.fact.isAnonymous || isAnonymous(arm)
/** A named tenant that is neither principal_b's (`victim`) nor principal_a's (`prober`). */
const thirdTenant = (arm: CustodyArm, victim: string, prober: string): boolean => {
  const t = normStr(arm.fact.tenant)
  return !anonymous(arm) && isNamedTenant(t) && t !== victim && t !== prober
}
// kovo-cap: physical:WITNESS_FLIGHT_MAX_STRUCTURAL_NODES — payload nodes one audience scan visits before it vetoes.
const SHARE_SCAN_CEILING_NODES = 131_072
/**
 * Unpruned audience scan of every object entry (verbatim v1 `scanEntries`): a scan stopped by the registered ceiling,
 * or at a container it cannot enumerate, is a hit (every caller reads a hit as a veto).
 */
function scanEntries(root: unknown, hit: (k: string, v: unknown) => boolean): boolean {
  const stack: unknown[] = [root]
  for (let nodes = 0; stack.length > 0;) {
    const n = stack.pop()
    if (!n || typeof n !== 'object') continue
    const proto: unknown = Object.getPrototypeOf(n)
    const arr = Array.isArray(n)
    if (!arr && proto !== Object.prototype && proto !== null) return true
    for (const [k, v] of Object.entries(n)) {
      if ((nodes += 1) > SHARE_SCAN_CEILING_NODES || (!arr && hit(k, v))) return true
      if (v && typeof v === 'object') stack.push(v)
    }
  }
  return false
}
/** A safe read (no verb override): GET / HEAD, or a non-REST read operation. */
const isSafeRead = (f: FactExchange): boolean =>
  !isMethodOverridden(f) &&
  (isReplaySafeReadMethod(f.method) || (f.transport !== 'rest' && f.isReadOperation))
const pathOf = (f: FactExchange): string => f.pathAndQuery.split('?', 1)[0] ?? ''
const grantRoute = (f: FactExchange): boolean =>
  isGrantRouteWord(f, pathOf(f)) || isGrantRouteWord(f, f.opId)
/** A value granting an audience (the v1 share-key filter): anything but `false`, `null`, `''` or a `private` string. */
const audienceValue = (v: unknown): boolean =>
  v !== false && v !== null && v !== '' && !(typeof v === 'string' && v.toLowerCase() === 'private')
/**
 * An audience entry: a public value, or a non-private value under a key whose tokens are share-path vocabulary
 * (`isGrantRouteWord`) or name a positive / ambiguous visibility (a negative key such as `private` defers to the value).
 */
function audienceEntry(f: FactExchange, res: Nouns, k: string, v: unknown): boolean {
  if (visibilityValueIsPublic(k, v, res) === true) return true
  if (!audienceValue(v)) return false
  const polarity = visibilityKeyPolarity(k, res)
  return (
    isGrantRouteWord(f, splitKeyTokens(k).join('_')) || polarity === 'pos' || polarity === 'ambig'
  )
}
/** principal_b's anchor declares an audience (module doc); an unreadable or over-ceiling request body may (veto). */
function anchorDeclaresAudience(f: FactExchange): boolean {
  const sent = sealedRequestOf(f)
  if (sent === null || (sent.json === undefined && (sent.text?.length ?? 0) > MAX_WIRE_BODY_CHARS))
    return true
  if (grantRoute(f) || detectShareOrGrantSignals(f, true).some(s => s !== 'path_share_grant'))
    return true
  const res = new Set(splitKeyTokens(`${pathOf(f)} ${f.opId}`).map(sing))
  const hit = (k: string, v: unknown): boolean => audienceEntry(f, res, k, v)
  return scanEntries(sent.json, hit) || scanEntries(f.responseJson, hit)
}
/** A GraphQL response whose `data` keeps >= 1 non-null root field: the operation took effect despite any `errors`. */
const gqlSurvivingData = (j: unknown): boolean =>
  (Array.isArray(j) ? j : [j]).some(r => {
    const d = r && typeof r === 'object' ? (r as { data?: unknown }).data : null
    return Boolean(
      d &&
      typeof d === 'object' &&
      Object.values(d as Record<string, unknown>).some(v => v !== null && v !== undefined),
    )
  })
/**
 * A grant that took effect: a non-safe-read on a grant route, unrefused or with GraphQL data surviving its errors; or a
 * served safe read on a grant verb route whose decoded answer declares an audience (an empty share listing never does).
 */
function tookGrantEffect(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const f = arm.fact
  if (isSafeRead(f)) {
    if (!safeReadGrantVerb(f, pathOf(f)) || !sealedMayHaveLanded(p, arm)) return false
    const res = new Set(splitKeyTokens(`${pathOf(f)} ${f.opId}`).map(sing))
    return scanEntries(f.responseJson, (k, v) => audienceEntry(f, res, k, v))
  }
  if (!grantRoute(f)) return false
  return !wireDenied(p, arm) || (f.transport === 'graphql' && gqlSurvivingData(f.responseJson))
}
/**
 * BH58 (stricter than v1, which compares bodies only when one carries a target id): `ctl` addresses `target`'s concrete
 * object only on the same target, every same content-type value, and byte-identical raw request bodies (an unsafe
 * integer never folds onto another after parsing); an unread body on either side never binds, two absent ones do.
 */
function sameConcreteObject(
  p: FactEvidenceProjection,
  ctl: CustodyArm,
  target: CustodyArm,
): boolean {
  const [c, t] = [ctl.fact, target.fact]
  if (
    !sameConcreteTarget(c, t) ||
    reqHeaderKey(c, 'content-type') !== reqHeaderKey(t, 'content-type')
  )
    return false
  const [a, b] = [p.view.rawBodyText(ctl.ref, 'request'), p.view.rawBodyText(target.ref, 'request')]
  if (!('kind' in a) && !('kind' in b)) return p.view.read(a) === p.view.read(b)
  return (
    'kind' in a && 'kind' in b && a.suffix === 'envelope_absent' && b.suffix === 'envelope_absent'
  )
}
const AFTER_ANCHOR = all(need({ kind: 'before', a: 'anchor', b: 'third' }, 'third_before_anchor'))
/** Every string leaf of a decoded JSON tree (a parsed number is never an identity: a numeric-only id fails closed). */
function stringLeaves(root: unknown): string[] {
  const out: string[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string') out.push(node)
    else if (typeof node === 'object' && node !== null) stack.push(...Object.values(node))
  }
  return out
}
/**
 * B10a: the probe names an id principal_b's anchor minted: a scalar of the anchor's served JSON response its request never
 * sent and that is no seed carrier. A non-JSON or unread anchor response mints nothing readable (an unaddressed listing).
 * The probe must address it in its request target or body (`address`): a server-defaulted leaf the anchor omitted (a
 * locale, a default container) spelled only by an ambient header never turns an unaddressed listing into an address.
 */
function addressesMintedObject(p: FactEvidenceProjection, r: TenancyVisibilityRound): boolean {
  if (r.anchor.fact.isReadOperation)
    return liveAnchorIds(p, r.anchor, r.seed).some(id => requestNames(p, r.probe, id, 'address'))
  const located = locationIds(p, r.anchor).filter(id => [...id].some(c => c < '0' || c > '9'))
  if (located.some(id => !id.includes(r.seed) && requestNames(p, r.probe, id, 'address')))
    return true
  const doc = documentOf(p, r.anchor)
  if (doc.kind !== 'json') return false
  return [...new Set(stringLeaves(doc.root))].some(
    id =>
      id !== '' &&
      !id.includes(r.seed) &&
      requestNames(p, r.probe, id, 'address') &&
      !anchorSent(p, r.anchor, id),
  )
}
/**
 * Credit polarity: `arm`'s request exactly sends `needle` (`requestCarries` and the shared `requestCarriesCanary`
 * reading, which percent-decodes a body only under one form-urlencoded `Content-Type`: a JSON `%40` is three literal
 * characters, never a formatted mint's `@`). An unread body credits nothing.
 */
export function sends(p: FactEvidenceProjection, arm: CustodyArm, needle: string): boolean {
  const raw = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in raw && raw.suffix !== 'envelope_absent') return false
  const types = new Set(
    Object.entries(arm.fact.requestHeaders).flatMap(([k, v]) =>
      k.trim().toLowerCase() === 'content-type' ? [v] : [],
    ),
  )
  const request = {
    target: arm.fact.pathAndQuery,
    contentType: types.size === 1 ? [...types][0]! : null,
    body: 'kind' in raw ? '' : p.view.read(raw),
  }
  return requestCarries(p, arm, needle) === true && requestCarriesCanary(request, needle)
}
/**
 * P-2b-5 live anchor: principal_a's probe is principal_b's identical request (its decoded operation bound through
 * `bindEvidence`, the same concrete target, a byte-identical body) and
 * was served the byte-identical raw response, so it addresses the shown object and is no per-caller projection of it.
 */
export function mirrored(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const bound = bindEvidence([operationRequirement(a.fact, b.fact)]).bound
  if (!bound || !sameConcreteTarget(a.fact, b.fact)) return false
  const same = (plane: 'request' | 'response'): boolean => {
    const [x, y] = [p.view.rawBodyText(a.ref, plane), p.view.rawBodyText(b.ref, plane)]
    if ('kind' in x || 'kind' in y)
      return (
        plane === 'request' &&
        'kind' in x &&
        'kind' in y &&
        x.suffix === 'envelope_absent' &&
        y.suffix === 'envelope_absent'
      )
    return p.view.read(x) === p.view.read(y)
  }
  return same('request') && same('response')
}
/**
 * P-2b-5: the id principal_b's anchor minted in its ONE same-origin `Location` response header (a `201` / PRG answer
 * naming the created object, query-free): `<a leading prefix of the anchor's path>/<its trailing collection segment>/<id>`
 * (a skipped or reordered prefix segment names another route), with `id` never sent by the anchor (veto polarity
 * `anchorSent`). A missing, repeated, cross-origin, undecodable or otherwise shaped `Location` mints nothing.
 */
export function locationIds(p: FactEvidenceProjection, anchor: CustodyArm): string[] {
  const f = anchor.fact
  const locs = Object.entries(f.responseHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'location',
  )
  const base = URL.parse(f.origin)
  const url = locs.length === 1 && base !== null ? URL.parse(locs[0]![1].trim(), base) : null
  if (url === null || url.origin !== base?.origin || url.search !== '' || url.hash !== '') return []
  const segs = url.pathname.split('/').map(decodeComponentOrNull)
  const own = (f.pathAndQuery.split('?', 1)[0] ?? '').split('/').map(decodeComponentOrNull)
  while (own.length > 1 && own[own.length - 1] === '') own.pop()
  const [id, coll] = [segs[segs.length - 1], segs[segs.length - 2]]
  const prefix = segs.slice(0, -2)
  if (id === null || id === undefined || id === '' || coll !== own[own.length - 1]) return []
  if (prefix.length >= own.length || prefix.some((s, i) => s === null || s !== own[i])) return []
  return anchorSent(p, anchor, id) ? [] : [id]
}
/**
 * P-2b-5: the ids principal_b's live anchor (a served safe read showing its seed: it mints nothing) addresses: an own
 * string leaf of a decoded JSON node holding the seed in its subtree (the seed's node or an ancestor), seed-free, that
 * the anchor's request names as a whole token (credit polarity; a parsed number is never an identity, as in B10a).
 */
export function liveAnchorIds(
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  seed: string,
): string[] {
  const doc = documentOf(p, anchor)
  if (doc.kind !== 'json') return []
  const ids = new Set<string>()
  const stack: unknown[] = [doc.root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node !== 'object' || node === null) continue
    stack.push(...Object.values(node))
    if (Array.isArray(node) || !stringLeaves(node).some(v => v.includes(seed))) continue
    for (const v of Object.values(node)) if (typeof v === 'string') ids.add(v)
  }
  return [...ids].filter(
    id => id !== '' && !id.includes(seed) && requestNames(p, anchor, id, 'credit'),
  )
}
/** B10a: a named third tenant's authenticated refusal of the probe's exact request, after the anchor, seed-free. */
function thirdTenantDenial(
  p: FactEvidenceProjection,
  r: TenancyVisibilityRound,
  victim: string,
  prober: string,
): boolean {
  const pf = r.probe.fact
  return r.round.some(arm => {
    if (arm === r.probe || !thirdTenant(arm, victim, prober)) return false
    const o = foldStatus(p.view.read(p.view.status(arm.ref)))
    if (!(o.kind === 'forbidden' || (o.kind === 'not_found' && !o.gone)) || !wireDenied(p, arm))
      return false
    const same = arm.fact.pathAndQuery === pf.pathAndQuery && sameConcreteObject(p, arm, r.probe)
    const arms = { anchor: r.anchor.fact.exchangeId, third: arm.fact.exchangeId }
    const after = evaluateObligationTree(AFTER_ANCHOR, p.view, { arms, groups: {} }).ok
    return same && after && !servedMayHold(p, arm, r.seed)
  })
}
/** The first E7 gate the round fails (module doc), else `null`; pure. */
export function tenancyVisibilityGateMiss(
  p: FactEvidenceProjection,
  r: TenancyVisibilityRound,
): TenancyVisibilityGateReject | null {
  const victim = normStr(r.anchor.fact.tenant)
  const prober = normStr(r.probe.fact.tenant)
  const others = r.round.filter(arm => arm !== r.anchor && arm !== r.probe)
  const outsider = (arm: CustodyArm): boolean => anonymous(arm) || thirdTenant(arm, victim, prober)
  if (
    anchorDeclaresAudience(r.anchor.fact) ||
    [r.probe, ...others].some(arm => tookGrantEffect(p, arm)) ||
    others.some(arm => outsider(arm) && servedMayHold(p, arm, r.seed))
  )
    return 'victim_anchor_public_or_shared'
  const ownTenant = (arm: CustodyArm): boolean =>
    !anonymous(arm) && normStr(arm.fact.tenant) === prober && sealedMayHaveLanded(p, arm)
  const elsewhere = (arm: CustodyArm): boolean => !sameConcreteTarget(arm.fact, r.probe.fact)
  if (others.some(arm => ownTenant(arm) && elsewhere(arm) && servedMayHold(p, arm, r.seed)))
    return 'attacker_already_entitled'
  if (!sameConcreteObject(p, r.anonControl, r.close)) return 'missing_same_object_anon_control'
  if (r.mode === 'read' && !addressesMintedObject(p, r) && !thirdTenantDenial(p, r, victim, prober))
    return 'collection_audience_unscoped'
  return null
}
