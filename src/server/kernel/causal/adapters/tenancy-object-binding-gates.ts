/**
 * P2-2C P-2b-3: the object-binding gates of the `tenancy_canary` causal effect's `read` mode (`layer: kernel` k2; pure,
 * sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). Every gate only vetoes, so wiring it never opens a confirm.
 *  - `probe_target_object_mismatch`: the probe is no safe read (a `POST` derivation such as a clone, or a method
 *    override), names no id principal_b's anchor minted as a scalar of its served JSON root, or serves the seed in a
 *    node that does not hold that id (a related / parent object, a derived copy, a bearer key resolving to another id).
 *  - `canary_only_in_error_envelope`: the probe's response is no decoded JSON document, or no object node of it holds the
 *    seed as a direct string leaf (an export / mislabeled body is no addressed object read).
 *  - `victim_object_binding_missing` (created-ID custody): an exchange the host does not place surely after the anchor
 *    spells the id (it pre-existed the anchor, so the anchor never minted it), or a non-owner was served it (P-2b-6: a
 *    non-owner's inert refusal naming it, `./tenancy-window-grant.ts`, served nothing).
 *  - `intervening_share_or_grant` (handle flow): a value principal_b's other exchanges were served is named by a served
 *    non-owner request (an owner-issued share ref / capability redeemed), a served non-owner query value names a token of
 *    a leaf or a key principal_b was served (P-2b-4), or a value only a non-owner was served is named by principal_b's
 *    request (principal_b addressed that principal: it may have granted it). The round includes prior-run hops.
 * Veto polarity throughout: spelling is case-folded and percent-decoded, and an unread or undecodable plane may spell it.
 * A `write` never reaches these gates: its object custody is the effect's structural co-location (`createdObject`).
 * P-2b-4 `delete` binds through `tenancyDeleteBinding` (its live anchor is a read, so it mints no id to bind to: the
 * owner's recorded seed-planting create before it must mint the id, `deleteCreate`).
 * P-2b-5: a `read` live anchor binds the ids its own request names (`liveAnchorIds`; its probe mirrors it, so a seed
 * node may nest below the id's node); a planted anchor also mints its canonical `Location` id (`locationIds`).
 */
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { sealedMayHaveLanded } from '../../fact-graph/predicates.ts'
import type { FactExchange } from '../../fact-graph/types.ts'
import type { CodecPath } from '../entity-binding.ts'
import { isMethodOverridden } from '../../support/tenancy-visibility-helpers.ts'
import { normStr } from '../../support/tenant-identity.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import {
  documentOf,
  isAnonymous,
  requestCarries,
  served,
  wireDenied,
} from '../effects/read-disclosure-effect.ts'
import { anchorSent, liveAnchorIds, locationIds } from './tenancy-visibility-gates.ts'
import { inertRefusal } from './tenancy-window-grant.ts'

export type TenancyObjectBindingReject =
  | 'probe_target_object_mismatch'
  | 'canary_only_in_error_envelope'
  | 'victim_object_binding_missing'
  | 'intervening_share_or_grant'
/** One judged `read` round (the effect's arms; `round`: every cited and host-declared window arm). */
interface TenancyObjectBindingRound {
  readonly seed: string
  readonly anchor: CustodyArm
  readonly probe: CustodyArm
  readonly round: readonly CustodyArm[]
}
type JsonNode = Record<string, unknown>

/** Every plain (non-array) JSON object node of a decoded tree, the root first when it is one. */
export function objectNodes(root: unknown): JsonNode[] {
  const out: JsonNode[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node !== 'object' || node === null) continue
    if (!Array.isArray(node)) out.push(node as JsonNode)
    stack.push(...Object.values(node))
  }
  return out
}
export const ownStrings = (node: JsonNode): string[] =>
  Object.values(node).filter((v): v is string => typeof v === 'string')
/** `id` as a canonical decimal safe integer (`7`, never `07` / `7.0` / `1e3`), else `null`. */
function safeIntegerOf(id: string): number | null {
  const n = Number(id)
  return Number.isSafeInteger(n) && `${n}` === id ? n : null
}
/**
 * The sorted own keys of `node` whose scalar is exactly `id`: the string itself, or the canonical safe integer `id`
 * spells (a parsed number is never stringified, so an unsafe wire numeral never folds onto it), as one key.
 */
export const keysHolding = (node: JsonNode, id: string): string =>
  JSON.stringify(holdingKeys(node, id))
/** The sorted own keys of `node` whose scalar is exactly `id` (see `keysHolding`). */
function holdingKeys(node: JsonNode, id: string): string[] {
  const n = safeIntegerOf(id)
  return Object.keys(node)
    .filter(k => node[k] === id || (n !== null && node[k] === n))
    .sort()
}
export const NO_KEYS = '[]'

/** Every string leaf of a decoded JSON tree. */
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
/** A safe read (no verb override): GET / HEAD, or a non-REST read operation. */
const isSafeRead = (f: FactExchange): boolean =>
  !isMethodOverridden(f) &&
  (isReplaySafeReadMethod(f.method) || (f.transport !== 'rest' && f.isReadOperation))
const isAlnum = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
/** `id` occurs in `text` as a whole token (no ASCII letter or digit directly on either side). */
function tokenIn(text: string, id: string): boolean {
  for (let i = text.indexOf(id); i >= 0; i = text.indexOf(id, i + 1))
    if (!isAlnum(text[i - 1]) && !isAlnum(text[i + id.length])) return true
  return false
}
/** `text` names `id` as a case-exact whole token, raw or percent-decoded (an undecodable text names nothing). */
function namesExact(text: string, id: string): boolean {
  if (tokenIn(text, id)) return true
  const decoded = text.includes('%') ? decodeComponentOrNull(text) : null
  return decoded !== null && tokenIn(decoded, id)
}
/** Credit polarity: the probe's request target names `id` as a whole token (raw or percent-decoded). */
const targetNames = (arm: CustodyArm, id: string): boolean => namesExact(arm.fact.pathAndQuery, id)
/** Veto polarity: `text` may spell `needle` (lower-cased) as a substring, raw or percent-decoded. */
function spells(text: string, needle: string): boolean {
  if (text.toLowerCase().includes(needle)) return true
  if (!text.includes('%')) return false
  const decoded = decodeComponentOrNull(text)
  return decoded === null || decoded.toLowerCase().includes(needle)
}
/** Veto polarity: `text` may name `needle` (lower-cased) as a whole token, raw or percent-decoded. */
function namesToken(text: string, needle: string): boolean {
  if (tokenIn(text.toLowerCase(), needle)) return true
  if (!text.includes('%')) return false
  const decoded = decodeComponentOrNull(text)
  return decoded === null || tokenIn(decoded.toLowerCase(), needle)
}
/** Veto polarity: `arm`'s response (body, decoded record or a header) may spell `id`; an unread body may. */
function responseMaySpell(p: FactEvidenceProjection, arm: CustodyArm, id: string): boolean {
  const needle = id.toLowerCase()
  const body = p.view.rawBodyText(arm.ref, 'response')
  if ('kind' in body && !(body.suffix === 'envelope_absent' && wireDenied(p, arm))) return true
  const doc = documentOf(p, arm)
  const planes = [
    ...('kind' in body ? [] : [p.view.read(body)]),
    ...(doc.kind === 'json' ? [JSON.stringify(doc.root)] : []),
    ...Object.values(arm.fact.responseHeaders),
  ]
  return planes.some(t => spells(t, needle))
}
/**
 * Which request planes `requestMayName` reads: `every_plane` (target, header values, body) or `target_and_body`, the
 * planes the B10a visibility gate reads as addressing an object (an ambient header value selects none).
 */
type RequestPlanes = 'every_plane' | 'target_and_body'
/** Veto polarity: `arm`'s request (target, a header value or the body) may name `value`; an unread body may. */
function requestMayName(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  value: string,
  match: (text: string, needle: string) => boolean,
  read: RequestPlanes,
): boolean {
  const needle = value.toLowerCase()
  const body = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in body && body.suffix !== 'envelope_absent') return true
  const headers = read === 'every_plane' ? Object.values(arm.fact.requestHeaders) : []
  const planes = [arm.fact.pathAndQuery, ...headers, ...('kind' in body ? [] : [p.view.read(body)])]
  return planes.some(t => match(t, needle))
}
/** The string leaves of `arm`'s decoded JSON response (an unread or non-JSON body has none to issue). */
const servedLeaves = (p: FactEvidenceProjection, arm: CustodyArm): string[] => {
  const doc = documentOf(p, arm)
  return doc.kind === 'json' ? stringLeaves(doc.root) : []
}
/** The object keys of `arm`'s decoded JSON response (a map keyed by a handle issues it as a key). */
const servedKeys = (p: FactEvidenceProjection, arm: CustodyArm): string[] => {
  const doc = documentOf(p, arm)
  return doc.kind === 'json' ? objectNodes(doc.root).flatMap(n => Object.keys(n)) : []
}
/** The decoded query values of a request target (`null`: an undecodable value, which may carry any handle). */
function queryValues(pathAndQuery: string): string[] | null {
  const q = pathAndQuery.indexOf('?')
  if (q < 0) return []
  const out: string[] = []
  for (const pair of pathAndQuery.slice(q + 1).split('&')) {
    const raw = pair.slice(pair.indexOf('=') + 1)
    const v = decodeComponentOrNull(raw.split('+').join(' '))
    if (v === null) return null
    if (v !== '') out.push(v)
  }
  return out
}
/**
 * The ids principal_b's anchor minted: own scalars of its served JSON root (the created object; a nested node is a
 * related record) that its request never sent and that carry no seed.
 */
function mintedIds(p: FactEvidenceProjection, r: TenancyObjectBindingRound): string[] {
  if (r.anchor.fact.isReadOperation) return liveAnchorIds(p, r.anchor, r.seed)
  const located = locationIds(p, r.anchor).filter(id => !id.includes(r.seed))
  const doc = documentOf(p, r.anchor)
  if (doc.kind !== 'json' || typeof doc.root !== 'object' || doc.root === null) return located
  if (Array.isArray(doc.root)) return located
  const scalars = Object.values(doc.root as JsonNode).flatMap(v =>
    typeof v === 'string' ? [v] : typeof v === 'number' && Number.isSafeInteger(v) ? [`${v}`] : [],
  )
  const rooted = [...new Set(scalars)].filter(
    id => id !== '' && !id.includes(r.seed) && !anchorSent(p, r.anchor, id),
  )
  return [...new Set([...rooted, ...located])]
}
/** Path of a request target (query dropped, trailing `/` dropped). */
const pathOf = (pathAndQuery: string): string => {
  const path = pathAndQuery.split('?', 1)[0] ?? ''
  return path.length > 1 && path.endsWith('/') ? path.slice(0, -1) : path
}
/**
 * B10a listing shape: the probe reads the anchor's own collection path with no query (a filter / search selector the
 * prober chose may match the seed by guessing or reassembling it). Its audience witness is the P-2b-2 gate's.
 */
const unfilteredCollectionRead = (r: TenancyObjectBindingRound): boolean =>
  !r.probe.fact.pathAndQuery.includes('?') &&
  pathOf(r.probe.fact.pathAndQuery) === pathOf(r.anchor.fact.pathAndQuery)
/**
 * Veto polarity: an unaddressed listing's request target or body may name a seed-free value a planted anchor minted or
 * served. The B10a visibility gate credits such a mention as addressing the minted object and then demands no named
 * third-tenant denial, so a listing carrying one (an inert GraphQL comment, an unused variable or body field naming an
 * id the seed node does not even hold) would have no audience witness at all. Header values are left to B10a: it never
 * reads them as addressing (c60-5029b44728 item 5), so a header mention keeps B10a's third-tenant demand. A live anchor
 * (a read) is out of scope here: its probe mirrors the anchor's own request, which names its ids by construction.
 */
function listingMentionsAnchor(p: FactEvidenceProjection, r: TenancyObjectBindingRound): boolean {
  if (r.anchor.fact.isReadOperation) return false
  return [...locationIds(p, r.anchor), ...servedLeaves(p, r.anchor)].some(
    // Case-folded OR case-exact: a fold may shift a token boundary (U+212A folds to an ASCII `k`, U+0130 to an `i` and a
    // combining dot), and B10a credits the case-exact reading, so the veto must cover it.
    v =>
      v !== '' &&
      !v.includes(r.seed) &&
      requestMayName(
        p,
        r.probe,
        v,
        (t, needle) => namesToken(t, needle) || namesExact(t, v),
        'target_and_body',
      ),
  )
}
/** Created-ID custody of `id` (module doc): every sighting is principal_b's own or surely after the anchor. */
function idCustodyBroken(
  p: FactEvidenceProjection,
  r: TenancyObjectBindingRound,
  id: string,
  owned: (arm: CustodyArm) => boolean,
): boolean {
  return r.round.some(arm => {
    if (arm === r.anchor) return false
    const preexisting =
      p.view.order(r.anchor.ref, arm.ref) !== 'before' &&
      (responseMaySpell(p, arm, id) || requestMayName(p, arm, id, spells, 'every_plane'))
    // P-2b-6: a non-owner's inert refusal (`inertRefusal`) naming the id served it nothing and handed nothing on.
    const sighted = responseMaySpell(p, arm, id) && !inertRefusal(p, arm, r)
    return preexisting || (arm !== r.probe && !owned(arm) && sighted)
  })
}
/** Handle flow (module doc) between principal_b's exchanges and any other principal's, outside the anchor -> probe. */
function handleFlows(
  p: FactEvidenceProjection,
  r: TenancyObjectBindingRound,
  ids: readonly string[],
  owned: (arm: CustodyArm) => boolean,
): boolean {
  const folded = ids.map(id => id.toLowerCase())
  const handle = (v: string): boolean =>
    v !== '' && !v.includes(r.seed) && !folded.includes(v.toLowerCase())
  const named = (arms: readonly CustodyArm[], v: string): boolean =>
    arms.some(arm => requestMayName(p, arm, v, namesToken, 'every_plane'))
  const servedOutsiders = r.round.filter(arm => !owned(arm) && sealedMayHaveLanded(p, arm))
  const issued = r.round
    .filter(arm => arm !== r.anchor && owned(arm))
    .flatMap(arm => servedLeaves(p, arm))
    .filter(handle)
  if (issued.some(v => named(servedOutsiders, v))) return true
  // P-2b-4: a selector a served outsider sent in its query that principal_b was served as a token of a leaf or as a key
  // (`/s/doc.<code>.view`, `{"<code>": {...}}`): the outsider redeemed an owner-held handle. An undecodable query may.
  const ownerServed = r.round
    .filter(arm => arm !== r.anchor && owned(arm))
    .flatMap(arm => [...servedLeaves(p, arm), ...servedKeys(p, arm)])
  const redeemed = (q: string): boolean =>
    handle(q) && ownerServed.some(v => namesToken(v, q.toLowerCase()))
  for (const arm of servedOutsiders) {
    const sent = queryValues(arm.fact.pathAndQuery)
    if (sent === null ? ownerServed.length > 0 : sent.some(redeemed)) return true
  }
  const foreign = servedOutsiders
    .filter(arm => arm !== r.probe)
    .flatMap(arm => servedLeaves(p, arm))
    .filter(handle)
  const ownerArms = r.round.filter(owned)
  return foreign.some(v => named(ownerArms, v))
}
/** The first object-binding gate a `read` round fails (module doc), else `null`; pure. */
export function tenancyObjectBindingMiss(
  p: FactEvidenceProjection,
  r: TenancyObjectBindingRound,
): TenancyObjectBindingReject | null {
  if (!isSafeRead(r.probe.fact)) return 'probe_target_object_mismatch'
  const doc = documentOf(p, r.probe)
  if (doc.kind !== 'json') return 'canary_only_in_error_envelope'
  const showing = objectNodes(doc.root).filter(n => ownStrings(n).some(v => v.includes(r.seed)))
  if (showing.length === 0) return 'canary_only_in_error_envelope'
  const minted = mintedIds(p, r)
  // Only the request target addresses an object. A whole-token mention in a GraphQL / RPC body (an unused or undeclared
  // variable, a comment, an unrelated argument) is no proof the operation selects it: such a read stays a listing.
  const named = minted.filter(id => targetNames(r.probe, id))
  const holds = (id: string) => (n: JsonNode) => keysHolding(n, id) !== NO_KEYS
  // An addressed read binds every seed node to every named id; an unaddressed listing, each to some minted id.
  const ids = named.length > 0 ? named : minted.filter(id => showing.some(holds(id)))
  if (named.length === 0 && (!unfilteredCollectionRead(r) || listingMentionsAnchor(p, r)))
    return 'probe_target_object_mismatch'
  // P-2b-5: a live anchor's probe is its identical request served identical bytes (the effect's `mirrored`), so it
  // reads the very object the anchor addressed; its seed node may nest below the node holding the id.
  const bound = r.anchor.fact.isReadOperation
    ? ids.length > 0
    : named.length > 0
      ? named.every(id => showing.every(holds(id)))
      : showing.every(n => minted.some(id => holds(id)(n)))
  if (!bound || ids.length === 0) return 'probe_target_object_mismatch'
  const owner = normStr(r.anchor.fact.actorPersona)
  const owned = (arm: CustodyArm): boolean =>
    !arm.fact.isAnonymous && !isAnonymous(arm) && normStr(arm.fact.actorPersona) === owner
  if (ids.some(id => idCustodyBroken(p, r, id, owned))) return 'victim_object_binding_missing'
  return handleFlows(p, r, ids, owned) ? 'intervening_share_or_grant' : null
}
/** The non-empty percent-decoded path segments of a request target (an undecodable segment is dropped: never an id). */
const segmentIds = (pathAndQuery: string): string[] =>
  pathOf(pathAndQuery)
    .split('/')
    .flatMap(s => {
      const d = decodeComponentOrNull(s)
      return d === null || d === '' ? [] : [d]
    })
/** The codec path of `target` inside `root` (the first DFS hit), else `null`. */
function pathTo(root: unknown, target: JsonNode): CodecPath | null {
  const stack: { readonly node: unknown; readonly path: CodecPath }[] = [{ node: root, path: [] }]
  while (stack.length > 0) {
    const { node, path } = stack.pop()!
    if (node === target) return path
    if (Array.isArray(node))
      node.forEach((v, index) => stack.push({ node: v, path: [...path, { kind: 'index', index }] }))
    else if (typeof node === 'object' && node !== null)
      for (const [key, v] of Object.entries(node))
        stack.push({ node: v, path: [...path, { kind: 'key', key }] })
  }
  return null
}
/**
 * Created-ID custody of a `delete` (read / write parity: the live anchor is a read, so it mints nothing): principal_b's
 * served write surely before the anchor planted the seed and minted `id` at its decoded JSON object root under `keys`
 * (the seed node's key set), never naming it on its request, and every other sighting of `id` is principal_b's own or
 * surely after that create (`idCustodyBroken`). A seed node holding the address only as a reference (a container or
 * team id no recorded owner create minted) has no such create.
 */
function deleteCreate(
  p: FactEvidenceProjection,
  r: TenancyObjectBindingRound,
  id: string,
  keys: string,
  owned: (arm: CustodyArm) => boolean,
): boolean {
  const minted = (arm: CustodyArm): boolean => {
    if (arm === r.anchor || !owned(arm) || arm.fact.isReadOperation || !served(p, arm)) return false
    if (p.view.order(arm.ref, r.anchor.ref) !== 'before') return false
    if (requestCarries(p, arm, r.seed) !== true || anchorSent(p, arm, id)) return false
    const doc = documentOf(p, arm)
    if (doc.kind !== 'json' || typeof doc.root !== 'object' || doc.root === null) return false
    if (Array.isArray(doc.root) || keysHolding(doc.root as JsonNode, id) !== keys) return false
    return !idCustodyBroken(p, { ...r, anchor: arm }, id, owned)
  }
  return r.round.some(minted)
}
/** A `delete` round's object binding: the codec path of the addressed id in the anchor, or the first gate it fails. */
export type TenancyDeleteBinding =
  | { readonly kind: 'bound'; readonly entityPath: CodecPath }
  | { readonly kind: 'unbound'; readonly reason: TenancyObjectBindingReject }
/**
 * P-2b-4 `delete` object custody (veto-only): principal_b's live anchor read is a decoded JSON document serving the
 * seed in exactly ONE object node; that node holds, as a direct scalar, the probe's deepest path segment that the
 * anchor's own path names too and that is the anchor's own address, its deepest path segment the node holds (the delete
 * addresses the shown object; an ancestor segment, or a probe deleting that ancestor, is never bound); every
 * decoded JSON node of the round holding that id holds it under that node's exact key set (a create that minted it
 * under one key beside an anchor node holding it under another names a different record); and no owner <-> outsider
 * handle flow (`handleFlows`) touches the round; and principal_b's recorded create minted that id under that key set
 * (`deleteCreate`: a seed node holding it only as a reference binds nothing). `bound` carries the codec path of that id
 * (the deleted entity handle
 * the grant window exempts as the probed object's own address, exactly as it exempts a read probe's leaf segment).
 */
export function tenancyDeleteBinding(
  p: FactEvidenceProjection,
  r: TenancyObjectBindingRound,
): TenancyDeleteBinding {
  const unbound = (reason: TenancyObjectBindingReject): TenancyDeleteBinding => ({
    kind: 'unbound',
    reason,
  })
  const doc = documentOf(p, r.anchor)
  if (doc.kind !== 'json') return unbound('victim_object_binding_missing')
  const showing = objectNodes(doc.root).filter(n => ownStrings(n).some(v => v.includes(r.seed)))
  if (showing.length !== 1) return unbound('victim_object_binding_missing')
  const node = showing[0]!
  // The deleted object's own address: the probe's deepest path segment the anchor path names too. An ancestor id the
  // seed node also holds (`/orgs/7/docs/42` serving `{ id: '42', orgId: '7' }`) is never bound: the grant window
  // exempts the bound id as a probed object id, and those are leaf target ids, never ancestor segments.
  // It must also be the anchor's own address (its deepest path segment the seed node holds): a probe deleting that
  // ancestor (`/orgs/7`) or a sibling under a collection segment the node holds as a scalar binds nothing.
  const anchorSegments = segmentIds(r.anchor.fact.pathAndQuery)
  const anchorIds = new Set(anchorSegments)
  const id = segmentIds(r.probe.fact.pathAndQuery).findLast(s => anchorIds.has(s))
  const own = anchorSegments.findLast(s => keysHolding(node, s) !== NO_KEYS)
  const nodePath = pathTo(doc.root, node)
  if (id === undefined || id !== own || nodePath === null)
    return unbound('probe_target_object_mismatch')
  const rekeyed = r.round.some(arm => {
    const d = documentOf(p, arm)
    if (d.kind !== 'json') return false
    return objectNodes(d.root).some(
      n => ![NO_KEYS, keysHolding(node, id)].includes(keysHolding(n, id)),
    )
  })
  if (rekeyed) return unbound('victim_object_binding_missing')
  const owner = normStr(r.anchor.fact.actorPersona)
  const owned = (arm: CustodyArm): boolean =>
    !arm.fact.isAnonymous && !isAnonymous(arm) && normStr(arm.fact.actorPersona) === owner
  if (!deleteCreate(p, r, id, keysHolding(node, id), owned))
    return unbound('victim_object_binding_missing')
  if (handleFlows(p, r, [id], owned)) return unbound('intervening_share_or_grant')
  const [key] = holdingKeys(node, id)
  return key === undefined
    ? unbound('probe_target_object_mismatch')
    : { kind: 'bound', entityPath: [...nodePath, { kind: 'key', key }] }
}
