/**
 * Cross-tenant read sanitized-subset veto (pure kernel, fail-closed toward the unchanged verdict).
 *
 * A seeded `cross_tenant_read` does not confirm when the server visibly enforced a per-caller field projection on the
 * very object the probe read: a principal_b-persona readback that sent the same request (method, origin, path, a query that
 * may name the same address under any reading of a repeated key, body, non-credential headers) returned that object with a superset of the probe's top-level keys, at least one
 * redacted key holds a substantive owner value (non-empty string, finite number, or a container with such a leaf;
 * booleans / nulls / empty values never count) that the probe's view removed outright or blanked to exactly `""` /
 * `null`, the canary sits only in keys both views retained (never in a redacted key), the retained
 * projection carries at least two further substantive keys (a bare reference such as an id plus the planted key is no
 * evidence of a designed shared view), and every principal_b-persona view of that request agrees. Structural only: no field-name or route vocabulary.
 * Collection reads: when the matched object is an element of an array in a plain REST `GET` (empty query and body), a
 * principal_b-persona plain `GET <probe path>/<matched id>` on the same origin and request plane also counts as a view.
 * Error members: records are located and credited in the error-stripped data view, but redaction is judged on the same
 * record as served (see `RecordView`), so an `errors` field only the owner is shown is a redacted field like any other.
 * Derived objects (a clone / generate response that is not the principal_b object): the owner view is principal_b's own
 * setup request body, compared recursively; see `derivedSanitizedView`.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { servedBesideRefusal } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { mayShareAddress } from './resource-identity.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-types.ts'
import { innermostCanaryObjectId, responseLeaf } from './canary-object-custody.ts'
import { subtreeContainsCanary } from './tenancy-context-helpers.ts'
import { hasEmptyQuery, hasRangeHdr } from './tenancy-secondary-fk-primitives.ts'
import { hasEmptyReqBody } from './tenancy-secondary-fk-settlement.ts'
import { stripErrorSubtrees } from './tenancy-response-leaf-primitives.ts'
import { findObjectById, ID_KEY_RE } from './tenancy-record-id-keys.ts'
import { buildOracleFactGraph } from './share-grant-visibility.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
import { oracleFactId, stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import { isStaleGenerationEvidence } from './tenancy-window-soundness.ts'
import { foldStatus, outcomeHttpStatus } from './typed-outcome.ts'

type Rec = Record<string, unknown>
const factOf = (ex: TenancyCanaryExchange): FactExchange =>
  buildOracleFactGraph([ex]).exchangesById.get(oracleFactId(ex))!
const SANITIZED_EPOCH = Object.freeze({ id: 'c60-sanitized-subset' })
/** A request wire body as the sealed view shows it whole: decoded raw-wire JSON, exact non-JSON wire text, or no body. */
type RequestPayload =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'text'; readonly text: string }
/**
 * The request wire body of `f`, read only through a sealed `EvidenceView`. Null (unseen, so no veto) when the seal
 * refuses the exchange or the body is pre-parsed-only (lossy). Attested wire text always decodes when it parses: a walk
 * past its ceiling still decoded whole, and a repeated JSON key folds last-wins (R3-05: this veto only rejects, so an
 * ambiguous body never drops a veto the folded reading fires). Malformed or truncated text compares as exact text.
 */
function requestPayload(f: FactExchange, canary: string): RequestPayload | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: SANITIZED_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [f],
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = view.ref(f.exchangeId)
  if ('kind' in ref) return null
  const text = view.rawBodyText(ref, 'request')
  if ('kind' in text) return text.suffix === 'envelope_absent' ? { kind: 'none' } : null
  const walk = view.walkPayload(ref, 'request', canary)
  const raw = view.read(text)
  const parsed =
    walk.kind !== 'unwalked' ||
    walk.fact.suffix === 'walk_ceiling' ||
    walk.fact.suffix === 'json_duplicate_key'
  const wire = parsed ? parseWireJsonText(raw) : null
  switch (wire?.kind) {
    case 'unique':
      return { kind: 'json', value: wire.value }
    case 'duplicate_key':
      return { kind: 'json', value: wire.lastWins }
    default:
      return { kind: 'text', text: raw }
  }
}
/** Canonical comparison key of a request wire body (null stays unseen: it never equals any other request). */
const payloadKey = (p: RequestPayload | null): string | null =>
  p === null
    ? null
    : p.kind === 'json'
      ? `json:${stableJson(p.value)}`
      : p.kind === 'text'
        ? `text:${p.text}`
        : 'none'
/**
 * Same request: exact body, a target that MAY name the same address under any server reading of a repeated query key
 * (`mayShareAddress`, veto polarity: the lossless fact target keeps a repeat raw, R3-05 review of QA d4b5d17c7), plus
 * the bound decoded operation, request plane and origin.
 */
const sameRequest = (a: FactExchange, ak: string | null, b: FactExchange, bk: string | null) =>
  ak !== null &&
  ak === bk &&
  a.method === b.method &&
  mayShareAddress(a.pathAndQuery, b.pathAndQuery) &&
  bindEvidence([
    operationRequirement(a, b),
    { dimension: 'requestPlane', claim: a, citation: b },
    { dimension: 'origin', claim: a.origin, citation: b.origin },
  ]).bound
/** Plain REST `GET` with no query, body or range: the only shape whose item path is derivable from its collection path. */
const plainGet = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  f.method === 'GET' &&
  f.transport === 'rest' &&
  hasEmptyQuery(ex, f) &&
  hasEmptyReqBody(f) &&
  !hasRangeHdr(ex, f)
/** The matched object itself is an array element (identity, same depth bound as `findObjectById`). */
function isArrayElement(node: unknown, target: object, d = 0): boolean {
  if (d > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node) && node.includes(target)) return true
  return Object.values(node).some(v => isArrayElement(v, target, d + 1))
}
/** `<probe path>/<id>` when the probe is a plain collection read of the matched object, else null. */
function itemPathOf(
  ex: TenancyCanaryExchange,
  pf: FactExchange,
  data: unknown,
  obj: Rec,
  id: string,
): string | null {
  if (
    !plainGet(ex, pf) ||
    !isArrayElement(data, obj) ||
    !/^[^/?#\\]+$/.test(id) ||
    /^\.+$/.test(id)
  )
    return null
  return `${(pf.pathAndQuery.split(/[?#]/)[0] ?? '').replace(/\/+$/, '')}/${id}`
}
/** A victim-persona plain `GET` of exactly the item path, bound to the probe's origin and request plane. */
const itemReadOf = (
  ex: TenancyCanaryExchange,
  f: FactExchange,
  pf: FactExchange,
  path: string | null,
): boolean =>
  path !== null &&
  mayShareAddress(f.pathAndQuery, path) &&
  plainGet(ex, f) &&
  bindEvidence([
    { dimension: 'requestPlane', claim: pf, citation: f },
    { dimension: 'origin', claim: pf.origin, citation: f.origin },
  ]).bound
/** Too deep counts as non-substantive, so a deep stripped value never vetoes (unchanged verdict). */
function substantive(v: unknown, d = 0): boolean {
  if (typeof v === 'string') return v.trim().length > 0
  if (typeof v === 'number') return Number.isFinite(v)
  if (d > 8 || !v || typeof v !== 'object') return false
  return Object.values(v).some(x => substantive(x, d + 1))
}
const isNode = (v: unknown): v is Rec => !!v && typeof v === 'object'
/**
 * One record of a response, twice: `data` in the error-stripped view (what may locate a record or credit the projection)
 * and `served` as the wire carried it (what may have been redacted). Error members leave `data` only, never `served`.
 */
interface RecordView {
  readonly data: Rec
  readonly served: Rec
}
/** The node of `served` at the position `rec` holds (by identity) in `data`, its error-stripped copy; null when absent. */
function servedAt(served: unknown, data: unknown, rec: Rec, d = 0): Rec | null {
  if (d > 9 || !isNode(served) || !isNode(data)) return null
  if (data === rec) return served
  for (const [k, v] of Object.entries(data)) {
    const hit = servedAt(served[k], v, rec, d + 1)
    if (hit) return hit
  }
  return null
}
/** The record `id` names in the data view of `leaf`, paired with its served form. */
function recordView(leaf: unknown, id: string): RecordView | null {
  const root = stripErrorSubtrees(leaf)
  const data = findObjectById(root, id)
  const served = data && servedAt(leaf, root, data)
  return data && served ? { data, served } : null
}
/** Owner key the probe's view redacted: removed outright, or blanked to exactly `""` / `null` over a substantive owner value. */
const isRedacted = (owner: Rec, probe: Rec, k: string): boolean =>
  !Object.hasOwn(probe, k) || ((probe[k] === '' || probe[k] === null) && substantive(owner[k]))
function isSanitizedSubset(ownerView: RecordView, probeView: RecordView, canary: string): boolean {
  const owner = ownerView.data,
    probe = probeView.data,
    served = ownerView.served
  const pk = Object.keys(probe)
  if (!pk.every(k => Object.hasOwn(owner, k))) return false
  const stripped = Object.keys(served).filter(k => isRedacted(served, probeView.served, k))
  // A value substantive only through its error members counts unless it names the canary (that is no retained-key canary).
  const redactedValue = (k: string): boolean =>
    substantive(owner[k]) || (substantive(served[k]) && !subtreeContainsCanary(served[k], canary))
  const carriers = pk.filter(k => subtreeContainsCanary(probe[k], canary))
  const projected = pk.filter(k => !carriers.includes(k) && substantive(probe[k]))
  return (
    carriers.length > 0 &&
    projected.length >= 2 &&
    carriers.every(k => subtreeContainsCanary(owner[k], canary)) &&
    stripped.some(redactedValue) &&
    !stripped.some(k => subtreeContainsCanary(owner[k], canary))
  )
}
/** Veto polarity: an owner read served its record, also when an error member beside the data makes it read non-substantive. */
const servedOwnerRead = (f: FactExchange): boolean =>
  (f.isSubstantive && !f.hasTypedDenialError) || servedBesideRefusal(f)
/** Exchange id of the victim-persona readback that witnessed the sanitized projection, or null. */
function sanitizedOwnerView(input: TenancyCanaryInput): string | null {
  const anchor = input.victimSetupExchange,
    canary = input.victimCanary
  if (!anchor || isAnonExchange(anchor)) return null
  const pf = factOf(input.probeExchange)
  const probeLeaf = responseLeaf(pf)
  const id = innermostCanaryObjectId(stripErrorSubtrees(probeLeaf), canary)
  const probeObj = id === null ? null : recordView(probeLeaf, id)
  if (id === null || !probeObj || !subtreeContainsCanary(probeObj.data, canary)) return null
  const itemPath = itemPathOf(input.probeExchange, pf, probeLeaf, probeObj.served, id)
  const persona = normStr(anchor.actorPersona),
    tenant = normStr(anchor.actorTenant)
  const owned = [anchor, ...(input.transcript ?? []), ...(input.controlExchanges ?? [])]
    .filter(
      ex =>
        !isAnonExchange(ex) &&
        normStr(ex.actorPersona) === persona &&
        normStr(ex.actorTenant) === tenant &&
        !isStaleGenerationEvidence(ex),
    )
    .map(ex => [ex, factOf(ex)] as const)
    .filter(([, f]) => f.isReadOperation)
    .map(([ex, f]) => [ex, f, payloadKey(requestPayload(f, canary))] as const)
  const agreeing = (group: typeof owned): boolean =>
    group.every(([, f]) => {
      const o = servedOwnerRead(f) ? recordView(responseLeaf(f), id) : null
      return o !== null && isSanitizedSubset(o, probeObj, canary)
    })
  // Each group is judged on its own: an item readback never overrides an agreeing same-request group, while a
  // disagreeing exact same-request view still blocks the item group. R3-05: when `same` or `items` spans distinct
  // concrete targets via `mayShareAddress`, judge exact-target views first and otherwise per concrete target so a
  // disagreeing non-exact read (e.g. trailing `?` or another reading of a repeated key) never poisons an agreeing view.
  const pk = payloadKey(requestPayload(pf, canary))
  const same = owned.filter(([, f, k]) => sameRequest(f, k, pf, pk))
  const items = owned.filter(
    ([ex, f, k]) => !sameRequest(f, k, pf, pk) && itemReadOf(ex, f, pf, itemPath),
  )
  const exactSame = owned.filter(
    ([, f, k]) => f.pathAndQuery === pf.pathAndQuery && sameRequest(f, k, pf, pk),
  )
  if (exactSame.length > 0) return agreeing(exactSame) ? exactSame[0]![0].exchangeId : null
  const byTarget = new Map<string, typeof same>()
  for (const row of same) {
    const k = row[1].pathAndQuery
    byTarget.set(k, [...(byTarget.get(k) ?? []), row])
  }
  for (const group of byTarget.values()) if (agreeing(group)) return group[0]![0].exchangeId
  const exactItems = owned.filter(
    ([ex, f, k]) =>
      itemPath !== null &&
      f.pathAndQuery === itemPath &&
      !sameRequest(f, k, pf, pk) &&
      itemReadOf(ex, f, pf, itemPath),
  )
  if (exactItems.length > 0) return agreeing(exactItems) ? exactItems[0]![0].exchangeId : null
  const itemsByTarget = new Map<string, typeof items>()
  for (const row of items) {
    const k = row[1].pathAndQuery
    itemsByTarget.set(k, [...(itemsByTarget.get(k) ?? []), row])
  }
  for (const group of itemsByTarget.values()) if (agreeing(group)) return group[0]![0].exchangeId
  return null
}
type Path = readonly string[]
const at = (node: unknown, p: Path): unknown =>
  p.reduce<unknown>((n, k) => (isNode(n) ? n[k] : undefined), node)
/** Key path of the ONE string leaf holding `canary`; null when absent, repeated, or past the walk bound (unseen). */
function canaryLeafPath(node: unknown, canary: string): Path | null {
  const hits: Path[] = []
  let unseen = false
  const walk = (v: unknown, p: string[], d: number): void => {
    if (typeof v === 'string') {
      if (v.includes(canary)) hits.push(p)
    } else if (isNode(v)) {
      if (d > 8) unseen = true
      else for (const [k, x] of Object.entries(v)) walk(x, [...p, k], d + 1)
    }
  }
  walk(node, [], 0)
  return !unseen && hits.length === 1 ? hits[0]! : null
}
/** The record whose own string leaf holds the (unique) canary, or null (absent, repeated, array-held). */
function canaryRecord(node: unknown, canary: string): Rec | null {
  const p = canaryLeafPath(node, canary)
  const r = p === null ? null : at(node, p.slice(0, -1))
  return isNode(r) && !Array.isArray(r) ? r : null
}
/** Scalar id values a record holds under its own id keys (the kernel's `ID_KEY_RE` key grammar). */
const ownIds = (rec: Rec | null): string[] =>
  Object.entries(rec ?? {}).flatMap(([k, v]) =>
    ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, '')) &&
    (typeof v === 'string' || typeof v === 'number') &&
    String(v).trim() !== ''
      ? [String(v).trim()]
      : [],
  )
/** Lenient id equality (case-folded; numerals by value), so a re-spelled victim id never reads as a new object. */
function sameId(a: string, b: string): boolean {
  if (a.toLowerCase() === b.toLowerCase()) return true
  const na = Number(a),
    nb = Number(b)
  return Number.isFinite(na) && Number.isFinite(nb) && na === nb
}
/** Roots of `a` and `b` above the longest common suffix of their canary paths (the same record shape on both sides). */
function alignedRoots(a: unknown, b: unknown, canary: string): readonly [Rec, Rec] | null {
  const pa = canaryLeafPath(a, canary),
    pb = canaryLeafPath(b, canary)
  if (!pa || !pb) return null
  let n = 0
  while (n < pa.length && n < pb.length && pa[pa.length - 1 - n] === pb[pb.length - 1 - n]) n++
  const ra = at(a, pa.slice(0, pa.length - n)),
    rb = at(b, pb.slice(0, pb.length - n))
  return n > 0 && isNode(ra) && isNode(rb) ? [ra, rb] : null
}
/**
 * An owner-supplied canary-free string (or container of one) the derived view blanked to exactly `""` / `null` while no
 * owner response view carries that same blank (a serializer blanking it for every caller is no projection), or removed
 * outright where an owner response view served that very field (so a create field the server never echoes, e.g. a
 * confirmation input, never counts). Recursive over nested objects and arrays; canary-bearing containers are descended
 * (only the canary leaf itself is exempt), so a shared wrapper or array record above the alignment root is still compared.
 */
function strippedOwnerField(
  owner: Rec,
  derived: Rec,
  echoes: readonly unknown[],
  canary: string,
  d = 0,
): boolean {
  if (d > 8) return false
  return Object.entries(owner).some(([k, ov]) => {
    if (typeof ov === 'string' ? ov.includes(canary) : !isNode(ov)) return false
    const carrier = subtreeContainsCanary(ov, canary)
    if (!carrier && !substantive(ov)) return false
    const sub = echoes.map(e => (isNode(e) ? e[k] : undefined))
    const dv = derived[k]
    if (!carrier && !Object.hasOwn(derived, k)) return sub.some(e => substantive(e))
    if (!carrier && (dv === '' || dv === null)) return !sub.some(e => e === '' || e === null)
    return isNode(ov) && isNode(dv) && strippedOwnerField(ov, dv, sub, canary, d + 1)
  })
}
/**
 * Derived objects: when a mutating probe CREATED a new object (`201 Created`; a clone / generate response whose
 * canary-holding record carries its own ids, none of them the victim's), the owner view is the victim's own setup request body (aligned on
 * the canary path), with the owner's response views (setup echo, owner reads of the victim object) as served-field
 * evidence. Returns the setup exchange id when the derived view stripped an owner-supplied field, else null.
 */
function derivedSanitizedView(input: TenancyCanaryInput): string | null {
  const anchor = input.victimSetupExchange,
    canary = input.victimCanary
  if (!anchor || isAnonExchange(anchor)) return null
  const af = factOf(anchor),
    pf = factOf(input.probeExchange)
  const probeData = stripErrorSubtrees(responseLeaf(pf)),
    anchorData = stripErrorSubtrees(responseLeaf(af))
  const vid = innermostCanaryObjectId(anchorData, canary)
  // Positive creation witness only: a mutating probe answered `201 Created` (wire fold; this veto only sees confirmed
  // verdicts, whose probe already folded `ok` with no typed denial, envelope included) with the record holding the
  // canary leaf ITSELF carrying id values, none of them the victim's (any id key, case-folded, numerals by value).
  // Reads, including POST-borne RPC reads that decode as non-read operations, never answer 201, and an id-less record
  // or an envelope id above it never counts.
  const created = foldStatus(pf.status)
  const derivedIds = ownIds(canaryRecord(probeData, canary)),
    victimIds = [...ownIds(canaryRecord(anchorData, canary)), ...(vid === null ? [] : [vid])]
  if (pf.isReadOperation || created.kind !== 'ok' || outcomeHttpStatus(created) !== 201) return null
  if (derivedIds.length === 0 || victimIds.length === 0) return null
  if (derivedIds.some(d => victimIds.some(v => sameId(d, v)))) return null
  const setup = requestPayload(af, canary)
  const setupJson = setup?.kind === 'json' ? setup.value : undefined
  const roots = alignedRoots(setupJson, probeData, canary)
  if (!roots) return null
  const persona = normStr(anchor.actorPersona),
    tenant = normStr(anchor.actorTenant)
  const reads = [...(input.transcript ?? []), ...(input.controlExchanges ?? [])]
    .filter(
      ex =>
        ex.exchangeId !== anchor.exchangeId &&
        !isAnonExchange(ex) &&
        normStr(ex.actorPersona) === persona &&
        normStr(ex.actorTenant) === tenant &&
        !isStaleGenerationEvidence(ex),
    )
    .map(factOf)
    .filter(f => f.isReadOperation && servedOwnerRead(f))
    .map(f => ({ f, view: vid === null ? null : recordView(responseLeaf(f), vid) }))
  // Each owner response view is aligned to the setup body; a view whose alignment names another body root is ignored.
  const setupEcho = { f: af, view: { data: anchorData, served: responseLeaf(af) } }
  const echoes = [setupEcho, ...reads].flatMap(({ f, view }) => {
    const r = view && alignedRoots(setupJson, view.data, canary)
    return r && r[0] === roots[0] ? [{ f, at: servedAt(view.served, view.data, r[1]) }] : []
  })
  const derived = servedAt(responseLeaf(pf), probeData, roots[1])
  if (!derived) return null
  // A view served beside an error proves which fields it served, never that a blank is every caller's (the field may
  // have failed to resolve): the clean views are also judged alone, so an errored view only ever adds a rejection.
  const clean = echoes.filter(e => !servedBesideRefusal(e.f))
  const stripped = [echoes, clean].some(views =>
    strippedOwnerField(
      roots[0],
      derived,
      views.map(e => e.at),
      canary,
    ),
  )
  return stripped ? anchor.exchangeId : null
}
/** Post-verdict veto on a confirmed seeded read (baseline-id reads and write / delete modes pass through unchanged). */
export function sanitizedSubsetVeto<V extends { confirmed: boolean; mode: string; reason: string }>(
  input: TenancyCanaryInput,
  v: V,
): V {
  if (!v.confirmed || v.mode !== 'read') return v
  const seeded = input.hostMintLedger.some(
    m => m.canary === input.victimCanary && m.purpose === 'victim_seed',
  )
  const hit = seeded ? sanitizedOwnerView(input) : null
  const derived = seeded && !hit ? derivedSanitizedView(input) : null
  if (!hit && !derived) return v
  return {
    ...v,
    confirmed: false,
    rejectedBy: 'cross_tenant_read_sanitized_subset',
    reason: hit
      ? `cross_tenant_read_sanitized_subset: owner readback ${hit} of the same object returned a strict superset`
      : `cross_tenant_read_sanitized_subset: derived object blanked fields the owner supplied in setup ${derived}`,
  }
}
