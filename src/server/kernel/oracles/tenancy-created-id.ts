/**
 * R3-05 W10: structural created-object id for NON-ECHOING victim setup creates (`tenancy_canary` read mode), e.g.
 * `POST /api/groups {name: <canary>}` -> `{groupId: 8}`. Null on any doubt: the anchor is a 2xx non-read whose request carries
 * the canary and whose stripped plain-object response root does NOT; its template ends in a static collection segment (a
 * create); candidates are ROOT scalars keyed `id|uid|uuid|pk` or `<collection>` + one of those (never parent foreign keys or
 * `key` fields), and exactly one is an unambiguous probe segment directly after the created collection segment.
 *   - C54 M3: an empty / non-JSON body falls back to the single fresh, non-reflected `Location`-named child id.
 *   - C-ANCHOR-TAG: a generic root id key (`{resourceId: 42}`) binds only via the owner's JSON readback ({@link ownerReadbackBinding}).
 *   - PRG ({@link prgCreatedObject}): a `302` / `303` id (or, 1a, a collection plus one fresh show page) binds via the owner's
 *     later HTML / text lineage readback; probes address it by path, query id (1c) or tenant selector (1b); J-N1b `write`.
 *   - J-N2: an HTML / text victim-seed before-read binds its one shared templated id segment ({@link htmlSeedPathBinding}).
 *   - C10V4: disagreeing generic ids keep the one the create never sent; a canary fill chains onto the same principal's
 *     canary-free PRG create (`filledPrgObject`); a short id is foreign-sighted only on URL / id-key planes (`namesId`).
 * Every later `tenancy_canary` gate still runs on the bound id.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import {
  isHttp2xx,
  isHttpDeniedOrNotFound,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  compoundTenantParentSwap,
  type CompoundSwapMode,
  type CompoundSwapPorts,
  parentTenantSwapSlot,
  type ParentTenantPorts,
  plantedRowIdentity,
  type PlantedRowMint,
  queryPkKey,
  queryPkValue,
  queryPkWitnesses,
  type QueryPkPorts,
  scopeSwappedTarget,
  swappedSegments,
  templateMates,
  targetSegments,
  terminalOnlySegment,
  terminalSegment,
} from '../support/planted-row-target.ts'
import { exchangeNamesCreatedLocation, foldStatus } from '../support/typed-outcome.ts'
import {
  addressesObjectForCredit,
  ID_KEY_RE,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  attestedScopeSwap,
  carriesFreshIdToken,
  collectionLocationObject,
  collectionPageBinding,
  createsInto,
  filledPrgObject,
  foreignSighting,
  foreignSightingOnSurface,
  hostOrder,
  htmlAnchorReadId,
  htmlReadbackHolds,
  htmlSeedPathBinding,
  htmlSeedReadBinding,
  idAddressedPage,
  isIdSegment,
  isNonJsonCreate,
  isNonJsonText,
  isStaticTail,
  lineageAfter,
  ownerReads,
  prgHtmlDeleteBinding,
  queryParams,
  responseCarries,
  responseMayCarry,
  responseText,
  sealedRef,
  type CreatedObjectBinding,
  type PrgBindingInput,
  type PrgObject,
  wizardCommitPrgObject,
} from './tenancy-created-id-html-read.ts'
import {
  PUBLIC_TENANTS,
  isAnonExchange,
  isNamedTenant,
  normStr,
} from '../support/tenant-identity.ts'
import {
  ambiguousTarget,
  isMethodOverridden,
  requestContainsLiteral,
} from '../support/tenancy-visibility-helpers.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { oracleFactId, type OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import {
  echoedCreateBinding,
  objectBoundCanary,
  planeCarriedIdKey,
  responseLeaf,
  serverMintedOnFirstSight,
  timelineSightedValue,
} from './tenancy-context-swap.ts'
import { bindOwnIdAlias } from '../support/object-binding-graph.ts'
import type { TenancyCanaryInput } from '../support/tenancy-types.ts'
import {
  canaryMayBeListed,
  subtreeContainsCanary,
  tenantRefPathMatch,
  tenantRefSegmentsMatch,
} from '../support/tenancy-context-helpers.ts'
import {
  exchangeMentions,
  extractPrgRedirectId,
  extractServerMintedLocationId,
  sealFactTranscript,
  sealedRequestBody,
  sightingExchange,
} from './tenancy-location-id.ts'
import {
  ownerExclusiveDenials,
  pathSegments,
  sameOwner,
  sameSegments,
} from './tenancy-peer-denial-witness.ts'

const STATIC_SEGMENT_RE = /^[A-Za-z][A-Za-z0-9_-]*$/
// FIX-C10V8-TENANCY-PK-ID-KEY: Django/DRF-style `pk` / `<collection>_pk` primary keys.
const PK_SUFFIX = 'pk'
const ID_SUFFIXES: readonly string[] = ['id', 'uid', 'uuid', PK_SUFFIX]
const normKey = (k: string): string => k.toLowerCase().replace(/[_-]/g, '')
const singular = (s: string): string =>
  s.endsWith('ies')
    ? `${s.slice(0, -3)}y`
    : s.endsWith('s') && !s.endsWith('ss')
      ? s.slice(0, -1)
      : s
const collStem = (seg: string): string => normKey(singular(seg))
/** Normalized created-id keys for a create on `pathTemplate`, or null when the template does not end in a static collection. */
function createdIdKeys(last: string | undefined): ReadonlySet<string> | null {
  if (!last || !STATIC_SEGMENT_RE.test(last)) return null
  const stems = new Set([normKey(last), collStem(last)])
  return new Set([
    ...ID_SUFFIXES,
    ...[...stems].flatMap(stem => ID_SUFFIXES.map(sfx => stem + sfx)),
  ])
}
const isRec = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
/** `f`'s sealed request target carries no query pair (an undecodable, contradicted or unsealed target does). */
function queryFree(f: FactExchange): boolean {
  return sealedQueryPairs(f)?.length === 0
}
/** `f`'s sealed request body (wire text + its fact-graph JSON decode); null = unobservable. */
const requestBodyOf = (f: FactExchange) => {
  const s = sealedRef(f)
  return s && sealedRequestBody(s.v, f)
}
/** A created-id key anywhere in `n` (any value type, any depth; fail-closed past depth 8). */
const namesKey = (n: unknown, keys: ReadonlySet<string>, d = 0): boolean =>
  d > 8 ||
  (!!n &&
    typeof n === 'object' &&
    Object.entries(n).some(([k, v]) => keys.has(normKey(k)) || namesKey(v, keys, d + 1)))
/**
 * Server-minted id candidates: root id-keyed scalars of a 2xx JSON object, or (empty / non-JSON, canary-free) the `Location`
 * child id. `pk`-suffixed keys count only when the root has no other id key, and each such value only when server-minted on
 * first sight ({@link serverMintedOnFirstSight}: never sent by the create, never seen before it), as for an echoed `pk`.
 */
function createdIdCandidates(
  anchorFact: FactExchange,
  keys: ReadonlySet<string>,
  victimCanary: string,
  priorExchanges: readonly FactExchange[],
  generic: boolean,
): string[] {
  if (isNonJsonCreate(anchorFact)) {
    if (responseMayCarry(anchorFact, victimCanary)) return []
    const id = extractServerMintedLocationId(anchorFact, priorExchanges)
    return id === null ? [] : [id]
  }
  const root = stripErrorSubtrees(responseLeaf(anchorFact))
  if (!isHttp2xx(anchorFact.status) || !isRec(root) || subtreeContainsCanary(root, victimCanary))
    return []
  const out: string[] = [],
    body = requestBodyOf(anchorFact), // C60: an unobservable request body sends unknown keys (no generic id)
    req = isRec(body?.json) ? body.json : {},
    sent = new Set([...Object.keys(req), ...Object.keys(anchorFact.args)].map(normKey))
  // R3-05 review: any declared created-id key (any value / depth) => not bare. R3-05 C60 review: non-JSON wire text
  // (`json` undefined) drops the host's pre-parsed key record, so its sent keys are unknown too (no generic id).
  const declared = !body || (body.text !== '' && body.json === undefined) || namesKey(root, keys)
  const pks: string[] = []
  let otherIdKey = false
  for (const [k, v] of Object.entries(root)) {
    const nk = normKey(k) // C-ANCHOR-TAG `generic`: a bare create adds unsent ID_KEY_RE keys
    if (!keys.has(nk) && !(generic && !declared && ID_KEY_RE.test(nk) && !sent.has(nk))) continue
    const pk = nk.endsWith(PK_SUFFIX) // R3-05 review: any other id key (scalar or not) outranks `pk`
    otherIdKey ||= !pk
    if (isIdScalar(v)) (pk ? pks : out).push(String(v))
  }
  // R3-05 review: a prior sighting under ANY created-id key spelling (`account_pk`, `Pk`, `id`) counts.
  const isCreatedKey = (k: string): boolean => keys.has(normKey(k))
  if (!otherIdKey)
    for (const v of pks)
      if (serverMintedOnFirstSight(anchorFact, v, isCreatedKey, priorExchanges)) out.push(v)
  if (!generic || declared || new Set(out).size < 2) return out
  // Disagreeing generic ids name no one object. C10V4: unless exactly one was never sent (a parent / context id echoes back).
  const fresh = out.filter(
    v => ![anchorFact.pathAndQuery, body?.text ?? ''].some(t => boundedContains(t, v)),
  )
  return new Set(fresh).size === 1 ? fresh : []
}
/** Where a probe may carry the created id: the REST `path` segment only, or (ORACLE-SHAPE-14) also one decoded request field. */
type CreatedIdCarrier = 'path' | 'request_plane'
/**
 * The created id of a non-echoing create the probe addresses by path segment, else null (`priorExchanges`: `Location` custody).
 * `request_plane` (ORACLE-SHAPE-14), only when no candidate is a probe path segment: the ONE decoded query / top-level body field
 * keyed by a created-id key ({@link planeCarriedIdKey}, fail closed), on the create's `tenant_ref`-equivalent collection route plus
 * static segments, or (a `<collection>`-prefixed key) on an all-static path.
 */
export function createdObjectIdForProbe(
  anchorFact: FactExchange,
  probe: OracleExchangeLike,
  probeFact: FactExchange,
  victimCanary: string,
  priorExchanges: readonly FactExchange[],
  generic = false,
  carrier: CreatedIdCarrier = 'path',
): string | null {
  if (
    anchorFact.isReadOperation ||
    anchorFact.semanticOutcome !== 'ok' ||
    anchorFact.hasTypedDenialError
  )
    return null
  if (!requestContainsLiteral(anchorFact, victimCanary) || ambiguousTarget(probe.path)) return null
  const last = pathSegments(anchorFact.pathTemplate).at(-1),
    keys = createdIdKeys(last)
  if (!keys) return null
  const stem = collStem(last!),
    segs = pathSegments(probe.path)
  const bound = new Set<string>(),
    cands = createdIdCandidates(anchorFact, keys, victimCanary, priorExchanges, generic)
  for (const id of cands) {
    if (!id || PUBLIC_TENANTS.has(id.toLowerCase()) || !segs.includes(id)) continue
    if (addressesObjectForCredit(probe, id, probeFact)) bound.add(id)
  }
  if (
    carrier === 'request_plane' &&
    probeFact.origin === anchorFact.origin &&
    !cands.some(c => segs.includes(c))
  ) {
    const mint = pathSegments(anchorFact.pathAndQuery),
      n = mint.length
    const onRoute =
      segs.length >= n &&
      tenantRefSegmentsMatch(mint, segs.slice(0, n), anchorFact, probeFact) &&
      isStaticTail(segs.slice(n))
    const viaPlane = new Set(
      cands.filter(id => {
        const k = id && planeCarriedIdKey(probe, probeFact, id, x => keys.has(normKey(x)))
        if (!k || PUBLIC_TENANTS.has(id.toLowerCase())) return false
        const at = onRoute || (!ID_SUFFIXES.includes(normKey(k)) && isStaticTail(segs))
        return at && addressesObjectForCredit(probe, id, probeFact)
      }),
    )
    return viaPlane.size === 1 ? [...viaPlane][0]! : null
  }
  const [id] = bound
  return bound.size === 1 &&
    segs.some((seg, i) => seg === id && i > 0 && collStem(segs[i - 1]!) === stem)
    ? id!
    : null
}
/** Array-free JSON object whose id-keyed scalars (any depth) all equal `id`; fail-closed past depth 8. */
const sameIdTree = (
  n: Record<string, unknown>,
  id: string,
  keys: ReadonlySet<string>,
  d = 0,
): boolean =>
  d <= 8 &&
  Object.entries(n).every(([k, v]) =>
    typeof v === 'string' || typeof v === 'number'
      ? !(ID_KEY_RE.test(normKey(k)) || keys.has(normKey(k))) || String(v).trim() === id
      : !Array.isArray(v) && (!isRec(v) || sameIdTree(v, id, keys, d + 1)),
  )
/**
 * R3-05 S6: `write`/`delete` on a parent-scoped singleton sub-resource `/<collection>/<id>/<sub>` whose readbacks omit the id. Null
 * unless the mint is a same-principal non-echoing create binding one id (above); before-read, probe and after-read share one
 * query-free path whose only non-static segment is that id, with a static tail; neither readback request carries a canary; both
 * readbacks are array-free JSON objects whose id-keyed scalars all equal it. Every later `tenancy_canary` gate still runs.
 */
export function createdParentSubresourceId(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput & { readonly mutationCanary?: string },
): string | null {
  const { beforeReadExchange: b, probeExchange: p, afterReadExchange: a } = w
  if ((w.mode !== 'write' && w.mode !== 'delete') || !b || !a) return null
  const [mf, bf, pf, af] = [mintKey, ...[b, p, a].map(oracleFactId)].map(k =>
    graph.exchangesById.get(k),
  )
  if (
    !mf ||
    !bf ||
    !pf ||
    !af ||
    normStr(mf.actorPersona) !== normStr(bf.actorPersona) ||
    normStr(mf.tenant) !== normStr(bf.tenant)
  )
    return null
  // R3-05 review: the parent create must precede the before-read, and both readbacks must be reads.
  if (!hostOrder(graph)(mf, bf) || !bf.isReadOperation || !af.isReadOperation) return null
  if ([b, a].some(x => x.path !== p.path) || /[?#]/.test(p.path) || ![bf, pf, af].every(queryFree))
    return null
  if (
    [bf, af].some(f =>
      [w.victimCanary, w.mutationCanary].some(c => c && requestContainsLiteral(f, c)),
    )
  )
    return null
  // A Location-named id is never tied to a record here (`sameIdTree` passes id-free readbacks): fail closed.
  const id = isNonJsonCreate(mf)
    ? null
    : createdObjectIdForProbe(mf, p, pf, w.victimCanary, graph.exchanges)
  const segs = pathSegments(p.path),
    tpl = pathSegments(pf.pathTemplate),
    i = id ? segs.indexOf(id) : -1
  if (
    !id ||
    i < 1 ||
    i >= segs.length - 1 ||
    segs.lastIndexOf(id) !== i ||
    tpl.length !== segs.length
  )
    return null
  if (segs.some((s, j) => j !== i && (!STATIC_SEGMENT_RE.test(s) || tpl[j] !== s))) return null
  const keys = createdIdKeys(pathSegments(mf.pathTemplate).at(-1))!
  return [bf, af].every(f => {
    const r = stripErrorSubtrees(responseLeaf(f))
    return isRec(r) && sameIdTree(r, id, keys)
  })
    ? id
    : null
}
const isIdScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || (typeof v === 'number' && Number.isSafeInteger(v))
/**
 * Root-level created-object record: a plain JSON object whose own `id|uid|uuid|pk` scalar (or, only when it has none, a
 * `<collection>` + `id|uid|uuid|pk` scalar) equals `id`, with `canary` in its stripped data subtree. Callers already required an
 * ok, non-denied `fact` (`tenancy_canary` anchor / after-read gates).
 */
function createdRecordHolds(
  mintFact: FactExchange,
  fact: FactExchange,
  id: string,
  canary: string,
): boolean {
  const keys = createdIdKeys(pathSegments(mintFact.pathTemplate).at(-1)),
    r = stripErrorSubtrees(responseLeaf(fact))
  if (!keys || !isRec(r)) return false
  const own = Object.entries(r).filter(([k, v]) => keys.has(normKey(k)) && isIdScalar(v)),
    plain = own.filter(([k]) => ID_SUFFIXES.includes(normKey(k)))
  return (
    (plain.length > 0 ? plain : own).some(([, v]) => String(v).trim() === id) &&
    subtreeContainsCanary(r, canary)
  )
}
/**
 * R3-05 W10 created-object binding of the victim mint for `tenancy_canary`. `read`: the mint is the anchor create and the id is
 * `createdObjectIdForProbe`. `write`/`delete`: the before-read and the probe address the created object itself: one query-free
 * `tenant_ref`-equivalent path ({@link tenantRefPathMatch}) whose LAST segment (its only occurrence) is the id, after the created
 * collection segment; the mint is the before-read's persona + tenant and precedes it; the before-read root record carries the id
 * and canary (`createdRecordHolds`). Sub-resource tails: `createdParentSubresourceId`. A canary-ECHOING create binds only via
 * `echoedCreateBinding`; an HTML / text victim-seed before-read binds next ({@link htmlSeedPathBinding}), then (VOBM-A) an
 * in-place update's object read under a cross-tenant boundary denial ({@link htmlSeedReadBinding}), then (VOBM-2) a read of an
 * id-less collection page listing the canary ({@link collectionPageBinding}, `collection`). C62 `peer` claims bind
 * only a server-DECLARED id (an owner page may be a team-visible view, R3-05 review): no HTML-seed or owner-readback binding,
 * and PRG only for a `read` with an owner-exclusive denial witness ({@link ownerExclusiveDenials}, COHORT-B-N3-HTML-PEER).
 */
export function createdObjectBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput,
  peer: boolean,
): CreatedObjectBinding | null {
  const asObject = (e: ReturnType<typeof echoedCreateBinding>) => e && { ...e, collection: false }
  return (
    nonEchoingCreatedBinding(graph, mintKey, w, peer) ??
    asObject(echoedCreateBinding(graph, mintKey, w)) ??
    (peer
      ? null
      : (htmlSeedPathBinding(graph, mintKey, w) ??
        htmlSeedReadBinding(graph, mintKey, w, pk => swapPorts(graph, w.victimCanary, pk)) ??
        collectionPageBinding(graph, mintKey, w)))
  )
}
function nonEchoingCreatedBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput,
  peer: boolean,
): CreatedObjectBinding | null {
  const { beforeReadExchange: b, probeExchange: p } = w
  const mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(p))
  if (!mf || !pf) return null
  // C54 review: a fresh static view segment (`Location: /posts/recent`) passes every Location veto, so every record tied to a
  // Location-named id (read probe, write/delete before-read, write after-read) must own it with the canary ON that record
  // (`objectBoundCanary`: never in an array element or embedded foreign-id record, e.g. a feed `{id: "trending", posts: [...]}`).
  const viaLocation = isNonJsonCreate(mf)
  const holds = (f: FactExchange, id: string, canary: string): boolean =>
    createdRecordHolds(mf, f, id, canary) &&
    (!viaLocation || objectBoundCanary(stripErrorSubtrees(responseLeaf(f)), id, canary))
  const bound = (id: string | null): CreatedObjectBinding | null =>
    id === null
      ? null
      : { id, holds: (f, fid, canary) => fid === id && holds(f, id, canary), collection: false }
  if (w.mode === 'read') {
    const id = createdObjectIdForProbe(
      mf,
      p,
      pf,
      w.victimCanary,
      graph.exchanges,
      false,
      'request_plane',
    )
    // A JSON probe stays on the record-owned binding; only a non-JSON (HTML / text) probe may bind via the PRG readback.
    if (id !== null && !(viaLocation && !holds(pf, id, w.victimCanary))) return bound(id)
    const prg = prgHtmlReadBinding(graph, mf, pf, w, peer)
    if (prg || peer) return prg
    const raw = [...(w.victimSetupExchange ? [w.victimSetupExchange] : []), ...(w.transcript ?? [])]
    const before = hostOrder(graph)
    const reads = lineageAfter(graph, mf, raw)
      .slice(1)
      .filter(r => before(r, pf)) // CANARY10
    const seen = (x: string) => foreignSighting(graph, mf, pf, x)
    const anchored = htmlAnchorReadId(mf, pf, w, graph.exchanges, reads, seen)
    const viaAnchor =
      anchored === null ? null : { id: anchored, holds: () => false, collection: false }
    return ownerReadbackBinding(graph, mf, pf, w) ?? viaAnchor
  }
  const prgWrite =
    !peer && w.mode === 'write' && viaLocation ? prgHtmlWriteBinding(graph, mf, pf, w) : null
  if (prgWrite) return prgWrite
  const prgDelete =
    !peer && w.mode === 'delete' && viaLocation
      ? prgHtmlDeleteBinding(graph, mf, pf, w, prgCreatedObject(graph, mf, w))
      : null
  if (prgDelete) return prgDelete
  const bf = b && graph.exchangesById.get(oracleFactId(b))
  if (
    (w.mode !== 'write' && w.mode !== 'delete') ||
    !b ||
    !bf ||
    normStr(mf.actorPersona) !== normStr(bf.actorPersona) ||
    normStr(mf.tenant) !== normStr(bf.tenant) ||
    !hostOrder(graph)(mf, bf) ||
    !bf.isReadOperation ||
    !tenantRefPathMatch(b.path, p.path, bf, pf) ||
    ![bf, pf].every(queryFree)
  )
    return null
  const id = createdObjectIdForProbe(mf, p, pf, w.victimCanary, graph.exchanges),
    segs = pathSegments(p.path)
  return bound(
    id &&
      segs.indexOf(id) === segs.length - 1 &&
      addressesObjectForCredit(b, id, bf) &&
      holds(bf, id, w.victimCanary)
      ? id
      : null,
  )
}
/**
 * C-ANCHOR-TAG `read`: a JSON create whose generic root id key ({@link ID_KEY_RE}, `{resourceId: 42}`) is the probe's single id
 * ({@link createdObjectIdForProbe} `generic`) binds via the owner's readback, else null; the mint stays on the create. No other
 * principal ever sent the canary, and no exchange not surely after the create addressed the id's path. Witness: an authenticated
 * exchange on the create's credential lineage ({@link lineageAfter}), host-ordered after the create and before the probe, an ok
 * substantive read of the probe's exact bound operation and target never carrying the canary, whose root record owns the id
 * ({@link createdRecordHolds}) with the canary ON it ({@link objectBoundCanary}).
 */
function ownerReadbackBinding(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  w: PrgBindingInput,
): CreatedObjectBinding | null {
  const c = w.victimCanary,
    p = w.probeExchange,
    segs = pathSegments(p.path)
  const id =
    isNonJsonCreate(mf) || /[%?#]/.test(p.path) || pf.origin !== mf.origin
      ? null
      : createdObjectIdForProbe(mf, p, pf, c, graph.exchanges, true)
  const at = id === null ? [] : segs.slice(0, segs.indexOf(id) + 1),
    precedes = hostOrder(graph)
  const tainted = (e: FactExchange) =>
    (!sameOwner(e, mf) && requestContainsLiteral(e, c)) ||
    (e !== mf && !precedes(mf, e) && sameSegments(pathSegments(e.pathAndQuery), at))
  if (id === null || segs.lastIndexOf(id) !== at.length - 1 || graph.exchanges.some(tainted))
    return null
  const raw = [...(w.victimSetupExchange ? [w.victimSetupExchange] : []), ...(w.transcript ?? [])]
  const witness = (r: FactExchange) =>
    r.canonicalActor !== null &&
    r.hasAuthHeaders &&
    precedes(mf, r) &&
    precedes(r, pf) &&
    r.isReadOperation &&
    isSubstantiveSuccess(r) &&
    r.origin === mf.origin &&
    !requestContainsLiteral(r, c) &&
    bindEvidence([operationRequirement(pf, r)]).bound &&
    r.pathAndQuery === pf.pathAndQuery &&
    createdRecordHolds(mf, r, id, c) &&
    objectBoundCanary(stripErrorSubtrees(responseLeaf(r)), id, c)
  return lineageAfter(graph, mf, raw).some(witness)
    ? { id, holds: () => false, collection: false }
    : null
}

/**
 * Server-rendered PRG created object, else null. The mint carries the canary in its request, with no JSON body and no canary in
 * its response, and either its `302` / `303` names a fresh server-minted id ({@link extractPrgRedirectId}) whose exact `Location`
 * path the owner reads back, or (1a) its `Location` names a digit-free collection ({@link collectionLocationObject}) and the owner
 * reads back one fresh id-addressed show path below it, or (C10V4) it fills a canary-free PRG create ({@link filledPrgObject}).
 * The readback is a later owner lineage exchange ({@link ownerReads}): a substantive 2xx `ok` read on the create's origin whose
 * non-JSON body echoes the canary and whose request never carries it; no other principal sent it before.
 */
function prgCreatedObject(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  w: PrgBindingInput,
): PrgObject | null {
  const c = w.victimCanary,
    opt = [w.victimSetupExchange, w.beforeReadExchange, w.afterReadExchange]
  if (!isNonJsonCreate(mf) || responseMayCarry(mf, c) || !requestContainsLiteral(mf, c)) return null
  const raw = [...opt.filter(x => x !== undefined), ...(w.transcript ?? [])]
  const lineage = lineageAfter(graph, mf, raw),
    reads = ownerReads(mf, lineage, c)
  const prg = extractPrgRedirectId(mf, graph.exchanges),
    at =
      prg &&
      (reads.find(r => idAddressedPage(r.segs, prg)) ?? // never a flash slot (`ownerReads`)
        reads.find(r => queryPkPair(prg, r.f) !== null)),
    coll = prg ? null : collectionLocationObject(graph, mf, reads)
  const obj = prg
    ? at && { ...prg, at: at.f, lineage }
    : coll
      ? { ...coll, lineage }
      : (filledPrgObject(graph, mf, raw, c) ?? wizardCommitPrgObject(graph, mf, raw, c))
  const before = hostOrder(graph) // veto: every exchange not provably after the readback
  if (
    !obj ||
    PUBLIC_TENANTS.has(obj.id.toLowerCase()) ||
    graph.exchanges.some(
      e => !before(obj.at, e) && !sameOwner(e, mf) && requestContainsLiteral(e, c),
    )
  )
    return null
  return obj
}
/**
 * B3 query PK: the ONE decoded query pair of `f` when `f` reads the PRG object's collection route (its `Location` path minus
 * the terminal id) and that pair's value is exactly the id (`POST /items -> 303 /items/7`, show page `/items?id=7`), else null.
 */
function queryPkPair(
  o: { readonly id: string; readonly segments: readonly string[]; readonly index: number },
  f: FactExchange,
): readonly [string, string] | null {
  const q = sealedQueryPairs(f)
  return o.index === o.segments.length - 1 &&
    q?.length === 1 &&
    q[0]![1] === o.id &&
    sameSegments(pathSegments(f.pathAndQuery), o.segments.slice(0, o.index))
    ? q[0]!
    : null
}
/** The probe path addresses `obj.id` at its owner-path index: a `tenant_ref`-equivalent prefix, the id, then static segments. */
const addressesByPath = (
  o: PrgObject,
  segs: readonly string[],
  mf: FactExchange,
  pf: FactExchange,
) =>
  segs[o.index] === o.id &&
  tenantRefSegmentsMatch(o.segments.slice(0, o.index), segs.slice(0, o.index), mf, pf) &&
  isStaticTail(segs.slice(o.index + 1))
/** The probe path sits on `obj`'s collection route: the `tenant_ref`-equivalent prefix before the id, then static segments. */
const onCollectionRoute = (
  o: PrgObject,
  segs: readonly string[],
  mf: FactExchange,
  pf: FactExchange,
) =>
  o.index > 0 &&
  segs.length >= o.index &&
  tenantRefSegmentsMatch(o.segments.slice(0, o.index), segs.slice(0, o.index), mf, pf) &&
  isStaticTail(segs.slice(o.index))
/**
 * COHORT-B-N2 cross-surface alias: the probe addresses `o.id` under ANOTHER digit-free static prefix than the owner's readback
 * (`/partners/requests/42` -> `/requests/42/cancelation/new`). The owner prefix is the create's server-attested collection (the
 * `POST` path or the 1a `Location`; never a verb segment, `/items/edit/42`), and the probe prefix only adds or drops LEADING
 * namespace segments, so the segment directly before the id is the owner's own collection segment: `/invoices/edit/42` is another
 * object, and a `/<collection>/<word>/<n>` route (N3-302 R3-05: `/expense/page/42`, a page / count / filter parameter that
 * coincides with the id over a team-visible list) never binds. Every other probe segment is digit-free static; neither path spells
 * a named tenant attested in the graph (J-N1 owns `tenant_ref` swaps, {@link addressesByPath}). Callers add {@link foreignSighting}.
 */
function addressesByAlias(
  g: EvidenceFactGraph,
  mf: FactExchange,
  o: PrgObject,
  segs: readonly string[],
): boolean {
  const k = segs.indexOf(o.id),
    tenants = new Set(g.exchanges.map(e => normStr(e.tenant)).filter(isNamedTenant))
  const coll = o.segments.slice(0, o.index),
    loc = exchangeNamesCreatedLocation(mf)?.target.pathname,
    n = Math.min(coll.length, k)
  return (
    o.index > 0 &&
    k > 0 &&
    (createsInto(pathSegments(mf.pathAndQuery), coll) ||
      (loc !== undefined && sameSegments(pathSegments(loc), coll))) &&
    sameSegments(coll.slice(-n), segs.slice(k - n, k)) &&
    isStaticTail(segs.slice(0, k)) &&
    isStaticTail(segs.slice(k + 1)) &&
    ![...o.segments, ...segs].some(s => tenants.has(normStr(s)))
  )
}
/** PGT-A: the probe addresses `o.id` at its owner-path index under an attested parent-scope swap ({@link attestedScopeSwap}). */
const addressesByScopeSwap = (
  g: EvidenceFactGraph,
  o: PrgObject,
  segs: readonly string[],
  mf: FactExchange,
  pf: FactExchange,
) =>
  segs[o.index] === o.id &&
  isStaticTail(segs.slice(o.index + 1)) &&
  attestedScopeSwap(g, o.segments.slice(0, o.index), segs.slice(0, o.index), mf, pf)
/** The ONE query parameter separating the probe from the prober's own bound canary-free same-target baseline, else null. */
function baselineQueryDelta(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  w: PrgBindingInput,
): { readonly value: string; readonly base: string | undefined } | null {
  const b = w.attackerBaselineExchange,
    bf = b && graph.exchangesById.get(oracleFactId(b))
  const before = hostOrder(graph),
    req = (f: FactExchange) => requestBodyOf(f)?.text ?? null
  const sameTarget =
    !!bf &&
    bindEvidence([operationRequirement(pf, bf)]).bound &&
    sameSegments(pathSegments(bf.pathAndQuery), pathSegments(pf.pathAndQuery))
  if (
    !bf ||
    !sameTarget ||
    bf === pf ||
    !sameOwner(bf, pf) ||
    !(before(mf, bf) && before(bf, pf)) ||
    !bf.isReadOperation ||
    !pf.isReadOperation ||
    req(bf) === null ||
    req(bf) !== req(pf) ||
    exchangeMentions(bf, w.victimCanary, 'response')
  )
    return null
  const bq = queryParams(bf),
    pq = queryParams(pf)
  if (!bq || !pq) return null
  const keys = [...new Set([...bq.keys(), ...pq.keys()])].filter(k => bq.get(k) !== pq.get(k))
  const key = keys.length === 1 ? keys[0]! : null,
    value = key === null ? undefined : pq.get(key)
  return value === undefined ? null : { value, base: bq.get(key!) }
}
/**
 * Server-rendered PRG binding for a `read` probe, else null: a non-JSON probe on the create's origin over {@link prgCreatedObject}
 * that addresses the id by path ({@link addressesByPath}, J-N1), or (COHORT-B-N2) on an alias route ({@link addressesByAlias})
 * absent a {@link foreignSighting}, or (`collection`) sits on its collection route ({@link onCollectionRoute}) and differs from the
 * prober's baseline ({@link baselineQueryDelta}) in ONE query parameter that (1c) carries the id as a whole token absent from the
 * baseline, or (1b) selects the owner's `tenant_ref` where the baseline named none or the prober's own (never naming the id).
 * PGT-A: a non-peer probe may also address the id under an attested parent-scope swap ({@link addressesByScopeSwap}), or carry
 * it (1c) in ONE query parameter of another all-static route absent a {@link foreignSighting} (cross-surface, `collection`).
 * WAVE5-L2: or carry it as ONE whole query value of any route under a third-tenant denial control ({@link prgQueryPkBound}).
 */
function prgHtmlReadBinding(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  w: PrgBindingInput,
  peer: boolean,
): CreatedObjectBinding | null {
  const p = w.probeExchange
  if (ambiguousTarget(p.path) || p.path.includes('%') || pf.origin !== mf.origin) return null
  const obj = isNonJsonText(pf) ? prgCreatedObject(graph, mf, w) : null
  const precedes = hostOrder(graph)
  const deny =
    obj && peer
      ? ownerExclusiveDenials(after(graph, mf, pf), graph.exchanges, pf, obj, w, e =>
          graph.exchanges.filter(x => precedes(e, x)),
        )
      : null
  if (!obj || (peer && !deny)) return null
  const segs = pathSegments(p.path),
    seen = () => foreignSighting(graph, mf, pf, obj.id, deny ?? new Set()),
    read = (collection: boolean) => ({ id: obj.id, holds: () => false, collection })
  if (addressesByPath(obj, segs, mf, pf)) return peer && seen() ? null : read(false)
  if (addressesByAlias(graph, mf, obj, segs)) return seen() ? null : read(false)
  if (!peer && addressesByScopeSwap(graph, obj, segs, mf, pf)) return seen() ? null : read(false)
  const cs = peer ? null : compoundSwap(graph, obj.at, pf, obj.id, 'read', [], w.victimCanary)
  if (cs?.idIdx === obj.index)
    return foreignSighting(graph, mf, pf, obj.id, cs.witnesses) ? null : read(false)
  // B3 query PK: the probe repeats the owner show-page read's ONE query pair (same key, the id) on the collection route.
  const ownQ = queryPkPair(obj, obj.at),
    prbQ = sealedQueryPairs(pf)
  if (
    ownQ &&
    prbQ?.length === 1 &&
    prbQ[0]![0] === ownQ[0] &&
    prbQ[0]![1] === obj.id &&
    segs.length === obj.index &&
    tenantRefSegmentsMatch(obj.segments.slice(0, obj.index), segs, mf, pf)
  )
    return seen() ? null : read(false)
  // WAVE5-L2: the id as ONE query value of any route, bound only by a third-tenant denial control.
  if (prgQueryPkBound(graph, mf, pf, obj, w.victimCanary)) return read(false)
  const route = !peer && onCollectionRoute(obj, segs, mf, pf),
    elsewhere = !peer && !route && isStaticTail(segs) // PGT-A cross-surface: an all-static other route
  const d = route || elsewhere ? baselineQueryDelta(graph, mf, pf, w) : null
  if (!d) return null
  if (carriesFreshIdToken(d, obj.id)) return route || !seen() ? read(true) : null
  const selectsOwner =
    route &&
    normStr(d.value) === normStr(mf.tenant) &&
    (d.base === undefined || normStr(d.base) === normStr(pf.tenant))
  return selectsOwner && !targetsExactObject(p, obj.id, pf) ? read(true) : null
}
/** Host-ordered exchanges recorded after the create `mf` and before the probe `pf` ({@link hostOrder}: never by `seq`). */
const after = (g: EvidenceFactGraph, mf: FactExchange, pf: FactExchange) => {
  const precedes = hostOrder(g)
  return g.exchanges.filter(e => precedes(mf, e) && precedes(e, pf))
}
/**
 * J-N1b `write` over a PRG create: the before-read is an owner lineage readback of the {@link prgCreatedObject} path (or its
 * id-bearing prefix when the rest is static: `Location: /items/42/edit` binds `/items/42`; the after-read reads that path)
 * echoing the canary in a non-JSON body, the write addresses the id by path ({@link addressesByPath}) or (C10V3-RC3) an alias
 * action ({@link aliasAction}), no {@link foreignSighting} (a per-tenant id counter gives the prober its own same-id object); the
 * after-read holds the mutation canary ({@link htmlReadbackHolds}).
 */
function prgHtmlWriteBinding(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  w: PrgBindingInput,
): CreatedObjectBinding | null {
  const b = w.beforeReadExchange,
    bf = b && graph.exchangesById.get(oracleFactId(b)),
    path = w.probeExchange.path
  if (!bf || ambiguousTarget(path) || path.includes('%') || pf.origin !== mf.origin) return null
  const obj = prgCreatedObject(graph, mf, w),
    bfSegs = pathSegments(bf.pathAndQuery),
    segs = pathSegments(path)
  if (
    !obj ||
    !obj.lineage.includes(bf) ||
    !(bfSegs.length > obj.index && sameSegments(obj.segments.slice(0, bfSegs.length), bfSegs)) ||
    !isStaticTail(obj.segments.slice(bfSegs.length)) ||
    !isNonJsonText(bf) ||
    !responseCarries(bf, w.victimCanary) ||
    !(addressesByPath(obj, segs, mf, pf) || aliasAction(graph, mf, bf, pf, obj, segs)) ||
    foreignSighting(graph, mf, pf, obj.id)
  )
    return null
  return {
    id: obj.id,
    holds: htmlReadbackHolds(graph, bf, pf, bfSegs, obj.id),
    collection: false,
  }
}
/**
 * C10V3-RC3: a write probe on ONE static action segment of an alias route ({@link addressesByAlias}) of the created object page
 * (`/partners/requests/352` -> `POST /requests/352/cancelation`): the `302` / `303` `Location` is that `<collection>/<id>` page,
 * the before-read reads it, and the host orders the before-read before the probe (the after-read: {@link htmlReadbackHolds}).
 */
function aliasAction(
  g: EvidenceFactGraph,
  mf: FactExchange,
  bf: FactExchange,
  pf: FactExchange,
  o: PrgObject,
  segs: readonly string[],
): boolean {
  const loc = exchangeNamesCreatedLocation(mf)?.target.pathname
  return (
    loc !== undefined &&
    o.segments.length === o.index + 1 &&
    sameSegments(pathSegments(loc), o.segments) &&
    sameSegments(pathSegments(bf.pathAndQuery), o.segments) &&
    segs.length === segs.indexOf(o.id) + 2 &&
    addressesByAlias(g, mf, o, segs) &&
    hostOrder(g)(bf, pf)
  )
}

/** `f`'s lossless decoded query pairs through its sealed evidence view, or null (unsealed / undecodable / contradicted). */
function sealedQueryPairs(f: FactExchange): readonly (readonly [string, string])[] | null {
  const s = sealedRef(f),
    q = s?.v.queryPairs(s.r)
  return q?.ok ? q.value : null
}

/** The {@link plantedRowPk} input: the PRG binding input plus the mint ledger and the write probe's mutation canary. */
type PlantedRowInput = PrgBindingInput & {
  readonly hostMintLedger: readonly PlantedRowMint[]
  readonly mutationCanary?: string
}

/**
 * SWEEP2-PLANT-ROW-PK-CUSTODY / C99 M1: a `victim_seed`'s host-planted row pk, the last-resort object id of an id-less
 * HTML / non-JSON record (after any in-round create id). Null on any doubt (pure wire facts only):
 *   1. another ledger record names the same `(table, pk)` row ({@link plantedRowIdentity}; another table's equal pk is no clash
 *      by itself, it is settled on the wire by 3);
 *   2. composite page: the owner anchor, the probe or the write's readback may carry ANY other ledger canary (planted or
 *      wire-minted), or its sealed body is unobservable (truncated / unsealed);
 *   3. template exclusivity: an exchange on the anchor's origin + template ({@link templateMates}) may carry another planted
 *      table's canary;
 *   4. sibling-pk exclusivity: an exchange there addressing another terminal pk may carry this mint's canary (or, `write`,
 *      the mutation canary);
 *   5. the pk is not the terminal (and only) segment of a >= 2-segment target the anchor and the authenticated probe share
 *      (path + query, only an attested `tenant_ref` scope may swap: {@link scopeSwappedTarget}; `targetsExactObject`), or a
 *      named non-owner principal saw it no later than the probe ({@link foreignSighting}).
 * `read` may also bind a PGT-VOBM-1 query pk or a VOBM-3 parent-tenant slot. WAVE5-L2 `write` binds only the path pk of 5
 * and only with a verified readback of the mutation on the owner's planted row ({@link mutationReadback}). Both may bind a
 * compound `tenant_ref` + parent-container swap ({@link compoundTenantParentSwap}); its short pk is foreign-sighted only on
 * its object surface ({@link foreignSightingOnSurface}: template mates and `<collection>/<pk>` URLs).
 * Invariants 3 and 4 read the route templates of the anchor, the probe (and the readback), and a sibling route wildcards the
 * swapped tenant-scope segments (a third tenant's scoped sibling page is page chrome too).
 */
export function plantedRowPk(
  graph: EvidenceFactGraph,
  w: PlantedRowInput,
  mint: PlantedRowMint,
  anchor: OracleExchangeLike,
): string | null {
  const read = w.mode === 'read'
  const row =
    (read || w.mode === 'write') && mint.purpose === 'victim_seed' ? mint.plantedRow : undefined
  const probe = w.probeExchange,
    af = graph.exchangesById.get(oracleFactId(anchor)),
    pf = graph.exchangesById.get(oracleFactId(probe))
  if (!row || row.pk === '' || !af || !pf || isAnonExchange(probe)) return null
  const pk = row.pk
  const at = (x: OracleExchangeLike, f: FactExchange, terminal = true): boolean =>
    targetSegments(x.path).length >= 2 &&
    (!terminal || terminalOnlySegment(x.path, pk)) &&
    targetsExactObject(x, pk, f, true)
  const swap = (own: readonly string[], prb: readonly string[]) =>
    tenantRefSegmentsMatch(own, prb, af, pf) // C101: J-N1 attested tenant-scope swap only
  const pathBound =
    scopeSwappedTarget(anchor.path, probe.path, swap) && at(anchor, af) && at(probe, pf)
  const readback = read ? null : mutationReadback(graph, w, af, pf)
  if (!read && !readback) return null // WAVE5-L2: a write binds its path pk (or compound swap) + readback only
  const compound =
    pathBound || !at(anchor, af, false) || !at(probe, pf, false)
      ? null
      : compoundSwap(
          graph,
          af,
          pf,
          pk,
          read ? 'read' : 'write',
          readback ? [readback] : [],
          mint.canary,
        )
  if (!read && !pathBound && !compound) return null
  const qk = read ? queryPkKey(af, pf, pk, sealedQueryPairs) : null // PGT-VOBM-1: `?<key>=<pk>`
  const denials =
    qk === null
      ? null
      : queryPkWitnesses(graph.exchanges, af, pf, qk, qPorts(graph, mint.canary, pk))
  const nest =
    pathBound || denials || compound
      ? null
      : parentTenantSwapSlot(graph.exchanges, af, pf, pk, ptPorts(graph, mint.canary, pk))
  if (!pathBound && !denials && !nest && !compound) return null // VOBM-3: `/<tenantRef>/…/<pk>/<tail>` slot
  const idSlot = nest?.idIndex ?? compound?.idIdx ?? null
  const slot = (e: FactExchange) =>
    qk !== null
      ? queryPkValue(e, qk, sealedQueryPairs)
      : idSlot !== null
        ? (targetSegments(e.pathAndQuery)[idSlot] ?? null)
        : terminalSegment(e.pathAndQuery)
  const others = w.hostMintLedger.filter(r => r.canary !== mint.canary)
  const id = plantedRowIdentity(row)
  if (others.some(r => r.plantedRow !== undefined && plantedRowIdentity(r.plantedRow) === id))
    return null
  const pages = readback ? [af, pf, readback] : [af, pf]
  const composite = (f: FactExchange): boolean =>
    responseText(f) === null || others.some(r => responseMayCarry(f, r.canary))
  if (pages.some(composite)) return null
  const carries = (e: FactExchange, c: string): boolean =>
    requestContainsLiteral(e, c) || responseMayCarry(e, c)
  const foreignTable = others.filter(
    r => r.plantedRow !== undefined && r.plantedRow.table !== row.table,
  )
  const scope = nest
    ? new Set([nest.tenantIndex, nest.idIndex])
    : compound
      ? new Set([compound.tIdx, compound.idIdx, ...(compound.pIdx === null ? [] : [compound.pIdx])])
      : swappedSegments(anchor.path, probe.path) // a third tenant's scope is a sibling too
  const mates = [...new Set(pages.flatMap(f => templateMates(graph.exchanges, f, scope)))]
  const owned = [mint.canary, ...(readback && w.mutationCanary ? [w.mutationCanary] : [])]
  if (mates.some(e => foreignTable.some(r => carries(e, r.canary)))) return null
  if (mates.some(e => slot(e) !== pk && owned.some(c => carries(e, c)))) return null
  if (compound) {
    const collection = targetSegments(af.pathAndQuery)[compound.idIdx - 1]!
    const surface = { mates, collection }
    return foreignSightingOnSurface(graph, af, pf, pk, surface, compound.witnesses) ? null : pk
  }
  return foreignSighting(graph, af, pf, pk, denials ?? undefined) ? null : pk
}

/**
 * WAVE5-L2: the verified readback of a `write` probe's mutation on the owner's planted row, else null. The probe is a
 * non-read whose request carries the mutation canary, host-ordered after the anchor; the after-read is an owner
 * ({@link sameOwner} with the anchor) substantive 2xx read of the anchor's exact origin and target, host-ordered after the
 * probe, whose sealed response carries the mutation canary the anchor may not carry. No exchange but the probe sent that
 * canary and no third principal (neither the owner nor the prober) was ever served it, so only the probe's write put it on
 * principal_b's row.
 */
function mutationReadback(
  graph: EvidenceFactGraph,
  w: PlantedRowInput,
  af: FactExchange,
  pf: FactExchange,
): FactExchange | null {
  const mut = w.mutationCanary,
    a = w.afterReadExchange,
    rf = a && graph.exchangesById.get(oracleFactId(a)),
    before = hostOrder(graph)
  if (!mut || !rf || pf.isReadOperation || !requestContainsLiteral(pf, mut)) return null
  const verified =
    sameOwner(rf, af) &&
    before(af, pf) &&
    before(pf, rf) &&
    rf.isReadOperation &&
    isSubstantiveSuccess(rf) &&
    rf.origin === af.origin &&
    rf.pathAndQuery === af.pathAndQuery &&
    responseCarries(rf, mut) &&
    !responseMayCarry(af, mut) &&
    !graph.exchanges.some(
      e =>
        (e !== pf && requestContainsLiteral(e, mut)) ||
        (!sameOwner(e, af) && !sameOwner(e, pf) && exchangeMentions(e, mut, 'response')),
    )
  return verified ? rf : null
}

/**
 * WAVE5-L2 query-addressed PRG id (`read`): the probe carries the server-minted PRG id `o.id` (a small int included) as the
 * ONE whole value of a query parameter of any route ({@link queryPkKey}: never a path segment, no stray copy), corroborated
 * ONLY by the PGT-VOBM-1 third-tenant control ({@link queryPkWitnesses}): an owner lineage readback echoing the canary
 * ({@link ownerReads}), host-ordered before the probe, shares the probe's exact bound target; a named third tenant is
 * refused that target while served the same route with only that value changed; no outsider was served it. No other named
 * principal saw the id ({@link foreignSighting}, the denial witnesses exempt). A missing or succeeding third-tenant control,
 * or a same-tenant (peer) probe, fails closed.
 */
function prgQueryPkBound(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  o: PrgObject,
  canary: string,
): boolean {
  const before = hostOrder(graph)
  return ownerReads(mf, o.lineage, canary).some(({ f }) => {
    const key = before(f, pf) ? queryPkKey(f, pf, o.id, sealedQueryPairs) : null
    const denials =
      key === null
        ? null
        : queryPkWitnesses(graph.exchanges, f, pf, key, qPorts(graph, canary, o.id))
    return denials !== null && !foreignSighting(graph, mf, pf, o.id, denials)
  })
}

/** PGT-VOBM-1: the {@link queryPkWitnesses} wire predicates over `graph` for victim `canary` / object `pk`. */
const qPorts = (
  graph: EvidenceFactGraph,
  canary: string,
  pk: string,
): QueryPkPorts<FactExchange> => ({
  sameOperation: (claim, cited) =>
    bindEvidence([
      operationRequirement(claim, cited),
      { dimension: 'origin', claim: claim.origin, citation: cited.origin },
    ]).bound,
  queryPairs: sealedQueryPairs,
  before: hostOrder(graph),
  principal: f => {
    const [n, t] = [normStr(f.actorPersona), normStr(f.tenant)]
    return n && isNamedTenant(n) && isNamedTenant(t) ? [n, t] : null
  },
  denied: f =>
    isHttpDeniedOrNotFound(f.status) &&
    foldStatus(f.status).kind !== 'unauthenticated' && // a 401 is a credential refusal (logout / expiry), never pk-specific
    !responseMayCarry(f, canary) &&
    !exchangeMentions(f, pk, 'response', boundedContains),
  ok: f => isHttp2xx(f.status),
  served: f =>
    isSubstantiveSuccess(f) && !requestContainsLiteral(f, canary) && !responseMayCarry(f, canary),
})
/** {@link compoundTenantParentSwap} over `graph` for victim `canary` / object `pk` ({@link ptPorts} + refusal / segment shape). */
function compoundSwap(
  g: EvidenceFactGraph,
  af: FactExchange,
  pf: FactExchange,
  pk: string,
  mode: CompoundSwapMode,
  span: readonly FactExchange[],
  canary: string,
) {
  return compoundTenantParentSwap(g.exchanges, af, pf, pk, mode, span, swapPorts(g, canary, pk))
}
/** The {@link CompoundSwapPorts} over `g` for victim `canary` / object `pk` ({@link ptPorts} + refusal / segment shape). */
const swapPorts = (
  g: EvidenceFactGraph,
  canary: string,
  pk: string,
): CompoundSwapPorts<FactExchange> => ({
  ...ptPorts(g, canary, pk),
  refused: f =>
    isHttpDeniedOrNotFound(f.status) &&
    foldStatus(f.status).kind !== 'unauthenticated' &&
    !responseMayCarry(f, canary),
  idSegment: isIdSegment,
  staticSegment: s => isStaticTail([s]),
})
/** VOBM-3: {@link qPorts} plus the {@link parentTenantSwapSlot} surface, anonymous-refusal, commit and tenant-ref ports. */
const ptPorts = (
  g: EvidenceFactGraph,
  canary: string,
  pk: string,
): ParentTenantPorts<FactExchange> => ({
  ...qPorts(g, canary, pk),
  sameTarget: (claim, cited) =>
    bindEvidence([
      operationRequirement(claim, cited),
      { dimension: 'origin', claim: claim.origin, citation: cited.origin },
    ]).bound && claim.pathAndQuery === cited.pathAndQuery,
  sameSurface: (a, b) =>
    bindEvidence([{ dimension: 'origin', claim: a.origin, citation: b.origin }]).bound &&
    a.method === b.method &&
    a.transport === b.transport,
  anonRefused: f => f.isAnonymous && isHttpDeniedOrNotFound(f.status),
  mayCommit: mutationMayHaveCommitted,
  spells: (s, t) => normStr(s) === t,
})

/** `tenancy_canary`'s bound victim object id plus the ids kept for its downstream veto gates. */
export interface AnchorBinding {
  readonly id: string | null
  readonly vetoIds: readonly string[]
  readonly extraIds: readonly string[]
  /**
   * FIX-C10V17-P0-4B: `b10a_listing` = a listing probe bound a path-addressed FK. GEN10-W2: `own_id_alias` = a read
   * probe addressing an own-ID alias of `id` ({@link withOwnIdAlias}). Both need the B10a audience witness.
   */
  readonly audience: 'exact' | 'b10a_listing' | 'own_id_alias'
}

/**
 * GEN10-W2: `bound` widened by the read probe's own-ID alias of its id (a URL slug or second own id), when the probe
 * does not address the id itself and its data never lists the canary: the alias joins `vetoIds` and `ownIds` (the
 * victim-issued handle exemptions) and the audience becomes `own_id_alias`. The alias binds only through the k2
 * {@link bindOwnIdAlias} over ONE sealed view of the fact pool (`anchor` = the owner's co-observing exchange; an
 * unsealable fact fails closed) and never when a prior-run exchange sighted it (`timelineSightedValue`, veto polarity).
 * `closed` (baseline / unauth / peer rounds) and any doubt keep `bound` unchanged.
 */
export function withOwnIdAlias(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  anchor: OracleExchangeLike,
  closed: boolean,
  bound: AnchorBinding,
): AnchorBinding & { readonly ownIds: readonly string[] } {
  const alias = closed ? null : ownIdAliasOf(graph, input, anchor, bound)
  const ownIds = bound.id === null ? [] : [bound.id]
  return alias === null
    ? { ...bound, ownIds }
    : {
        ...bound,
        vetoIds: [...bound.vetoIds, alias],
        audience: 'own_id_alias',
        ownIds: [...ownIds, alias],
      }
}

function ownIdAliasOf(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  anchor: OracleExchangeLike,
  bound: AnchorBinding,
): string | null {
  const { probeExchange: probe, victimCanary: canary } = input
  const pf = graph.exchangesById.get(oracleFactId(probe)),
    af = graph.exchangesById.get(oracleFactId(anchor)),
    id = bound.id
  if (input.mode !== 'read' || bound.audience !== 'exact' || id === null || !pf || !af) return null
  // P0 fix-forward: the B10a post-probe denial scopes the alias audience only if the probe could not itself have
  // changed the object (e.g. a one-time-code redemption consuming the alias); state-changing or overridden verbs never bind.
  if (!isReplaySafeReadMethod(pf.method) || isMethodOverridden(pf)) return null
  if (targetsExactObject(probe, id, pf, true) || canaryMayBeListed(responseLeaf(pf), canary))
    return null
  const view = sealFactTranscript(graph.exchanges.map(f => ({ ...f, status: f.status ?? 0 })))
  const ledger = view ? graph.exchanges.map(f => sightingExchange(view, f)) : []
  const owner = view && sightingExchange(view, af),
    prober = view && sightingExchange(view, pf)
  if (!view || !owner || !prober || ledger.some(r => r === null)) return null
  const rows = ledger.filter((r): r is NonNullable<typeof r> => r !== null)
  const edge = bindOwnIdAlias({ view, ledger: rows, owner, probe: prober, canonical: id, canary })
  if (edge.kind !== 'alias_bound') return null
  return timelineSightedValue(input.priorRunGrants ?? [], edge.alias, () => true)
    ? null
    : edge.alias
}
