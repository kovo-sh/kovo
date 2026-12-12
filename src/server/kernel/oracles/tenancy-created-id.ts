/**
 * R3-05 W10: structural created-object id for NON-ECHOING victim setup creates (`tenancy_canary` read mode), e.g.
 * `POST /api/groups {name: <canary>}` -> `{groupId: 8}`. Returns `null` on any doubt:
 *   - the anchor is a 2xx non-read whose request carries the canary and whose stripped plain-object response root
 *     does NOT (echoing responses stay on the innermost-object walk);
 *   - the anchor template ends in a static collection segment (a create, never an update of `/{param}`);
 *   - candidates are ROOT scalars keyed `id|uid|uuid` or `<collection>` + `id|uid|uuid` (segment or singular), so
 *     parent foreign keys and bearer-style `key` fields never qualify;
 *   - a candidate must be an unambiguous probe segment directly after the created collection segment (never a
 *     numeric coincidence with a parent/other-collection segment), and exactly one distinct value may remain;
 *   - C54 M3: an empty / non-JSON body falls back to the single `Location`-named child id (`tenancy-location-id.ts`:
 *     non-reflected by the create request, first appearance in the transcript); JSON bodies never consult `Location`.
 *   - server-rendered PRG (`prgCreatedObject`): a `302` / `303` naming `/edit/4/?language=en` (or, 1a, a collection plus one
 *     fresh id-addressed show page) binds through the owner's own later HTML / text readback on the create's credential
 *     lineage; read probes address it by path, by a query-carried id (1c) or by a tenant selector (1b), J-N1 `tenant_ref`
 *     path prefixes swap, and `write` (J-N1b) holds the mutation canary in the owner's later HTML readback.
 *   - J-N2: an HTML / text victim-seed before-read binds its one shared templated id segment (`htmlSeedPathBinding`).
 * Every later `tenancy_canary` gate still runs on the bound id.
 */
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
} from '../support/typed-outcome.ts'
import { precedes } from '../support/host-window.ts'
import { ID_KEY_RE, stripErrorSubtrees, targetsExactObject } from './tenancy-secondary-fk.ts'
import {
  PUBLIC_TENANTS,
  ambiguousTarget,
  boundedContains,
  isNamedTenant,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  type OracleExchangeLike,
} from './tenancy-visibility.ts'
import {
  echoedCreateBinding,
  objectBoundCanary,
  responseLeaf,
  subtreeContainsCanary,
  tenantRefPathMatch,
  tenantRefSegmentsMatch,
} from './tenancy-context-swap.ts'
import {
  PRG_STATIC_SEGMENT_RE,
  exchangeMentions,
  extractPrgRedirectId,
  extractServerMintedLocationId,
  idSeenBefore,
  isChildOfPostPath,
} from './tenancy-location-id.ts'
import {
  ownerExclusiveDenials,
  pathSegments,
  sameOwner,
  sameSegments,
} from './tenancy-peer-denial-witness.ts'

const STATIC_SEGMENT_RE = /^[A-Za-z][A-Za-z0-9_-]*$/
const ID_SUFFIXES: readonly string[] = ['id', 'uid', 'uuid']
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
/** Empty / non-JSON create body: the only create whose id may come from `Location` (any parsed JSON stays on root keys). */
function isNonJsonCreate(f: FactExchange): boolean {
  const leaf = responseLeaf(f)
  return leaf === undefined || leaf === null
}
/**
 * Server-minted id candidates of a non-echoing create: root id-keyed scalars of a 2xx plain-object JSON body, or, ONLY for an
 * empty / non-JSON body that does not echo the canary, the single `Location`-named child id (`extractServerMintedLocationId`).
 */
function createdIdCandidates(
  anchorFact: FactExchange,
  keys: ReadonlySet<string>,
  victimCanary: string,
  priorExchanges: readonly FactExchange[],
): string[] {
  if (isNonJsonCreate(anchorFact)) {
    if ((anchorFact.responseBody ?? '').includes(victimCanary)) return []
    const id = extractServerMintedLocationId(anchorFact, priorExchanges)
    return id === null ? [] : [id]
  }
  const root = stripErrorSubtrees(responseLeaf(anchorFact))
  if (!isHttp2xx(anchorFact.status) || !isRec(root) || subtreeContainsCanary(root, victimCanary))
    return []
  const out: string[] = []
  for (const [k, v] of Object.entries(root)) {
    if (!keys.has(normKey(k))) continue
    if (typeof v === 'string') out.push(v)
    else if (typeof v === 'number' && Number.isSafeInteger(v)) out.push(String(v))
  }
  return out
}

/**
 * The single created-object id of a non-echoing victim create that the probe addresses by exact path segment, else null.
 * `priorExchanges` (e.g. the whole graph) feeds the `Location` path's first-appearance custody veto.
 */
export function createdObjectIdForProbe(
  anchorFact: FactExchange,
  probe: OracleExchangeLike,
  probeFact: FactExchange,
  victimCanary: string,
  priorExchanges: readonly FactExchange[],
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
  const bound = new Set<string>()
  for (const id of createdIdCandidates(anchorFact, keys, victimCanary, priorExchanges)) {
    if (!id || PUBLIC_TENANTS.has(id.toLowerCase()) || !segs.includes(id)) continue
    if (targetsExactObject(probe, id, probeFact, true)) bound.add(id)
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
 * unless the victim mint is a same-principal non-echoing create binding exactly one id (above); before-read, probe and after-read share
 * one query-free path whose only non-static segment is that id, with a static tail; neither readback request carries a canary; and
 * both readbacks are array-free JSON objects whose id-keyed scalars all equal it. Every later `tenancy_canary` gate still runs.
 */
export function createdParentSubresourceId(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: {
    readonly mode: string
    readonly victimCanary: string
    readonly mutationCanary?: string
    readonly probeExchange: OracleExchangeLike
    readonly beforeReadExchange?: OracleExchangeLike
    readonly afterReadExchange?: OracleExchangeLike
  },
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
  if (!(mf.seq < bf.seq) || !bf.isReadOperation || !af.isReadOperation) return null
  if (
    [b, a].some(x => x.path !== p.path) ||
    /[?#]/.test(p.path) ||
    [b, p, a].some(x => Object.keys(x.query ?? {}).length > 0)
  )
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
 * Root-level created-object record carrying `id` and `canary`: a plain JSON object whose own `id|uid|uuid` scalar (or, only when the
 * record has none, a `<collection>` + `id|uid|uuid` scalar) equals `id`, with `canary` in its stripped data subtree. Callers have
 * already required `fact` to be an ok, non-denied outcome (`tenancy_canary` anchor / after-read gates).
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
 * A bound W10 created-object id; `holds` checks a readback record is that created object carrying a canary. `collection`: the
 * read probe never addresses the object by path but lists it (a tenant-selector or query-carried id probe), so
 * `tenancy_canary` judges it as a collection read (B10a audience witness: a named third tenant's denial on the exact
 * request plane, no outsider served the canary).
 */
export interface CreatedObjectBinding {
  readonly id: string
  readonly holds: (fact: FactExchange, id: string, canary: string) => boolean
  readonly collection: boolean
}
/**
 * R3-05 W10 created-object binding of the victim mint for `tenancy_canary`. `read`: the mint is the anchor create and the id is
 * `createdObjectIdForProbe`. `write`/`delete`: the victim before-read and the cross-tenant probe must address that created object
 * itself: one query-free path (J-N1 `tenant_ref`-equivalent, {@link tenantRefPathMatch}) whose LAST segment (and only occurrence) is the id, directly after the created collection
 * segment; the mint is the same persona + tenant as the before-read and precedes it; the before-read is a read whose root record
 * carries the id and the victim canary (`createdRecordHolds`). Sub-resource tails stay on `createdParentSubresourceId`. Callers
 * exclude peer / unauthenticated claims; every later `tenancy_canary` gate still runs on the bound id. A canary-ECHOING create
 * (never a W10 candidate) binds only through the structural root-scalar binding (`echoedCreateBinding`); an HTML / text
 * victim-seed before-read binds last through its shared template id segment ({@link htmlSeedPathBinding}).
 * C62 `peer` (same-tenant) claims bind only a server-DECLARED created id (JSON root id, a `Location` id whose probe
 * record holds the canary, the echoed root scalar): an owner HTML page showing the canary may be a team-visible view
 * served to every member (R3-05 review), so the PRG / HTML-seed bindings never apply to peers, except a PRG `read` with an
 * owner-exclusive denial witness ({@link ownerExclusiveDenials}, COHORT-B-N3-HTML-PEER).
 */
export function createdObjectBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: Parameters<typeof nonEchoingCreatedBinding>[2],
  peer: boolean,
): CreatedObjectBinding | null {
  const asObject = (e: ReturnType<typeof echoedCreateBinding>) => e && { ...e, collection: false }
  return (
    nonEchoingCreatedBinding(graph, mintKey, w, peer) ??
    asObject(echoedCreateBinding(graph, mintKey, w)) ??
    (peer ? null : htmlSeedPathBinding(graph, mintKey, w))
  )
}
function nonEchoingCreatedBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput & {
    readonly mode: string
    readonly beforeReadExchange?: OracleExchangeLike
  },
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
    const id = createdObjectIdForProbe(mf, p, pf, w.victimCanary, graph.exchanges)
    // A JSON probe stays on the record-owned binding; only a non-JSON (HTML / text) probe may bind via the PRG readback.
    if (id !== null && !(viaLocation && !holds(pf, id, w.victimCanary))) return bound(id)
    return prgHtmlReadBinding(graph, mf, pf, w, peer)
  }
  const prgWrite =
    !peer && w.mode === 'write' && viaLocation ? prgHtmlWriteBinding(graph, mf, pf, w) : null
  if (prgWrite) return prgWrite
  const bf = b && graph.exchangesById.get(oracleFactId(b))
  if (
    (w.mode !== 'write' && w.mode !== 'delete') ||
    !b ||
    !bf ||
    normStr(mf.actorPersona) !== normStr(bf.actorPersona) ||
    normStr(mf.tenant) !== normStr(bf.tenant) ||
    !(mf.seq < bf.seq) ||
    !bf.isReadOperation ||
    !tenantRefPathMatch(b.path, p.path, bf, pf) ||
    [b, p].some(x => Object.keys(x.query ?? {}).length > 0)
  )
    return null
  const id = createdObjectIdForProbe(mf, p, pf, w.victimCanary, graph.exchanges),
    segs = pathSegments(p.path)
  return bound(
    id &&
      segs.indexOf(id) === segs.length - 1 &&
      targetsExactObject(b, id, bf, true) &&
      holds(bf, id, w.victimCanary)
      ? id
      : null,
  )
}

/** The `tenancy_canary` input fields the server-rendered PRG / HTML bindings read (the raw broker transcript). */
interface PrgBindingInput {
  readonly victimCanary: string
  readonly victimSetupExchange?: OracleExchangeLike
  readonly attackerBaselineExchange?: OracleExchangeLike
  readonly probeExchange: OracleExchangeLike
  readonly afterReadExchange?: OracleExchangeLike
  readonly transcript?: readonly OracleExchangeLike[]
}
const setsCookie = (f: FactExchange): boolean =>
  Object.keys(f.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')
/**
 * The owner's exchanges after `mint` on its credential lineage, in `seq` order: same persona + tenant, each carrying a broker
 * credential fingerprint equal to the previous one, or changed right after a host-observed `Set-Cookie` on it (a cookie-store
 * session re-issued per response). The walk stops at the first missing fingerprint or unattested change (fail closed).
 */
function lineageAfter(
  graph: EvidenceFactGraph,
  mint: FactExchange,
  raw: readonly OracleExchangeLike[],
): FactExchange[] {
  const seen = new Set<string>(),
    chain: { readonly f: FactExchange; readonly fp: string }[] = []
  for (const x of raw) {
    const k = oracleFactId(x),
      f = graph.exchangesById.get(k)
    if (!f || seen.has(k) || f.seq < mint.seq || !sameOwner(f, mint)) continue
    seen.add(k)
    chain.push({ f, fp: normStr(x.credentialFingerprint) })
  }
  chain.sort((a, b) => a.f.seq - b.f.seq)
  if (chain[0]?.f !== mint || !chain[0].fp || chain[1]?.f.seq === mint.seq) return []
  const out: FactExchange[] = []
  for (let i = 1; i < chain.length; i++) {
    const prev = chain[i - 1]!,
      cur = chain[i]!
    if (!cur.fp || (cur.fp !== prev.fp && !setsCookie(prev.f))) break
    out.push(cur.f)
  }
  return out
}
const isNonJsonText = (f: FactExchange): boolean => isNonJsonCreate(f) && !!f.responseBody
const isStaticTail = (segs: readonly string[]): boolean =>
  segs.every(s => PRG_STATIC_SEGMENT_RE.test(s))
/** A digit-bearing, dot- and escape-free id path segment (the `extractPrgRedirectId` id shape). */
const isIdSegment = (s: string): boolean => /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(s) && /\d/.test(s)
/** A server-rendered PRG create's object: its id and the owner-readback path segments addressing it (`segments[index] === id`). */
interface PrgObject {
  readonly id: string
  readonly segments: readonly string[]
  readonly index: number
  readonly lineage: readonly FactExchange[]
  readonly at: FactExchange
}
type OwnerReadback = { readonly f: FactExchange; readonly segs: string[] }
/**
 * Server-rendered PRG created object, else null. The victim mint carries the canary in its request, has no JSON body and no
 * canary in its own response, and either
 *   - its `302` / `303` names a fresh server-minted id ({@link extractPrgRedirectId}) whose exact `Location` path the owner
 *     reads back, or
 *   - (1a) its `Location` names a digit-free collection ({@link collectionLocationObject}) and the owner reads back exactly
 *     one fresh id-addressed show path below it.
 * Either readback is a later owner exchange on the create's credential lineage ({@link lineageAfter}), never the FIRST one
 * after the redirect (a failed create can replay its flashed form input there): a substantive 2xx `ok` read on the create's
 * origin, with a non-JSON (HTML / text) body echoing the canary and a request that never carries it; no other persona / tenant
 * sent the canary before that readback.
 */
function prgCreatedObject(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  w: PrgBindingInput & { readonly beforeReadExchange?: OracleExchangeLike },
): PrgObject | null {
  const c = w.victimCanary,
    opt = [w.victimSetupExchange, w.beforeReadExchange, w.afterReadExchange]
  if (!isNonJsonCreate(mf) || (mf.responseBody ?? '').includes(c) || !requestContainsLiteral(mf, c))
    return null
  const raw = [...opt.filter(x => x !== undefined), ...(w.transcript ?? [])]
  const lineage = lineageAfter(graph, mf, raw)
  const reads: OwnerReadback[] = lineage.flatMap((f, i) =>
    i > 0 &&
    f.origin === mf.origin &&
    f.isReadOperation &&
    isSubstantiveSuccess(f) &&
    !/[%#]/.test(f.pathAndQuery.split('?')[0]!) &&
    isNonJsonText(f) &&
    f.responseBody!.includes(c) &&
    !requestContainsLiteral(f, c)
      ? [{ f, segs: pathSegments(f.pathAndQuery) }]
      : [],
  )
  const prg = extractPrgRedirectId(mf, graph.exchanges),
    at = prg && reads.find(r => sameSegments(r.segs, prg.segments))
  const obj = prg ? (at ? { ...prg, at: at.f } : null) : collectionLocationObject(graph, mf, reads)
  if (
    !obj ||
    PUBLIC_TENANTS.has(obj.id.toLowerCase()) ||
    graph.exchanges.some(
      e => e.seq < obj.at.seq && !sameOwner(e, mf) && requestContainsLiteral(e, c),
    )
  )
    return null
  return { id: obj.id, segments: obj.segments, index: obj.index, lineage, at: obj.at }
}
/**
 * 1a: a PRG create whose `302` / `303` `Location` names a collection (same-origin, single, fragment / escape free, only
 * digit-free static segments). Binds the ONE distinct id among the owner's qualifying lineage readbacks of an id-addressed
 * show path below it (the `Location` segments, one digit-bearing id segment, then only digit-free static segments), under the
 * same whole-token custody as {@link extractPrgRedirectId}: the create request never names the id, and no exchange recorded at
 * or before the create mentions it ({@link idSeenBefore}: URL targets only when the collection is the `POST` path itself; an
 * existing object's page echoing the new canary in a sidebar is not the created object).
 */
function collectionLocationObject(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  reads: readonly OwnerReadback[],
): { id: string; segments: readonly string[]; index: number; at: FactExchange } | null {
  if (
    mf.transport !== 'rest' ||
    mf.method.toUpperCase() !== 'POST' ||
    mf.isReadOperation ||
    mf.hasTypedDenialError ||
    !exchangeIsPostRedirectGet(mf)
  )
    return null
  const loc = exchangeNamesCreatedLocation(mf),
    path = loc?.target.pathname ?? ''
  if (!loc || loc.target.hash !== '' || path.includes('%') || path.includes('//')) return null
  const base = path.split('/').filter(Boolean),
    n = base.length
  if (n === 0 || !isStaticTail(base)) return null
  const hits = reads.filter(
    r =>
      r.segs.length > n &&
      sameSegments(r.segs.slice(0, n), base) &&
      isIdSegment(r.segs[n]!) &&
      isStaticTail(r.segs.slice(n + 1)),
  )
  const hit = hits[0]
  if (!hit || new Set(hits.map(h => h.segs[n])).size !== 1) return null
  const id = hit.segs[n]!
  const earlier = idSeenBefore(
    mf,
    graph.exchanges,
    id,
    isChildOfPostPath(loc.request.pathname, hit.segs, n),
  )
  return earlier || exchangeMentions(mf, id, 'request', boundedContains)
    ? null
    : { id, segments: hit.segs, index: n, at: hit.f }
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
 * COHORT-B-N2 cross-surface alias: the probe path addresses `o.id` under ANOTHER digit-free static prefix than the owner's
 * readback path (`/partners/requests/42` -> `/requests/42/cancelation/new`). The owner prefix before the id is the create's
 * server-attested collection (the `POST` path itself, or the 1a collection `Location`), so a verb segment
 * (`/items/edit/42`) never stands in for it, and the probe prefix only adds or drops LEADING namespace segments: the shorter
 * prefix is the other's tail (an equal id under another collection, `/invoices/edit/42`, is a different object). Every other
 * probe segment is digit-free static (so the id is the probe's only id segment). Neither path may spell any named tenant
 * attested in the graph: a `tenant_ref`-scoped route only swaps under J-N1 ({@link addressesByPath}), and a third tenant's
 * prefix is a different object. Callers add the {@link foreignSighting} veto.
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
    (sameSegments(pathSegments(mf.pathAndQuery), coll) ||
      (loc !== undefined && sameSegments(pathSegments(loc), coll))) &&
    sameSegments(coll.slice(-n), segs.slice(k - n, k)) &&
    isStaticTail(segs.slice(0, k)) &&
    isStaticTail(segs.slice(k + 1)) &&
    ![...o.segments, ...segs].some(s => tenants.has(normStr(s)))
  )
}
/** Decoded query parameters of a recorded request target; null on a repeated key (ambiguous, fail closed). */
function queryParams(f: FactExchange): Map<string, string> | null {
  const out = new Map<string, string>(),
    q = f.pathAndQuery.split('#')[0]!.split('?').slice(1).join('?')
  for (const [k, v] of new URLSearchParams(q)) {
    if (out.has(k)) return null
    out.set(k, v)
  }
  return out
}
/**
 * The single query parameter that separates the probe from the prober's own canary-free baseline of the same request target
 * (same persona + tenant, bound decoded operation and origin, exact path and body; recorded after the create and before the
 * probe), else null.
 */
function baselineQueryDelta(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  w: PrgBindingInput,
): { readonly value: string; readonly base: string | undefined } | null {
  const b = w.attackerBaselineExchange,
    bf = b && graph.exchangesById.get(oracleFactId(b))
  const sameTarget =
    !!bf &&
    bindEvidence([operationRequirement(pf, bf)]).bound &&
    sameSegments(pathSegments(bf.pathAndQuery), pathSegments(pf.pathAndQuery))
  if (
    !bf ||
    !sameTarget ||
    bf === pf ||
    !sameOwner(bf, pf) ||
    !(mf.seq < bf.seq && bf.seq < pf.seq) ||
    !bf.isReadOperation ||
    !pf.isReadOperation ||
    (bf.requestBody ?? '') !== (pf.requestBody ?? '') ||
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
/** The query value carries `id` as exactly one whole token beside only digit-free static words (`42`, `id 42`, `id:42`). */
function carriesIdToken(value: string, id: string): boolean {
  const toks = value.split(/[\s,;:|]+/).filter(Boolean)
  return (
    toks.filter(t => t === id).length === 1 &&
    toks.every(t => t === id || PRG_STATIC_SEGMENT_RE.test(t))
  )
}
/**
 * Server-rendered PRG created-object binding for a `read` probe, else null. The probe is a non-JSON (HTML / text) response on
 * the create's origin over the bound {@link prgCreatedObject}, and either
 *   - addresses the id by path ({@link addressesByPath}; J-N1 `tenant_ref`-equivalent prefix), or
 *   - (COHORT-B-N2) addresses it on a cross-surface alias route ({@link addressesByAlias}) and no named non-owner tenant
 *     mentioned the id before the probe ({@link foreignSighting}), or
 *   - (`collection`) sits on the object's collection route ({@link onCollectionRoute}) and differs from the prober's own
 *     canary-free baseline ({@link baselineQueryDelta}) in ONE query parameter that either (1c) carries the created id as a
 *     whole token absent from the baseline value, or (1b) selects the owner's declared `tenant_ref` where the baseline named
 *     none or the prober's own; a tenant-selector probe never names the id.
 * Every later `tenancy_canary` gate still runs; a `collection` binding faces the B10a collection audience witness.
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
  const deny =
    obj && peer ? ownerExclusiveDenials(after(graph, mf, pf), graph.exchanges, pf, obj, w) : null
  if (!obj || (peer && !deny)) return null
  const segs = pathSegments(p.path),
    seen = () => foreignSighting(graph, mf, pf, obj.id, deny ?? new Set()),
    read = (collection: boolean) => ({ id: obj.id, holds: () => false, collection })
  if (addressesByPath(obj, segs, mf, pf)) return peer && seen() ? null : read(false)
  if (addressesByAlias(graph, mf, obj, segs)) return seen() ? null : read(false)
  const d =
    !peer && onCollectionRoute(obj, segs, mf, pf) ? baselineQueryDelta(graph, mf, pf, w) : null
  if (!d) return null
  if (carriesIdToken(d.value, obj.id) && !boundedContains(d.base ?? '', obj.id)) return read(true)
  const selectsOwner =
    normStr(d.value) === normStr(mf.tenant) &&
    (d.base === undefined || normStr(d.base) === normStr(pf.tenant))
  return selectsOwner && !targetsExactObject(p, obj.id, pf) ? read(true) : null
}
/**
 * J-N1b: an HTML / text after-read holds the probing persona's mutation canary: an owner (persona + tenant of `owner`)
 * substantive 2xx read recorded after the probe, on the owner path `segments` and origin, whose non-JSON body echoes the
 * canary; no exchange of the owner's tenant ever sent that canary (a self-submit or its flash replay is not the probe's write),
 * and no principal other than the owner and the prober (anon, a third tenant) was served it (a public / cross-tenant feed
 * echoing the prober's own edit is not a write to the owner's object).
 */
/**
 * A named-tenant principal other than the owner (persona + tenant) mentioned `id` before the probe: the prober's own same-id
 * object is not the owner's, and (C62 peer) a same-tenant prober that already saw the id was already entitled to it.
 */
const foreignSighting = (
  g: EvidenceFactGraph,
  owner: FactExchange,
  pf: FactExchange,
  id: string,
  denials: ReadonlySet<FactExchange> = new Set(),
) =>
  g.exchanges.some(
    e =>
      e.seq < pf.seq &&
      !denials.has(e) &&
      isNamedTenant(normStr(e.tenant)) &&
      !sameOwner(e, owner) &&
      exchangeMentions(e, id, 'all', boundedContains),
  )
/** Host-ordered exchanges recorded after the create `mf` and before the probe `pf` (`precedes`: never by `seq` alone). */
const after = (g: EvidenceFactGraph, mf: FactExchange, pf: FactExchange) =>
  g.exchanges.filter(e => precedes(mf, e) && precedes(e, pf))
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
    f.seq > pf.seq &&
    f.origin === owner.origin &&
    f.isReadOperation &&
    isSubstantiveSuccess(f) &&
    isNonJsonText(f) &&
    !/[%#]/.test(f.pathAndQuery.split('?')[0]!) &&
    sameSegments(pathSegments(f.pathAndQuery), segs) &&
    f.responseBody!.includes(canary) &&
    !graph.exchanges.some(
      e =>
        (normStr(e.tenant) === normStr(owner.tenant) && requestContainsLiteral(e, canary)) ||
        (!sameOwner(e, owner) && !sameOwner(e, pf) && exchangeMentions(e, canary, 'response')),
    )
/**
 * J-N1b `write` over a server-rendered PRG create: the victim before-read is an owner lineage readback of the bound
 * {@link prgCreatedObject} path echoing the victim canary in a non-JSON body, the cross-tenant write addresses the id by
 * path ({@link addressesByPath}), and no other named tenant mentioned the id before the probe ({@link foreignSighting}: a
 * per-tenant id counter gives the prober its own same-id object). The after-read must hold the mutation canary
 * ({@link htmlReadbackHolds}).
 */
function prgHtmlWriteBinding(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  w: PrgBindingInput & { readonly beforeReadExchange?: OracleExchangeLike },
): CreatedObjectBinding | null {
  const b = w.beforeReadExchange,
    bf = b && graph.exchangesById.get(oracleFactId(b)),
    path = w.probeExchange.path
  if (!bf || ambiguousTarget(path) || path.includes('%') || pf.origin !== mf.origin) return null
  const obj = prgCreatedObject(graph, mf, w)
  if (
    !obj ||
    !obj.lineage.includes(bf) ||
    !sameSegments(pathSegments(bf.pathAndQuery), obj.segments) ||
    !isNonJsonText(bf) ||
    !bf.responseBody!.includes(w.victimCanary) ||
    !addressesByPath(obj, pathSegments(path), mf, pf) ||
    foreignSighting(graph, mf, pf, obj.id)
  )
    return null
  return {
    id: obj.id,
    holds: htmlReadbackHolds(graph, bf, pf, obj.segments, obj.id),
    collection: false,
  }
}
/**
 * J-N2 `write`/`delete` victim-seed binding for an HTML / text before-read (no JSON id record): an owner (mint persona +
 * tenant) substantive 2xx read after the mint, never the owner's FIRST exchange after it (a failed create can replay its
 * flashed input there), whose non-JSON body echoes the victim canary and whose request never carries it.
 * The probe path is its `tenant_ref`-equivalent ({@link tenantRefSegmentsMatch}) path plus only static segments, and the id is
 * the ONE templated (`:param` / `{param}`) segment both share at the same position that is not the owner's `tenant_ref`. No
 * named non-owner tenant mentioned the id before the probe (the prober's own object is never the victim's). The after-read
 * must hold the mutation canary ({@link htmlReadbackHolds}).
 */
function htmlSeedPathBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput & { readonly mode: string; readonly beforeReadExchange?: OracleExchangeLike },
): CreatedObjectBinding | null {
  const b = w.beforeReadExchange,
    p = w.probeExchange,
    mf = graph.exchangesById.get(mintKey),
    bf = b && graph.exchangesById.get(oracleFactId(b)),
    pf = graph.exchangesById.get(oracleFactId(p))
  if (
    (w.mode !== 'write' && w.mode !== 'delete') ||
    !mf ||
    !bf ||
    !pf ||
    !sameOwner(mf, bf) ||
    !(mf.seq < bf.seq) ||
    !bf.isReadOperation ||
    !isSubstantiveSuccess(bf) ||
    !isNonJsonText(bf) ||
    !bf.responseBody!.includes(w.victimCanary) ||
    requestContainsLiteral(bf, w.victimCanary) ||
    bf.origin !== pf.origin ||
    ambiguousTarget(p.path) ||
    p.path.includes('%') ||
    /[%#]/.test(bf.pathAndQuery) ||
    !graph.exchanges.some(e => sameOwner(e, mf) && mf.seq < e.seq && e.seq < bf.seq)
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
