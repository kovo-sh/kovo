/**
 * R3-05 W10: structural created-object id for NON-ECHOING victim setup creates (`tenancy_canary` read mode), e.g.
 * `POST /api/groups {name: <canary>}` -> `{groupId: 8}`. Null on any doubt: the anchor is a 2xx non-read whose request carries
 * the canary and whose stripped plain-object response root does NOT; its template ends in a static collection segment (a
 * create); candidates are ROOT scalars keyed `id|uid|uuid` or `<collection>` + `id|uid|uuid` (never parent foreign keys or
 * `key` fields), and exactly one is an unambiguous probe segment directly after the created collection segment.
 *   - C54 M3: an empty / non-JSON body falls back to the single fresh, non-reflected `Location`-named child id.
 *   - C-ANCHOR-TAG: a generic root id key (`{resourceId: 42}`) binds only via the owner's JSON readback ({@link ownerReadbackBinding}).
 *   - PRG ({@link prgCreatedObject}): a `302` / `303` id (or, 1a, a collection plus one fresh show page) binds via the owner's
 *     later HTML / text lineage readback; probes address it by path, query id (1c) or tenant selector (1b); J-N1b `write`.
 *   - J-N2: an HTML / text victim-seed before-read binds its one shared templated id segment ({@link htmlSeedPathBinding}).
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
/** A created-id key anywhere in `n` (any value type, any depth; fail-closed past depth 8). */
const namesKey = (n: unknown, keys: ReadonlySet<string>, d = 0): boolean =>
  d > 8 ||
  (!!n &&
    typeof n === 'object' &&
    Object.entries(n).some(([k, v]) => keys.has(normKey(k)) || namesKey(v, keys, d + 1)))
/** Server-minted id candidates: root id-keyed scalars of a 2xx JSON object, or (empty / non-JSON, canary-free) the `Location` child id. */
function createdIdCandidates(
  anchorFact: FactExchange,
  keys: ReadonlySet<string>,
  victimCanary: string,
  priorExchanges: readonly FactExchange[],
  generic: boolean,
): string[] {
  if (isNonJsonCreate(anchorFact)) {
    if ((anchorFact.responseBody ?? '').includes(victimCanary)) return []
    const id = extractServerMintedLocationId(anchorFact, priorExchanges)
    return id === null ? [] : [id]
  }
  const root = stripErrorSubtrees(responseLeaf(anchorFact))
  if (!isHttp2xx(anchorFact.status) || !isRec(root) || subtreeContainsCanary(root, victimCanary))
    return []
  const out: string[] = [],
    req = isRec(anchorFact.requestJson) ? anchorFact.requestJson : {},
    sent = new Set([...Object.keys(req), ...Object.keys(anchorFact.args)].map(normKey))
  const declared = namesKey(root, keys) // R3-05 review: any declared created-id key (any value / depth) => not bare
  for (const [k, v] of Object.entries(root)) {
    const nk = normKey(k) // C-ANCHOR-TAG `generic`: a bare create adds unsent ID_KEY_RE keys
    if (!keys.has(nk) && !(generic && !declared && ID_KEY_RE.test(nk) && !sent.has(nk))) continue
    if (typeof v === 'string') out.push(v)
    else if (typeof v === 'number' && Number.isSafeInteger(v)) out.push(String(v))
  }
  return generic && !declared && new Set(out).size > 1 ? [] : out // disagreeing generic ids name no one object
}
/** The created id of a non-echoing create the probe addresses by path segment, else null (`priorExchanges`: `Location` custody). */
export function createdObjectIdForProbe(
  anchorFact: FactExchange,
  probe: OracleExchangeLike,
  probeFact: FactExchange,
  victimCanary: string,
  priorExchanges: readonly FactExchange[],
  generic = false,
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
  for (const id of createdIdCandidates(anchorFact, keys, victimCanary, priorExchanges, generic)) {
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
 * unless the mint is a same-principal non-echoing create binding one id (above); before-read, probe and after-read share one
 * query-free path whose only non-static segment is that id, with a static tail; neither readback request carries a canary; both
 * readbacks are array-free JSON objects whose id-keyed scalars all equal it. Every later `tenancy_canary` gate still runs.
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
 * Root-level created-object record: a plain JSON object whose own `id|uid|uuid` scalar (or, only when it has none, a
 * `<collection>` + `id|uid|uuid` scalar) equals `id`, with `canary` in its stripped data subtree. Callers already required an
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
 * A bound W10 created-object id; `holds`: a readback record is that object carrying a canary. `collection`: the read probe lists
 * it (tenant-selector / query-carried id), judged as a collection read (B10a audience witness).
 */
export interface CreatedObjectBinding {
  readonly id: string
  readonly holds: (fact: FactExchange, id: string, canary: string) => boolean
  readonly collection: boolean
}
/**
 * R3-05 W10 created-object binding of the victim mint for `tenancy_canary`. `read`: the mint is the anchor create and the id is
 * `createdObjectIdForProbe`. `write`/`delete`: the before-read and the probe address the created object itself: one query-free
 * `tenant_ref`-equivalent path ({@link tenantRefPathMatch}) whose LAST segment (its only occurrence) is the id, after the created
 * collection segment; the mint is the before-read's persona + tenant and precedes it; the before-read root record carries the id
 * and canary (`createdRecordHolds`). Sub-resource tails: `createdParentSubresourceId`. A canary-ECHOING create binds only via
 * `echoedCreateBinding`; an HTML / text victim-seed before-read binds last ({@link htmlSeedPathBinding}). C62 `peer` claims bind
 * only a server-DECLARED id (an owner page may be a team-visible view, R3-05 review): no HTML-seed or owner-readback binding,
 * and PRG only for a `read` with an owner-exclusive denial witness ({@link ownerExclusiveDenials}, COHORT-B-N3-HTML-PEER).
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
    return (
      prgHtmlReadBinding(graph, mf, pf, w, peer) ??
      (peer ? null : ownerReadbackBinding(graph, mf, pf, w))
    )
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
  const at = id === null ? [] : segs.slice(0, segs.indexOf(id) + 1)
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
 * The owner's exchanges after `mint` on its credential lineage, in `seq` order: same persona + tenant, each with a broker credential
 * fingerprint equal to the previous one, or changed right after a host-observed `Set-Cookie` on it (a per-response cookie-store
 * session). The walk stops at the first missing fingerprint or unattested change (fail closed).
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
 * Server-rendered PRG created object, else null. The mint carries the canary in its request, with no JSON body and no canary in
 * its response, and either its `302` / `303` names a fresh server-minted id ({@link extractPrgRedirectId}) whose exact `Location`
 * path the owner reads back, or (1a) its `Location` names a digit-free collection ({@link collectionLocationObject}) and the owner
 * reads back one fresh id-addressed show path below it. The readback is a later owner lineage exchange ({@link lineageAfter}),
 * never the FIRST after the redirect (a failed create replays its flashed input there): a substantive 2xx `ok` read on the
 * create's origin whose non-JSON body echoes the canary and whose request never carries it; no other principal sent it before.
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
 * 1a: a PRG create whose `302` / `303` `Location` names a collection (same-origin, single, fragment / escape free, digit-free static
 * segments). Binds the ONE distinct id among the owner's lineage readbacks of a show path below it (one digit-bearing id segment,
 * then digit-free static ones): the create request never names it, and no exchange at or before the create mentions it
 * ({@link idSeenBefore}: URL targets only when the collection is the `POST` path; a sidebar echoing the canary is not the object).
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
 * COHORT-B-N2 cross-surface alias: the probe addresses `o.id` under ANOTHER digit-free static prefix than the owner's readback
 * (`/partners/requests/42` -> `/requests/42/cancelation/new`). The owner prefix is the create's server-attested collection (the
 * `POST` path or the 1a `Location`; never a verb segment, `/items/edit/42`), and the probe prefix only adds or drops LEADING
 * namespace segments (`/invoices/edit/42` is another object). Every other probe segment is digit-free static; neither path spells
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
/** The ONE query parameter separating the probe from the prober's own bound canary-free same-target baseline, else null. */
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
 * Server-rendered PRG binding for a `read` probe, else null: a non-JSON probe on the create's origin over {@link prgCreatedObject}
 * that addresses the id by path ({@link addressesByPath}, J-N1), or (COHORT-B-N2) on an alias route ({@link addressesByAlias})
 * absent a {@link foreignSighting}, or (`collection`) sits on its collection route ({@link onCollectionRoute}) and differs from the
 * prober's baseline ({@link baselineQueryDelta}) in ONE query parameter that (1c) carries the id as a whole token absent from the
 * baseline, or (1b) selects the owner's `tenant_ref` where the baseline named none or the prober's own (never naming the id).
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
/** A named non-owner principal mentioned `id` before the probe (the prober's own same-id object; C62: a peer that saw it is entitled). */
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
 * J-N1b `write` over a PRG create: the before-read is an owner lineage readback of the {@link prgCreatedObject} path echoing the
 * canary in a non-JSON body, the write addresses the id by path ({@link addressesByPath}), no {@link foreignSighting} (a
 * per-tenant id counter gives the prober its own same-id object); the after-read holds the mutation canary ({@link htmlReadbackHolds}).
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
 * J-N2 `write`/`delete` binding for an HTML / text victim-seed before-read: an owner substantive 2xx read after the mint (never its
 * FIRST exchange after it: a flash replay) echoing the canary in a non-JSON body, request never carrying it. The probe path is its
 * `tenant_ref`-equivalent ({@link tenantRefSegmentsMatch}) path plus static segments; the id is the ONE shared templated segment
 * that is not the owner's `tenant_ref`; no {@link foreignSighting}; the after-read holds the mutation canary ({@link htmlReadbackHolds}).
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
