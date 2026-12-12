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
 *   - server-rendered PRG (`read` only, `prgHtmlCreatedId`): a `302` / `303` naming `/edit/4/?language=en` binds through the
 *     owner's own later HTML / text readback of that `Location` on the create's credential lineage.
 * Every later `tenancy_canary` gate still runs on the bound id.
 */
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { ID_KEY_RE, stripErrorSubtrees, targetsExactObject } from './tenancy-secondary-fk.ts'
import {
  PUBLIC_TENANTS,
  ambiguousTarget,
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
} from './tenancy-context-swap.ts'
import {
  PRG_STATIC_SEGMENT_RE,
  extractPrgRedirectId,
  extractServerMintedLocationId,
} from './tenancy-location-id.ts'

const STATIC_SEGMENT_RE = /^[A-Za-z][A-Za-z0-9_-]*$/
const ID_SUFFIXES: readonly string[] = ['id', 'uid', 'uuid']
const normKey = (k: string): string => k.toLowerCase().replace(/[_-]/g, '')
const singular = (s: string): string =>
  s.endsWith('ies')
    ? `${s.slice(0, -3)}y`
    : s.endsWith('s') && !s.endsWith('ss')
      ? s.slice(0, -1)
      : s
const pathSegments = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)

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
/** A bound W10 created-object id; `holds` checks a readback record is that created object carrying a canary. */
export interface CreatedObjectBinding {
  readonly id: string
  readonly holds: (fact: FactExchange, id: string, canary: string) => boolean
}
/**
 * R3-05 W10 created-object binding of the victim mint for `tenancy_canary`. `read`: the mint is the anchor create and the id is
 * `createdObjectIdForProbe`. `write`/`delete`: the victim before-read and the cross-tenant probe must address that created object
 * itself: one shared query-free path whose LAST segment (and only occurrence) is the id, directly after the created collection
 * segment; the mint is the same persona + tenant as the before-read and precedes it; the before-read is a read whose root record
 * carries the id and the victim canary (`createdRecordHolds`). Sub-resource tails stay on `createdParentSubresourceId`. Callers
 * exclude peer / unauthenticated claims; every later `tenancy_canary` gate still runs on the bound id. A canary-ECHOING create
 * (never a W10 candidate) binds only through the structural root-scalar binding (`echoedCreateBinding`).
 */
export function createdObjectBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: Parameters<typeof nonEchoingCreatedBinding>[2],
): CreatedObjectBinding | null {
  return nonEchoingCreatedBinding(graph, mintKey, w) ?? echoedCreateBinding(graph, mintKey, w)
}
function nonEchoingCreatedBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: PrgBindingInput & {
    readonly mode: string
    readonly beforeReadExchange?: OracleExchangeLike
  },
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
    id === null ? null : { id, holds: (f, fid, canary) => fid === id && holds(f, id, canary) }
  if (w.mode === 'read') {
    const id = createdObjectIdForProbe(mf, p, pf, w.victimCanary, graph.exchanges)
    // A JSON probe stays on the record-owned binding; only a non-JSON (HTML / text) probe may bind via the PRG readback.
    return id !== null && !(viaLocation && !holds(pf, id, w.victimCanary))
      ? bound(id)
      : bound(prgHtmlCreatedId(graph, mf, pf, w))
  }
  const bf = b && graph.exchangesById.get(oracleFactId(b))
  if (
    (w.mode !== 'write' && w.mode !== 'delete') ||
    !b ||
    !bf ||
    normStr(mf.actorPersona) !== normStr(bf.actorPersona) ||
    normStr(mf.tenant) !== normStr(bf.tenant) ||
    !(mf.seq < bf.seq) ||
    !bf.isReadOperation ||
    b.path !== p.path ||
    /[?#]/.test(p.path) ||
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

/** The `tenancy_canary` input fields the server-rendered PRG binding reads (the raw broker transcript). */
interface PrgBindingInput {
  readonly victimCanary: string
  readonly victimSetupExchange?: OracleExchangeLike
  readonly probeExchange: OracleExchangeLike
  readonly transcript?: readonly OracleExchangeLike[]
}
const setsCookie = (f: FactExchange): boolean =>
  Object.keys(f.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')
const sameOwner = (a: FactExchange, b: FactExchange): boolean =>
  normStr(a.actorPersona) === normStr(b.actorPersona) && normStr(a.tenant) === normStr(b.tenant)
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
const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
/**
 * Server-rendered PRG created-object id (`read` only), else null. The victim mint is the read anchor (the kernel already ties
 * the host ledger's `victim_seed` mint exchange to it): its request carries the canary, its `302` / `303` names a fresh
 * server-minted id ({@link extractPrgRedirectId}), and it has no JSON body and no canary in its own response. Binds ONLY when:
 *   - a later owner exchange on the create's credential lineage ({@link lineageAfter}), never the FIRST one after the redirect
 *     (a failed create can replay its flashed form input there), is a substantive 2xx `ok` read of exactly the `Location`
 *     path segments on the create's origin, with a non-JSON (HTML / text) body echoing the canary and a request that never
 *     carries it;
 *   - no other persona / tenant sent the canary before that readback;
 *   - the probe is a non-JSON response on the create's origin addressing the id at the `Location` prefix, followed only by
 *     digit-free static segments.
 * JSON creates / probes stay on the record-owned bindings above. Every later `tenancy_canary` gate still runs on the id.
 */
function prgHtmlCreatedId(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  pf: FactExchange,
  w: PrgBindingInput,
): string | null {
  const c = w.victimCanary,
    raw = [...(w.victimSetupExchange ? [w.victimSetupExchange] : []), ...(w.transcript ?? [])]
  if (!isNonJsonCreate(mf) || (mf.responseBody ?? '').includes(c)) return null
  if (!requestContainsLiteral(mf, c) || ambiguousTarget(w.probeExchange.path)) return null
  const prg = extractPrgRedirectId(mf, graph.exchanges)
  if (!prg || PUBLIC_TENANTS.has(prg.id.toLowerCase())) return null
  const readback = lineageAfter(graph, mf, raw).find(
    (f, i) =>
      i > 0 &&
      f.origin === mf.origin &&
      f.isReadOperation &&
      isSubstantiveSuccess(f) &&
      !/[%#]/.test(f.pathAndQuery.split('?')[0]!) &&
      sameSegments(pathSegments(f.pathAndQuery), prg.segments) &&
      isNonJsonText(f) &&
      f.responseBody!.includes(c) &&
      !requestContainsLiteral(f, c),
  )
  if (
    !readback ||
    graph.exchanges.some(
      e => e.seq < readback.seq && !sameOwner(e, mf) && requestContainsLiteral(e, c),
    )
  )
    return null
  const segs = pathSegments(w.probeExchange.path),
    i = prg.index
  return pf.origin === mf.origin &&
    isNonJsonText(pf) &&
    !w.probeExchange.path.includes('%') &&
    sameSegments(segs.slice(0, i + 1), prg.segments.slice(0, i + 1)) &&
    segs.slice(i + 1).every(s => PRG_STATIC_SEGMENT_RE.test(s))
    ? prg.id
    : null
}
