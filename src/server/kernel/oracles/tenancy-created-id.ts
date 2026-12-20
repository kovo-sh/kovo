/**
 * R3-05 W10: structural created-object id for NON-ECHOING principal_b setup creates (`tenancy_canary` read mode), e.g.
 * `POST /api/groups {name: <canary>}` -> `{groupId: 8}`. Null on any doubt: the anchor is a 2xx non-read whose request carries
 * the canary and whose stripped plain-object response root does NOT; its template ends in a static collection segment (a
 * create); candidates are ROOT scalars keyed `id|uid|uuid|pk` or `<collection>` + one of those (never parent foreign keys or
 * `key` fields: a bearer `key` is a capability, never an object id), and exactly one is an unambiguous probe segment directly
 * after the created collection segment, or (DJ6-S1) the ONE candidate the probe selects through any other address plane or
 * whole token ({@link selectorCreatedId}: `wireSelectorCustody` over the sealed run, owner-wire-mint provenance).
 *   - C54 M3: an empty / non-JSON body falls back to the single fresh, non-reflected `Location`-named child id.
 *   - C-ANCHOR-TAG: a generic root id key (`{resourceId: 42}`) binds only via the owner's JSON readback ({@link ownerReadbackBinding}).
 *   - PRG ({@link prgBinding}): a `302` / `303` id (or, 1a, a collection plus one fresh show page, a chained fill, a wizard
 *     commit) binds ONLY through the k2 PRG leg (`prgNodeBinding`): the owner's later HTML / text lineage readback, a
 *     read / write / delete arm; a refused PRG binds nothing.
 *   - J-N2: an HTML / text principal_b-seed before-read binds its one shared templated id segment ({@link htmlSeedPathBinding}).
 *   - record custody (`holds`) is `ownerRecordHolds` over the sealed run: ONE JSON / HTML record of the id and canary.
 * Every later `tenancy_canary` gate still runs on the bound id.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import {
  isHttp2xx,
  isHttpDeniedOrNotFound,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import { objectBindingKey, victimPrivateObjectHandle } from '../support/entity-handle.ts'
import { ownerRecordHolds } from '../support/object-binding-id-plane.ts'
import { responseCarries, responseTextOf, surelyBefore } from '../support/object-binding-types.ts'
import type { BindingExchange, BindingView } from '../support/object-binding-types.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { sameOwnerReadPlane } from '../support/object-binding-controls.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  addressSlotsOf,
  keyedSelectorSlot,
  wireSelectorCustody,
  type SelectorKeyRole,
} from '../support/object-binding-selector-custody.ts'
import { runPool, sealedRun, type SealedRun } from '../support/tenancy-sealed-run.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { CompoundSwapPorts } from '../support/planted-row-target.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { PRG_ARM_LISTS } from '../support/object-binding-prg-legs.ts'
import { prgNodeBinding, type PrgRunInput } from '../support/tenancy-prg-node-binding.ts'
import { addressesObjectForCredit, targetsExactObject } from './tenancy-secondary-fk.ts'
import {
  isIdScalar,
  isRec,
  stripErrorSubtrees,
} from '../support/tenancy-response-leaf-primitives.ts'
import { ID_KEY_RE, isRecordIdKey } from '../support/tenancy-record-id-keys.ts'
import {
  collectionPageBinding,
  foreignSighting,
  hostOrder,
  htmlAnchorReadId,
  htmlSeedPathBinding,
  htmlSeedReadBinding,
  isIdSegment,
  isNonJsonCreate,
  isStaticTail,
  lineageAfter,
  responseMayCarry,
  sealedRef,
  type CreatedObjectBinding,
  type PrgBindingInput,
} from './tenancy-created-id-html-read.ts'
import { PUBLIC_TENANTS, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import {
  ambiguousTarget,
  isMethodOverridden,
  requestContainsLiteral,
  sealedRequestOf,
} from '../support/tenancy-visibility-helpers.ts'
import { requestCarriesCanary } from '../support/formatted-canary-custody.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { oracleFactId, type OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import {
  echoedCreateBinding,
  hasQueryConflict,
  objectBoundCanary,
  responseLeaf,
  serverMintedOnFirstSight,
  timelineSightedValue,
} from './tenancy-context-swap.ts'
import type { TenancyCanaryInput } from '../support/tenancy-types.ts'
import {
  canaryMayBeListed,
  subtreeContainsCanary,
  tenantRefPathMatch,
  tenantRefSegmentsMatch,
} from '../support/tenancy-context-helpers.ts'
import {
  exchangeMentions,
  extractServerMintedLocationId,
  factPrincipalKey,
  sealFactTranscript,
  sealedAddressRequest,
  sealedRequestBody,
} from './tenancy-location-id.ts'
import {
  pathSegments,
  sameBoundOperation,
  sameOwner,
  sameSegments,
} from './tenancy-peer-denial-witness.ts'

/**
 * CFVC R3: does `f`'s request send token `c` (a canary or an id)? The literal reading ({@link requestContainsLiteral}:
 * an unsealed request may) or the exact credit-only carrier ({@link requestCarriesCanary}: the `encodeURIComponent`
 * target spelling, a decoded query, or a decoded form body under exactly one sealed
 * `application/x-www-form-urlencoded` `Content-Type` line; a JSON / `text/plain` body is never percent-decoded). A
 * superset of the literal reading that only adds exact sends, so it is sound in both polarities: a credit (a `%40` form
 * create / PATCH) and a veto (another principal sent it).
 */
export function requestSends(f: FactExchange, c: string): boolean {
  if (requestContainsLiteral(f, c)) return true
  const req = sealedRequestOf(f),
    s = sealedRef(f)
  const ct = s?.v.wireHeaders(s.r, 'request', 'content-type') // raw lines: several never decode
  const contentType = s && ct && !('kind' in ct) && ct.length === 1 ? s.v.read(ct[0]!) : null
  return (
    req !== null &&
    requestCarriesCanary({ target: f.pathAndQuery, contentType, body: req.text ?? '' }, c)
  )
}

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
/**
 * The created id of a non-echoing create the probe addresses by path segment, else null (`priorExchanges`: `Location` custody).
 * DJ6-S1: a probe carrying it in any other address plane binds only through {@link selectorCreatedId}.
 */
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
  if (!requestSends(anchorFact, victimCanary) || ambiguousTarget(probe.path)) return null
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
  const [id] = bound
  return bound.size === 1 &&
    segs.some((seg, i) => seg === id && i > 0 && collStem(segs[i - 1]!) === stem)
    ? id!
    : null
}
/** The non-echoing create preconditions every created-id leg reads (`anchorFact` sent the canary; a 2xx, untyped-denial non-read). */
const createSendsCanary = (anchorFact: FactExchange, victimCanary: string): boolean =>
  !anchorFact.isReadOperation &&
  anchorFact.semanticOutcome === 'ok' &&
  !anchorFact.hasTypedDenialError &&
  requestSends(anchorFact, victimCanary)
/**
 * DJ6-S1: the ONE created-id candidate the probe selects outside its path (only when no candidate is a probe path
 * segment), through the shared decoded address planes (query / form / multipart field or JSON leaf):
 *   - ORACLE-SHAPE-14 keyed field ({@link keyedSelectorSlot}, fail closed): the ONE decoded field keyed by a created-id
 *     key, on the create's `tenant_ref`-equivalent collection route plus static segments, or (a `<collection>`-prefixed
 *     key) on an all-static path; it still needs the exact-object credit (`addressesObjectForCredit`).
 *   - else one whole field value or one whole token of it, proven by `wireSelectorCustody` over the sealed run with the
 *     create as the owner wire mint (its spelling, provenance and identity legs), plus the exact-object credit.
 */
function selectorCreatedId(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: CreatedBindingInput,
  run: SealedRun | null,
): string | null {
  const mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(w.probeExchange)),
    p = w.probeExchange
  if (!mf || !pf || pf.origin !== mf.origin || ambiguousTarget(p.path)) return null
  const last = pathSegments(mf.pathTemplate).at(-1),
    keys = createdIdKeys(last)
  if (!createSendsCanary(mf, w.victimCanary) || keys === null) return null
  const segs = pathSegments(p.path)
  const cands = createdIdCandidates(mf, keys, w.victimCanary, graph.exchanges, false).filter(
    id => !PUBLIC_TENANTS.has(id.toLowerCase()),
  )
  if (cands.some(c => segs.includes(c))) return null
  const sealed = pf.transport === 'rest' && !hasQueryConflict(p) ? sealedRef(pf) : null
  const request = sealed && sealedAddressRequest(sealed.v, pf)
  const mint = pathSegments(mf.pathAndQuery),
    n = mint.length
  const onRoute =
    segs.length >= n &&
    tenantRefSegmentsMatch(mint, segs.slice(0, n), mf, pf) &&
    isStaticTail(segs.slice(n))
  const role = (k: string): SelectorKeyRole =>
    keys.has(normKey(k)) ? 'selector' : isRecordIdKey(k) ? 'id_like' : 'other'
  const keyed = cands.filter(id => {
    const slot = request && keyedSelectorSlot(request, id, role)
    if (!slot) return false
    const c = slot.carrier
    const name = 'foldedKey' in c ? c.foldedKey : 'slotPath' in c ? c.slotPath : ''
    const at = onRoute || (!ID_SUFFIXES.includes(normKey(name)) && isStaticTail(segs))
    return at && addressesObjectForCredit(p, id, pf)
  })
  if (keyed.length > 0 || run === null) return keyed.length === 1 ? keyed[0]! : null
  const selected = cands.filter(id => {
    const node = objectBindingKey(victimPrivateObjectHandle(id))
    const custody =
      node !== null &&
      wireSelectorCustody({
        view: run.view,
        ledger: run.ledger,
        probe: run.probeRow,
        owner: run.owner,
        node,
        provenance: { kind: 'owner_wire_mint', mint: run.mintRow.ref },
        canary: w.victimCanary,
        effect: { kind: 'read' },
      })
    // G1: any proven spelling (a whole query / form / multipart value or one whole token), with exact-object credit.
    return custody !== false && custody.kind === 'bound' && addressesObjectForCredit(p, id, pf)
  })
  return selected.length === 1 ? selected[0]! : null
}
/** The tenancy canary's ONE sealed run of the created-object binding (`null`: unsealable, or the probe / mint absent). */
const createdRun = (graph: EvidenceFactGraph, mintKey: string, w: CreatedBindingInput) =>
  sealedRun(graph, w, mintKey, runPool(w), PRG_SEAL)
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
 * DJ6-S1: `f`'s sealed row in `run` is a non-JSON (HTML) readback holding ONE record of `id` and `marker`
 * (`ownerRecordHolds`: the smallest element enclosing both names no other value of the id's slot role). JSON records stay
 * on {@link createdRecordHolds} (the record's own id key); any doubt is not held. It binds a write / delete before-read
 * only: an HTML write lands solely through the W1-W5 leg ({@link formWriteLeg}).
 */
function htmlRowHolds(run: SealedRun | null, f: FactExchange, id: string, marker: string): boolean {
  const row = run?.rowOfFact(f.exchangeId) ?? null
  const key = objectBindingKey(victimPrivateObjectHandle(id))
  const body = run !== null && row !== null ? responseTextOf(run.view, row) : null
  return (
    run !== null &&
    row !== null &&
    key !== null &&
    body?.kind === 'text' &&
    parseWireJsonText(body.text).kind === 'invalid_or_truncated' &&
    ownerRecordHolds(run.view, row, key, marker, null) === 'held'
  )
}
/**
 * DJ6-S1 W1-W5 (G1): the form / HTML write leg of a created-object binding. The settlement itself judges W3 / W4 with
 * `ownerRecordHolds` on the leg's rows (A holds ONE record of K and the mutation canary M, B ONE record of K and the
 * victim canary), so a form-body write (`Id=<pk>`) never rides the path-only binding.
 */
export interface FormWriteLeg {
  readonly view: BindingView
  readonly key: AttestedObjectId
  readonly before: BindingExchange
  readonly after: BindingExchange
  readonly afterFact: FactExchange
}
/** A created-object binding plus its W1-W5 form write leg (`null`: not a form write the leg proved). */
export type CreatedBinding = CreatedObjectBinding & { readonly formWrite: FormWriteLeg | null }
/**
 * The {@link FormWriteLeg} of a `write` of M onto the created object `id` over the binding's ONE sealed run, else null:
 * W1 the probe selects K (`wireSelectorCustody`, owner-record-readback provenance on the owner's before-read B: any
 * plane, any spelling, its identity proofs included); W2 B and the after-read A are one owner read plane
 * (`sameOwnerReadPlane`) with B < probe < A in host order; W5 B never carried M. The settlement's window / intruder
 * vetoes still run after it.
 */
function formWriteLeg(
  graph: EvidenceFactGraph,
  w: CreatedBindingInput,
  id: string,
  run: SealedRun | null,
): FormWriteLeg | null {
  const { beforeReadExchange: b, afterReadExchange: a, mutationCanary: m } = w
  const key = objectBindingKey(victimPrivateObjectHandle(id))
  const [before, after] = run === null ? [null, null] : [run.row(b), run.row(a)]
  const afterFact = a && graph.exchangesById.get(oracleFactId(a))
  if (w.mode !== 'write' || run === null || !before || !after || !afterFact || !m || !key)
    return null
  const { view, ledger, probeRow: probe } = run
  const selected = wireSelectorCustody({
    view,
    ledger,
    probe,
    owner: run.owner,
    node: key,
    provenance: { kind: 'owner_record_readback', readback: before.ref },
    canary: w.victimCanary,
    effect: { kind: 'write', mutationCanary: m, ownerAfter: after.ref },
  })
  return selected.kind === 'bound' &&
    before.principal === run.owner &&
    sameOwnerReadPlane(view, ledger, before, after) &&
    surelyBefore(view, before, probe) &&
    surelyBefore(view, probe, after) &&
    responseCarries(view, before, m) === 'absent'
    ? { view, key, before, after, afterFact }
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
  if ([bf, af].some(f => [w.victimCanary, w.mutationCanary].some(c => c && requestSends(f, c))))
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

/**
 * R3-05 W10 created-object binding of the victim mint for `tenancy_canary`. `read`: the mint is the anchor create and the id is
 * `createdObjectIdForProbe`. `write`/`delete`: the before-read and the probe address the created object itself: one query-free
 * `tenant_ref`-equivalent path ({@link tenantRefPathMatch}) whose LAST segment (its only occurrence) is the id, after the created
 * collection segment; the mint is the before-read's persona + tenant and precedes it; the before-read root record carries the id
 * and canary (`createdRecordHolds`), or (DJ6-S1) an HTML before-read holds ONE record of them ({@link htmlRowHolds}). Sub-resource tails: `createdParentSubresourceId`. A canary-ECHOING create binds only via
 * `echoedCreateBinding`; an HTML / text victim-seed before-read binds next ({@link htmlSeedPathBinding}), then (VOBM-A) an
 * in-place update's object read under a cross-tenant boundary denial ({@link htmlSeedReadBinding}), then (VOBM-2) a read of an
 * id-less collection page listing the canary ({@link collectionPageBinding}, `collection`). C62 `peer` claims bind
 * only a server-DECLARED id (an owner page may be a team-visible view, R3-05 review): no HTML-seed or owner-readback binding,
 * and PRG only for a `read` with an owner-exclusive denial witness ({@link ownerExclusiveDenials}, COHORT-B-N3-HTML-PEER).
 * OB-R6: a refused PRG is final ({@link NonEchoingVerdict} `prg_refused`): no later leg of the chain may bind.
 */
export function createdObjectBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: CreatedBindingInput,
  peer: boolean,
): CreatedBinding | null {
  const v = nonEchoingCreatedBinding(graph, mintKey, w, peer)
  switch (v.kind) {
    case 'bound':
      return v.binding
    case 'prg_refused':
      return null
    case 'unbound': {
      const e = echoedCreateBinding(graph, mintKey, w)
      const other =
        (e && { ...e, collection: false }) ??
        (peer
          ? null
          : (htmlSeedPathBinding(graph, mintKey, w) ??
            htmlSeedReadBinding(graph, mintKey, w, pk => swapPorts(graph, w.victimCanary, pk)) ??
            collectionPageBinding(graph, mintKey, w)))
      return other && { ...other, formWrite: null }
    }
    default: {
      const unreachable: never = v
      return unreachable
    }
  }
}
/**
 * {@link nonEchoingCreatedBinding}'s verdict (OB-R6, "a refused PRG is final", `tenancy-graph-binding.ts`): the ONE
 * non-echoing binding, a refused PRG (the k2 PRG leg judged the mint's PRG create and refused: nothing binds, never a
 * later leg), or unbound (the echoed-create and HTML legs decide).
 */
type NonEchoingVerdict =
  | { readonly kind: 'bound'; readonly binding: CreatedBinding }
  | { readonly kind: 'prg_refused' }
  | { readonly kind: 'unbound' }
const UNBOUND: NonEchoingVerdict = { kind: 'unbound' }
const PRG_REFUSED: NonEchoingVerdict = { kind: 'prg_refused' }
const verdictOf = (b: CreatedObjectBinding | null, formWrite: FormWriteLeg | null = null) =>
  b === null ? UNBOUND : ({ kind: 'bound', binding: { ...b, formWrite } } as const)
function nonEchoingCreatedBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: CreatedBindingInput,
  peer: boolean,
): NonEchoingVerdict {
  const { beforeReadExchange: b, probeExchange: p } = w
  const mf = graph.exchangesById.get(mintKey),
    pf = graph.exchangesById.get(oracleFactId(p))
  if (!mf || !pf) return UNBOUND
  // C54 review: a fresh static view segment (`Location: /posts/recent`) passes every Location veto, so every record tied to a
  // Location-named id (read probe, write/delete before-read, write after-read) must own it with the canary ON that record
  // (`objectBoundCanary`: never in an array element or embedded foreign-id record, e.g. a feed `{id: "trending", posts: [...]}`).
  const viaLocation = isNonJsonCreate(mf)
  const run = createdRun(graph, mintKey, w)
  const holds = (f: FactExchange, id: string, canary: string): boolean =>
    createdRecordHolds(mf, f, id, canary) &&
    (!viaLocation || objectBoundCanary(stripErrorSubtrees(responseLeaf(f)), id, canary))
  const bound = (id: string | null): CreatedObjectBinding | null =>
    id === null
      ? null
      : { id, holds: (f, fid, canary) => fid === id && holds(f, id, canary), collection: false }
  if (w.mode === 'read') {
    const id =
      createdObjectIdForProbe(mf, p, pf, w.victimCanary, graph.exchanges) ??
      selectorCreatedId(graph, mintKey, w, run)
    // A JSON probe stays on the record-owned binding; only a non-JSON (HTML / text) probe may bind via the PRG readback.
    if (id !== null && !(viaLocation && !holds(pf, id, w.victimCanary))) return verdictOf(bound(id))
    // OB-B2: the k2 PRG leg decides alone; a refused PRG never falls through to the legacy HTML readback (sign-off gap 2).
    const prg = prgBinding(graph, mintKey, w, viaLocation)
    if (prg.kind === 'bound') return verdictOf(prg.binding)
    if (prg.kind === 'refused') return PRG_REFUSED
    if (peer) return UNBOUND
    const raw = [...(w.victimSetupExchange ? [w.victimSetupExchange] : []), ...(w.transcript ?? [])]
    const before = hostOrder(graph)
    const reads = lineageAfter(graph, mf, raw)
      .slice(1)
      .filter(r => before(r, pf)) // CANARY10
    const seen = (x: string) => foreignSighting(graph, mf, pf, x)
    const anchored = htmlAnchorReadId(mf, pf, w, graph.exchanges, reads, seen)
    const viaAnchor =
      anchored === null ? null : { id: anchored, holds: () => false, collection: false }
    return verdictOf(ownerReadbackBinding(graph, mf, pf, w) ?? viaAnchor)
  }
  const prgMutation =
    !peer && (w.mode === 'write' || w.mode === 'delete') && viaLocation
      ? prgBinding(graph, mintKey, w, true)
      : null
  if (prgMutation?.kind === 'bound') return verdictOf(prgMutation.binding)
  if (prgMutation?.kind === 'refused') return PRG_REFUSED
  const bf = b && graph.exchangesById.get(oracleFactId(b))
  if (
    (w.mode !== 'write' && w.mode !== 'delete') ||
    !b ||
    !bf ||
    normStr(mf.actorPersona) !== normStr(bf.actorPersona) ||
    normStr(mf.tenant) !== normStr(bf.tenant) ||
    !hostOrder(graph)(mf, bf) ||
    !bf.isReadOperation
  )
    return UNBOUND
  // G1: a probe addressing K outside a query-free path (a form body `Id=<pk>`) binds through the W1-W5 leg alone.
  if (!tenantRefPathMatch(b.path, p.path, bf, pf) || ![bf, pf].every(queryFree))
    return formWriteBinding(graph, mf, w, run)
  const id = createdObjectIdForProbe(mf, p, pf, w.victimCanary, graph.exchanges),
    segs = pathSegments(p.path)
  const at =
    id &&
    segs.indexOf(id) === segs.length - 1 &&
    addressesObjectForCredit(b, id, bf) &&
    (holds(bf, id, w.victimCanary) || htmlRowHolds(run, bf, id, w.victimCanary))
      ? id
      : null
  return verdictOf(bound(at), at === null ? null : formWriteLeg(graph, w, at, run))
}
/**
 * G1: the ONE created id whose W1-W5 form write leg ({@link formWriteLeg}) holds for a `write` whose probe addresses
 * it outside a query-free path; `holds` stays false (the settlement judges the leg's records itself).
 */
function formWriteBinding(
  graph: EvidenceFactGraph,
  mf: FactExchange,
  w: CreatedBindingInput,
  run: SealedRun | null,
): NonEchoingVerdict {
  const keys = createdIdKeys(pathSegments(mf.pathTemplate).at(-1))
  if (w.mode !== 'write' || keys === null || !createSendsCanary(mf, w.victimCanary)) return UNBOUND
  const legs = createdIdCandidates(mf, keys, w.victimCanary, graph.exchanges, false).flatMap(id => {
    const leg = formWriteLeg(graph, w, id, run)
    return leg === null ? [] : [{ id, leg }]
  })
  const [one] = legs
  return legs.length === 1 && one !== undefined
    ? verdictOf({ id: one.id, holds: () => false, collection: false }, one.leg)
    : UNBOUND
}
/** The `tenancy_canary` input fields the W10 created-object binding reads (the raw transcript plus the PRG run). */
type CreatedBindingInput = PrgBindingInput & PrgRunInput

/** The k2 PRG run's sealed-transcript port over this oracle's own primitives (`tenancy-location-id.ts`). */
const PRG_SEAL = { sealFactTranscript, factPrincipalKey, sealedAddressRequest }

/** {@link prgBinding}'s verdict: not a PRG flow (other legs decide), the ONE PRG binding, or a refused PRG (binds nothing). */
type PrgBindingVerdict =
  | { readonly kind: 'not_prg' }
  | { readonly kind: 'bound'; readonly binding: CreatedObjectBinding }
  | { readonly kind: 'refused' }

/**
 * OB-B2: the server-rendered PRG binding of the probe, decided ONLY by the k2 PRG leg ({@link prgNodeBinding} over ONE
 * sealed view: path, alias routes / actions, scope / compound swaps, query pk, third-tenant control, baseline query
 * delta, the peer owner-exclusive denial witness). `collection`: a listing arm (the B10a collection audience). A landed
 * write's `holds` admits exactly the after-read and mutation canary the leg proved; an unlanded write (as the legacy
 * binding) keeps its id with `holds` never true, and a read's `holds` never is. An unsealable transcript is `refused` on a
 * non-JSON create (`nonJson`: the only kind with a PRG start id, so the leg could not judge) and `not_prg` otherwise.
 */
function prgBinding(
  graph: EvidenceFactGraph,
  mintKey: string,
  w: CreatedBindingInput,
  nonJson: boolean,
): PrgBindingVerdict {
  const b = prgNodeBinding(graph, w, mintKey, PRG_SEAL)
  switch (b.kind) {
    case 'not_prg':
      return { kind: 'not_prg' }
    case 'unsealed':
      return nonJson ? { kind: 'refused' } : { kind: 'not_prg' }
    case 'refused':
      return { kind: 'refused' }
    case 'write_unlanded':
      return { kind: 'bound', binding: { id: b.id, holds: () => false, collection: false } }
    case 'bound': {
      const after =
        w.afterReadExchange && graph.exchangesById.get(oracleFactId(w.afterReadExchange))
      const mut = w.mode === 'write' ? (w.mutationCanary ?? null) : null
      const binding: CreatedObjectBinding = {
        id: b.id,
        holds: (f, fid, canary) =>
          mut !== null && after !== undefined && f === after && fid === b.id && canary === mut,
        collection: PRG_ARM_LISTS[b.arm],
      }
      return { kind: 'bound', binding }
    }
    default: {
      const unreachable: never = b
      return unreachable
    }
  }
}

/**
 * C-ANCHOR-TAG `read`: a JSON create whose minted root id is the probe's single id ({@link createdObjectIdForProbe}) binds via
 * the owner's readback, else null; the mint stays on the create. No other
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
    (!sameOwner(e, mf) && requestSends(e, c)) ||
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
    !requestSends(r, c) &&
    bindEvidence([operationRequirement(pf, r)]).bound &&
    r.pathAndQuery === pf.pathAndQuery &&
    createdRecordHolds(mf, r, id, c) &&
    objectBoundCanary(stripErrorSubtrees(responseLeaf(r)), id, c)
  return lineageAfter(graph, mf, raw).some(witness)
    ? { id, holds: () => false, collection: false }
    : null
}
/** `f`'s lossless decoded query pairs through its sealed evidence view, or null (unsealed / undecodable / contradicted). */
function sealedQueryPairs(f: FactExchange): readonly (readonly [string, string])[] | null {
  const s = sealedRef(f),
    q = s?.v.queryPairs(s.r)
  return q?.ok ? q.value : null
}

/**
 * VOBM-3: the {@link CompoundSwapPorts} over `g` for victim `canary` / object `pk` (the one port builder of the HTML-seed
 * compound / exact-target swap reads; DJ6-S1 folded the former query-pk and parent-tenant port layers into it).
 */
const swapPorts = (
  g: EvidenceFactGraph,
  canary: string,
  pk: string,
): CompoundSwapPorts<FactExchange> => ({
  sameOperation: sameBoundOperation,
  planes: f => {
    const s = sealedRef(f)
    return s ? addressSlotsOf(sealedAddressRequest(s.v, f)) : null
  },
  before: hostOrder(g),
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
  served: f => isSubstantiveSuccess(f) && !requestSends(f, canary) && !responseMayCarry(f, canary),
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
  refused: f =>
    isHttpDeniedOrNotFound(f.status) &&
    foldStatus(f.status).kind !== 'unauthenticated' &&
    !responseMayCarry(f, canary),
  idSegment: isIdSegment,
  staticSegment: s => isStaticTail([s]),
})

/** `tenancy_canary`'s bound victim object id plus the ids kept for its downstream veto gates. */
export interface AnchorBinding {
  readonly id: string | null
  readonly vetoIds: readonly string[]
  readonly extraIds: readonly string[]
  /**
   * FIX-C10V17-P0-4B: `b10a_listing` = a listing probe bound a path-addressed FK. GEN10-W2: `own_id_alias` = a read
   * probe addressing an own-ID alias of `id` (`victimNodeBinding`'s `bindOwnIdAlias` edge). Both need the B10a audience
   * witness.
   */
  readonly audience: 'exact' | 'b10a_listing' | 'own_id_alias'
}

/**
 * GEN10-W2: the canary's own-ID alias reads `victimNodeBinding` injects (the k2 `bindOwnIdAlias` edge itself runs on the
 * selector's sealed view). `probe`: a read probe that neither addresses `id` itself nor lists the canary in its data; P0
 * fix-forward: the B10a post-probe denial scopes the alias audience only if the probe could not itself have changed the
 * object (e.g. a one-time-code redemption consuming the alias), so state-changing or overridden verbs never bind.
 * `priorRunSighted` (veto polarity): a prior-run exchange sighted the alias ({@link timelineSightedValue}).
 */
export const OWN_ID_ALIAS_PORT = {
  probe: (graph: EvidenceFactGraph, input: TenancyCanaryInput, id: string): boolean => {
    const probe = input.probeExchange
    const pf = graph.exchangesById.get(oracleFactId(probe))
    return (
      !!pf &&
      isReplaySafeReadMethod(pf.method) &&
      !isMethodOverridden(pf) &&
      !targetsExactObject(probe, id, pf, true) &&
      !canaryMayBeListed(responseLeaf(pf), input.victimCanary)
    )
  },
  priorRunSighted: (input: TenancyCanaryInput, alias: string): boolean =>
    timelineSightedValue(input.priorRunGrants ?? [], alias, () => true),
}
