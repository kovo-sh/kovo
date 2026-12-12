/**
 * C59 M1 — custody-bound scoped capability lattice (pure confirmation-kernel support).
 *
 * One dominance solver `P <_(T,S) Q` over the K3 observed-outcome vocabulary (`capability-lattice.ts`):
 *   - `tenant_global`: exactly the K3 lattice (one authoritative path, no second global solver).
 *   - `resource` R: witness cells are byte-identical requests whose only custody-known slot value is R, with
 *     scope-local purity: P only denied / Q only succeeded on every lossy counter key of the witness, over every
 *     request touching R (slot-bound, a loose path segment, or any request mention). Operation-wide counter cells stay a
 *     veto, keyed lossily (case/dot/escape-folded operation key, plus the path with each R slot wildcarded) and
 *     counting replay-unstable evidence on both sides. The ONLY counter evidence dropped is a principal_a success on
 *     a principal_a-entitled id E whose request is byte-identical to an R-bound request once its E path slots read R,
 *     and that never names a principal_b id.
 * Ids bind only through path segments or string body argument slots (never query, header, or numeric values) that
 * byte-equal a custody id verified against the facts: principal_b's setup create mint (a collection create: principal_b
 * later succeeds on `<create path>/<id>`) or owner read (id addressed in the path and echoed). A mint is a non-read
 * success whose response's own primary id (never a secondary / foreign-key leaf, never a list member) is the id, absent from every decoded request form and named by no earlier fact. principal_a entitlements (Self /
 * entityCreatedByAttacker) must mint through one of principal_b's verified create operations. An unverifiable
 * claim, a custody id conflict, slot overflow, or cell overflow fails closed. Callers pass pre-probe facts only.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import type {
  FactExchange,
  FactPredicateOutcome,
  RawFactExchangeInput,
} from '../fact-graph/types.ts'
import { MAX_WIRE_BODY_CHARS } from '../wire-leaves.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import type { RecordedRequest } from './evidence-binding.ts'
import { readRequestWireBody, requestWireJson } from './typed-outcome.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  bump,
  classifyCapabilityOutcome,
  exactKey,
  opKey,
  pureDenied,
  pureSuccess,
  type CapabilityFact,
  type CellStats,
  type CapabilityOutcome,
} from './capability-lattice.ts'

// Kernel-local mirrors of the registered ceilings in `core/budgets/run-safety-budgets-authz.ts` (the pure kernel may
// not import host modules); `tests/kernel-scoped-capability-lattice.test.ts` pins both equal.
// kovo-cap: physical:SCOPE_CELLS — mirrors registered `MAX_SCOPE_CELLS`.
export const KERNEL_MAX_SCOPE_CELLS = 4096
// kovo-cap: physical:SLOTS_PER_FACT — mirrors registered `MAX_SLOTS_PER_FACT`.
export const KERNEL_MAX_SLOTS_PER_FACT = 256

export type ScopedCapabilityFact = CapabilityFact & FactExchange
export type CapabilityScope =
  | { readonly kind: 'tenant_global' }
  | { readonly kind: 'resource'; readonly id: string }
/** Host claim: exchange `exchangeId` minted (create) or addressed (owner read) primary id `id`. */
export interface CustodyIdClaim {
  readonly exchangeId: string
  readonly id: string
}
export interface ScopedDominanceQuery {
  readonly facts: readonly ScopedCapabilityFact[]
  readonly tenant: string
  /** principal_a: the candidate inferior. */
  readonly inferior: string
  /** principal_b: the candidate superior. */
  readonly superior: string
  readonly scope: CapabilityScope
  /** principal_b primary ids: setup create or pre-probe owner read. */
  readonly superiorIds: readonly CustodyIdClaim[]
  /** principal_a-entitled ids (Self / entityCreatedByAttacker): minted by principal_a's own create only. */
  readonly inferiorEntitledIds: readonly CustodyIdClaim[]
}

/**
 * A request body as the sealed view shows it: raw wire text (`json` = its JSON decode, `undefined` when not JSON), no
 * body sent, a body kept only pre-parsed (`lossy`: never decoded by the view), or unobservable (unsealed exchange).
 */
export type SealedRequestBody =
  | { readonly kind: 'wire'; readonly text: string; readonly json: unknown }
  | { readonly kind: 'none' }
  | { readonly kind: 'lossy' }
  | { readonly kind: 'unobserved' }

/**
 * C60 EvidenceView over one oracle's fact exchanges under `legacy_host_window` custody: wholly unstamped arms keep the
 * completion-seq order, wholly stamped arms compare host stamps, a mixed comparison is unordered (never `before`). Raw
 * custody fields are read only inside the seal; an exchange the seal does not admit (no response status) orders,
 * decodes and binds nothing.
 */
export interface FactCustodyView {
  /** `a` surely completed before `b` was sent. */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  /**
   * BH83: `x` may have taken effect inside the window `open`..`close` whose other cited arms are `cited`. A wholly
   * unstamped window holds only a sealed unstamped `x` strictly inside it; a partially stamped window, or a stamped one
   * with an unstamped or unsealed `x`, holds it; a wholly stamped window holds every `x` not before or after all arms.
   */
  readonly mayLieIn: (
    x: FactExchange,
    open: FactExchange,
    close: FactExchange,
    cited: readonly FactExchange[],
  ) => boolean
  readonly requestPayload: (f: FactExchange) => SealedRequestBody
  /** Complete raw response text (`''` = no body, or one kept only pre-parsed); `null` when cut or unobservable. */
  readonly responseText: (f: FactExchange) => string | null
  /** The sealed request as `bindEvidence` records it (`null` = body kept only pre-parsed, or unobservable). */
  readonly recordedRequest: (f: FactExchange) => RecordedRequest | null
}

const CUSTODY_EPOCH = Object.freeze({ id: 'fact-transcript' })
const NO_BODY: SealedRequestBody = Object.freeze({ kind: 'none' })
const LOSSY_BODY: SealedRequestBody = Object.freeze({ kind: 'lossy' })
const UNOBSERVED_BODY: SealedRequestBody = Object.freeze({ kind: 'unobserved' })
/** The fact graph's own raw-wire request decode (same ceiling), so a sealed body reads as the builder decoded it. */
const wireJson = (text: string): unknown =>
  requestWireJson(readRequestWireBody(text, undefined), MAX_WIRE_BODY_CHARS)

/** Seals `exchanges` (`null` when an empty, duplicate or unsequenced exchange id makes the seal refuse: fail closed). */
export function sealFactCustodyView(exchanges: readonly FactExchange[]): FactCustodyView | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const refOf = (f: FactExchange): AttestedExchangeRef | null => {
    const r = view.ref(f.exchangeId)
    return 'kind' in r ? null : r
  }
  const before = (a: FactExchange, b: FactExchange): boolean => {
    const [ra, rb] = [refOf(a), refOf(b)]
    return ra !== null && rb !== null && view.order(ra, rb) === 'before'
  }
  const mayLieIn: FactCustodyView['mayLieIn'] = (x, open, close, cited) => {
    const arms = [open, close, ...cited]
    if (arms.every(c => c.hostOrder === null)) {
      const [rx, ro, rc] = [refOf(x), refOf(open), refOf(close)]
      if (x.hostOrder !== null || rx === null || ro === null || rc === null) return true
      return view.placeIn(rx, { open: ro, close: rc }) === 'inside'
    }
    if (x.hostOrder === null || arms.some(c => c.hostOrder === null)) return true
    return !arms.every(c => before(x, c)) && !arms.every(c => before(c, x))
  }
  const requestPayload = (f: FactExchange): SealedRequestBody => {
    const r = refOf(f)
    const text = r === null ? null : view.rawBodyText(r, 'request')
    if (text === null) return UNOBSERVED_BODY
    if ('kind' in text) {
      if (text.suffix === 'envelope_absent') return NO_BODY
      return text.suffix === 'pre_parsed_lossy' ? LOSSY_BODY : UNOBSERVED_BODY
    }
    const wire = view.read(text)
    return { kind: 'wire', text: wire, json: wireJson(wire) }
  }
  const responseText = (f: FactExchange): string | null => {
    const r = refOf(f)
    const text = r === null ? null : view.rawBodyText(r, 'response')
    if (text === null) return null
    if (!('kind' in text)) return view.read(text)
    return text.suffix === 'envelope_absent' || text.suffix === 'pre_parsed_lossy' ? '' : null
  }
  const recordedRequest = (f: FactExchange): RecordedRequest | null => {
    const body = requestPayload(f)
    if (body.kind === 'lossy' || body.kind === 'unobserved') return null
    const { origin, method, pathAndQuery, requestHeaders } = f
    return body.kind === 'wire'
      ? { origin, method, pathAndQuery, requestHeaders, requestBody: body.text }
      : { origin, method, pathAndQuery, requestHeaders }
  }
  return Object.freeze({ before, mayLieIn, requestPayload, responseText, recordedRequest })
}

/**
 * The host OriginQuiesceProof range `[fromSeq, toSeq]` covers every transcript exchange: bracketing the transcript with
 * `fromSeq - 1` and `toSeq + 1` keeps the fact graph's strictly increasing, non-negative integer seq integrity (a bound
 * inside the transcript, or a non-integer one, breaks it: fail closed). Only the builder's integrity check compares seq.
 */
export function quiesceRangeCovers(
  transcript: readonly RawFactExchangeInput[],
  fromSeq: unknown,
  toSeq: unknown,
): boolean {
  if (typeof fromSeq !== 'number' || typeof toSeq !== 'number') return false
  const bound = (exchangeId: string, seq: number): RawFactExchangeInput => ({
    exchangeId,
    seq,
    method: 'GET',
  })
  const lo = fromSeq === 0 ? [] : [bound('\u0000quiesce:from', fromSeq - 1)]
  const exchanges = [...lo, ...transcript, bound('\u0000quiesce:to', toSeq + 1)]
  return buildEvidenceFactGraph({ exchanges }).integrity.ok
}

type Binding =
  | { readonly id: string; readonly slots: readonly string[] }
  | 'none'
  | 'ambiguous'
  | 'overflow'
type Cells = Map<string, Map<string, CellStats>>

const SEP = '\u0000'
const PRIMARY_ID_KEYS: readonly string[] = ['id', '_id', 'uuid']
const MAX_PRIMARY_WRAPS = 4
const norm = (v: string | null | undefined): string =>
  typeof v === 'string' ? v.trim().toLowerCase() : ''
const pass = (reasonCode: string): FactPredicateOutcome => ({ ok: true, reasonCode })
const fail = (rejectedBy: string, failedStage: string): FactPredicateOutcome => ({
  ok: false,
  rejectedBy,
  failedStage,
})
const pathSegments = (f: CapabilityFact): string[] =>
  f.pathAndQuery.split('#')[0]!.split('?')[0]!.split('/')

/** `[slot, value]` over path segments and string body slots (a name shared with a non-body slot is skipped). */
function slotValues(f: ScopedCapabilityFact): Array<readonly [string, string]> | null {
  const out: Array<readonly [string, string]> = []
  for (const [i, seg] of pathSegments(f).entries()) if (seg) out.push([`p${i}`, seg])
  const shared = new Set(f.argSlots.filter(s => s.location !== 'body').map(s => s.name))
  for (const s of f.argSlots) {
    const v = f.args[s.name]
    if (s.location === 'body' && !shared.has(s.name) && typeof v === 'string')
      out.push([`b${SEP}${s.name}`, v])
  }
  return out.length > KERNEL_MAX_SLOTS_PER_FACT ? null : out
}

function bindScope(f: ScopedCapabilityFact, known: ReadonlySet<string>): Binding {
  const slots = slotValues(f)
  if (!slots) return 'overflow'
  const hits = slots.filter(([, v]) => known.has(v)),
    ids = new Set(hits.map(([, v]) => v))
  if (ids.size !== 1) return ids.size === 0 ? 'none' : 'ambiguous'
  return { id: [...ids][0]!, slots: hits.map(([k]) => k) }
}

/** Exact response leaf `id` anywhere (lists included). */
function responseCarries(f: CapabilityFact, id: string): boolean {
  let hit = false
  const onLeaf = (v: string | number | boolean): void => {
    if (typeof v !== 'boolean' && String(v) === id) hit = true
  }
  walkJsonBounded(f.responseJson, leafVisitor(onLeaf))
  return hit
}

/**
 * R3-05 review 3: the response's own primary id (`id` / `_id` / `uuid` on the root record, or on one reached through at
 * most `MAX_PRIMARY_WRAPS` single-key envelopes). A fresh secondary / foreign-key leaf (`portfolioId`, `team.id`) is
 * never a mint: it would launder a third-party resource into principal_a's entitlements.
 */
function primaryIdOf(f: CapabilityFact, id: string): boolean {
  let n = f.responseJson
  for (let d = 0; d <= MAX_PRIMARY_WRAPS; d++) {
    if (!n || typeof n !== 'object' || Array.isArray(n)) return false
    const o = n as Record<string, unknown>,
      vals = Object.values(o)
    if (
      PRIMARY_ID_KEYS.some(
        k => (typeof o[k] === 'string' || typeof o[k] === 'number') && String(o[k]) === id,
      )
    )
      return true
    n = vals.length === 1 ? vals[0] : null
  }
  return false
}

/**
 * Case-folded mention of `id` in any request form; undecodable, unsealed or unwalked input counts as a mention. A body
 * kept only pre-parsed is read through the fact graph's codec args (the values `slotValues` binds), never re-decoded.
 */
function requestMentions(f: ScopedCapabilityFact, id: string, v: FactCustodyView): boolean {
  const body = v.requestPayload(f)
  if (body.kind === 'unobserved' || (body.kind === 'lossy' && !f.decodeSucceeded)) return true
  const json = body.kind === 'wire' ? body.json : undefined
  const needle = id.toLowerCase(),
    raw = `${f.pathAndQuery}${SEP}${body.kind === 'wire' ? body.text : ''}`
  let decoded: string
  try {
    decoded = decodeURIComponent(raw.replaceAll('+', ' '))
  } catch {
    return true
  }
  if (`${raw}${SEP}${decoded}`.toLowerCase().includes(needle)) return true
  const opaque = body.kind !== 'lossy' && (json === undefined || json === null)
  if (opaque && (raw.includes('\\') || raw.includes('&#'))) return true
  let hit = false
  const walk = walkJsonBounded(
    [json ?? null, f.args],
    leafVisitor(v => {
      if (String(v).toLowerCase().includes(needle)) hit = true
    }),
  )
  return hit || walk.kind === 'budget_exhausted'
}

/** `f` names `id` anywhere: request forms, an exact response leaf, or a builder-extracted object id. */
const namesId = (f: ScopedCapabilityFact, id: string, v: FactCustodyView): boolean =>
  requestMentions(f, id, v) ||
  responseCarries(f, id) ||
  f.objectIds.some(o => o.toLowerCase() === id.toLowerCase())

/**
 * A server mint: object-path (never array) response leaf, absent from every request form, named by no earlier fact.
 * With `owner`, also a collection create: a later `owner` success addresses `<create path>/<id>` (a lookup, resolve or
 * accept echo never opens a create operation).
 */
function isMint(
  f: ScopedCapabilityFact,
  id: string,
  facts: readonly ScopedCapabilityFact[],
  owner: string | null,
  v: FactCustodyView,
): boolean {
  if (f.isReadOperation || !primaryIdOf(f, id) || requestMentions(f, id, v)) return false
  if (!facts.every(g => g === f || v.before(f, g) || !namesId(g, id, v))) return false
  const item = [...loosePath(f.pathAndQuery), id.toLowerCase()]
  const addressesItem = (g: ScopedCapabilityFact): boolean => {
    const gp = loosePath(g.pathAndQuery)
    return item.every((seg, i) => gp[i] === seg)
  }
  return (
    owner === null ||
    facts.some(
      g =>
        v.before(f, g) &&
        norm(g.canonicalActor) === owner &&
        classifyCapabilityOutcome(g) === 'success' &&
        addressesItem(g),
    )
  )
}

/**
 * Verified ids + their mint operations, or `null` when ANY claim fails custody verification (fail closed).
 * principal_b: setup create mint or addressed owner read. principal_a: a mint through one of principal_b's
 * verified create operations only (a search, join or accept echo is never entityCreatedByAttacker).
 */
function verifiedIds(
  facts: readonly ScopedCapabilityFact[],
  claims: readonly CustodyIdClaim[],
  owner: string,
  tenant: string,
  createOps: ReadonlySet<string> | null,
  v: FactCustodyView,
): { readonly ids: Set<string>; readonly mintOps: Set<string> } | null {
  const ids = new Set<string>(),
    mintOps = new Set<string>()
  for (const c of claims) {
    const hits = facts.filter(f => f.exchangeId === c.exchangeId),
      f = hits[0]
    if (hits.length !== 1 || !f || !c.id) return null
    if (norm(f.canonicalActor) !== owner || norm(f.tenant) !== tenant) return null
    if (classifyCapabilityOutcome(f) !== 'success') return null
    const minted =
      isMint(f, c.id, facts, createOps === null ? owner : null, v) &&
      (createOps === null || createOps.has(opKey(f)))
    const addressed =
      createOps === null &&
      f.isReadOperation &&
      pathSegments(f).includes(c.id) &&
      responseCarries(f, c.id)
    if (!minted && !addressed) return null
    if (minted) mintOps.add(opKey(f))
    ids.add(c.id)
  }
  return { ids, mintOps }
}

/** Lossy path segments (decoded, case-folded, matrix params and dot segments resolved): ONLY widens counters. */
function loosePath(raw: string): string[] {
  const out: string[] = []
  for (const seg of raw.split('#')[0]!.split('?')[0]!.split('/')) {
    let d: string
    try {
      d = decodeURIComponent(seg.split(';')[0]!).toLowerCase()
    } catch {
      d = '*'
    }
    if (d === '..') out.pop()
    else if (d !== '' && d !== '.') out.push(d)
  }
  return out
}

/** Counter keys: the case/dot-folded operation key, plus the path with each R slot position wildcarded. */
function counterKeys(f: ScopedCapabilityFact, rPos: ReadonlySet<number>): string[] {
  const head = `${norm(f.origin)}${SEP}${f.method.toUpperCase()}`,
    segs = loosePath(f.pathAndQuery)
  const keys = [`${norm(f.origin)}${SEP}${loosePath(f.operationKey).join('/')}`]
  for (const i of rPos)
    if (i < segs.length)
      keys.push([head, segs.length, i, segs.map((x, j) => (j === i ? '*' : x)).join('/')].join(SEP))
  return keys
}

/** `f`'s exact key with its path-bound custody id replaced by `r` (`null` when any bound slot is not a path slot). */
function swappedExactKey(f: CapabilityFact, slots: readonly string[], r: string): string | null {
  if (!slots.every(k => k.startsWith('p'))) return null
  const path = f.pathAndQuery.split('#')[0]!.split('?')[0]!,
    at = new Set(slots.map(k => Number(k.slice(1))))
  const swapped = path
    .split('/')
    .map((seg, i) => (at.has(i) ? r : seg))
    .join('/')
  return exactKey({ ...f, pathAndQuery: swapped + f.pathAndQuery.slice(path.length) })
}

/** `bump` that reports whether it opened a new (key, principal) cell entry. */
function tally(cells: Cells, key: string, actor: string, o: CapabilityOutcome): number {
  const fresh = !cells.get(key)?.has(actor)
  bump(cells, key, actor, o)
  return fresh ? 1 : 0
}

function reachable(edges: ReadonlyMap<string, ReadonlySet<string>>, from: string): Set<string> {
  const seen = new Set<string>(),
    queue = [...(edges.get(from) ?? [])]
  for (let n = queue.shift(); n !== undefined; n = queue.shift()) {
    if (seen.has(n)) continue
    seen.add(n)
    queue.push(...(edges.get(n) ?? []))
  }
  return seen
}

/** `P <_(T,S) Q`: principal_a strictly below principal_b inside tenant T on scope S (never cross-tenant). */
export function assessScopedCapabilityDominance(q: ScopedDominanceQuery): FactPredicateOutcome {
  const tenant = norm(q.tenant),
    a = norm(q.inferior),
    b = norm(q.superior)
  if (!tenant || !a || !b || a === b) return fail('missing_principal', 'principal_binding')
  if (q.scope.kind === 'tenant_global') {
    const dom = assessCapabilityDominance(buildCapabilityLattice(q.facts), tenant, a, b)
    return dom ? pass('tenant_global_dominance') : fail('not_dominated', 'scoped_lattice')
  }
  const v = sealFactCustodyView(q.facts)
  if (!v) return fail('custody_view_unsealable', 'custody_binding')
  const r = q.scope.id,
    sup = verifiedIds(q.facts, q.superiorIds, b, tenant, null, v),
    ent = sup && verifiedIds(q.facts, q.inferiorEntitledIds, a, tenant, sup.mintOps, v)
  if (!sup || !ent) return fail('custody_claim_unverified', 'custody_binding')
  if ([...ent.ids].some(id => sup.ids.has(id)))
    return fail('custody_id_conflict', 'custody_binding')
  if (!sup.ids.has(r)) return fail('scope_not_custody_attested', 'custody_binding')
  const known = new Set([...sup.ids, ...ent.ids])
  const rows = q.facts.flatMap(f => {
    const actor = norm(f.canonicalActor),
      o = classifyCapabilityOutcome(f)
    if (norm(f.tenant) !== tenant || !actor || o === 'neutral') return []
    return [{ f, actor, o, op: opKey(f), bind: bindScope(f, known) }]
  })
  const onR = rows.filter(x => typeof x.bind === 'object' && x.bind.id === r)
  const rExact = new Set(onR.flatMap(x => exactKey(x.f) ?? [])),
    rl = r.toLowerCase()
  const rPos = new Set(
    onR.flatMap(x => loosePath(x.f.pathAndQuery).flatMap((seg, i) => (seg === rl ? [i] : []))),
  )
  // `scoped`: every row touching R (bound, a loose path segment, or any request mention) under the lossy counter keys,
  // so an aliased principal_a success on R itself breaks witness purity.
  const op: Cells = new Map(),
    scoped: Cells = new Map(),
    exact: Cells = new Map(),
    exactKeys = new Map<string, string[]>()
  let cells = 0
  for (const { f, actor, o, bind } of rows) {
    const entitled =
      actor === a &&
      o === 'success' &&
      typeof bind === 'object' &&
      ent.ids.has(bind.id) &&
      rExact.has(swappedExactKey(f, bind.slots, r) ?? SEP) &&
      ![...sup.ids].some(id => namesId(f, id, v))
    const keys = counterKeys(f, rPos),
      ek = exactKey(f),
      onScope = typeof bind === 'object' && bind.id === r
    if (!entitled) for (const ck of keys) cells += tally(op, ck, actor, o)
    if (onScope || loosePath(f.pathAndQuery).includes(rl) || requestMentions(f, r, v))
      for (const ck of keys) cells += tally(scoped, ck, actor, o)
    if (onScope && ek !== null) {
      cells += tally(exact, ek, actor, o)
      exactKeys.set(ek, keys)
    }
    if (cells > KERNEL_MAX_SCOPE_CELLS) return fail('scope_cells_oversized', 'scoped_lattice')
  }
  // Replay-unstable evidence counts on BOTH counter sides (it may be either outcome).
  const succOps = new Map<string, Set<string>>(),
    denOps = new Map<string, Set<string>>()
  for (const [k, byActor] of op) {
    for (const [p, st] of byActor) {
      if (st.s > 0 || st.u > 0) succOps.set(p, (succOps.get(p) ?? new Set()).add(k))
      if (st.d > 0 || st.u > 0) denOps.set(p, (denOps.get(p) ?? new Set()).add(k))
    }
  }
  const counter = (p: string, s: string): boolean =>
    [...(succOps.get(p) ?? [])].some(k => denOps.get(s)?.has(k))
  if (counter(a, b)) return fail('counter_cell_veto', 'scoped_lattice')
  const edges = new Map<string, Set<string>>()
  for (const [ek, byActor] of exact) {
    const sc = exactKeys.get(ek)!.map(ck => scoped.get(ck)!)
    for (const [p, sp] of byActor) {
      if (!pureDenied(sp) || !sc.every(m => pureDenied(m.get(p)))) continue
      for (const [s, ss] of byActor)
        if (p !== s && pureSuccess(ss) && sc.every(m => pureSuccess(m.get(s))) && !counter(p, s))
          edges.set(p, (edges.get(p) ?? new Set()).add(s))
    }
  }
  const fromA = reachable(edges, a)
  if (!fromA.has(b)) return fail('not_dominated_on_scope', 'scoped_lattice')
  if (fromA.has(a) || reachable(edges, b).has(b)) return fail('dominance_cycle', 'scoped_lattice')
  return pass('scoped_resource_dominance')
}
