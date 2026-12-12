/**
 * Recall v11 Move 4a — K3 observed capability lattice (pure confirmation-kernel core).
 *
 * Orders principals by OBSERVED capability only (no role-name tables or rank heuristics), comparing ONF-identical
 * operations inside ONE tenant. Distinct auth states of one user are just distinct opaque principals.
 *   - Denied: 401/403 (non-substantive) or a 2xx GraphQL envelope whose EVERY error is FORBIDDEN/UNAUTHENTICATED
 *     with null data. 400/404/422/5xx and other typed errors are neutral.
 *   - Success: 2xx + semantic `ok` + substantive, non-error body.
 *   - Edge `p ≺ q`: >=1 stable witness cell (p only denied, q only succeeded) AND zero counter cells. Closure-cycle
 *     principals are poisoned; inferred edges contradicted by a counter cell are dropped.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { mayLieInWindow, precedes } from './host-window.ts'
import type { FactExchange, FactPredicateOutcome } from '../fact-graph/types.ts'
import { extractWireLeafSet } from '../wire-leaves.ts'
import { collectLeaves, type LeafWalk } from './json-leaves.ts'

/** Structural fact view; `replayVerified: false` marks a replay disagreement. */
export type CapabilityFact = Pick<
  FactExchange,
  | 'exchangeId'
  | 'seq'
  | 'origin'
  | 'transport'
  | 'operationKey'
  | 'pathAndQuery'
  | 'isReadOperation'
  | 'canonicalActor'
  | 'tenant'
  | 'status'
  | 'semanticOutcome'
  | 'hasTypedDenialError'
  | 'isSubstantive'
  | 'requestJson'
  | 'requestBody'
  | 'responseJson'
  | 'hostOrder'
> & { readonly replayVerified?: boolean | null }

export type CapabilityOutcome = 'success' | 'denied' | 'neutral' | 'unstable'

export interface TenantCapabilityLattice {
  readonly principals: readonly string[]
  /** `edgeKey(p, q)` present iff `p ≺ q` after closure and fail-closed pruning. */
  readonly dominance: ReadonlySet<string>
}
export interface CapabilityLattice {
  readonly tenants: ReadonlyMap<string, TenantCapabilityLattice>
}

export interface SuperiorTargetMutationInput {
  readonly facts: readonly CapabilityFact[]
  readonly actor: string
  readonly target: string
  readonly mutationExchangeId: string
  readonly beforeExchangeId: string
  readonly afterExchangeId: string
  readonly actorSubjectId?: string | null
  readonly targetSubjectId?: string | null
}

const MAX_LATTICE_FACTS = 4096,
  MAX_LATTICE_PRINCIPALS = 64,
  MAX_SHAPE_DEPTH = 6,
  MAX_SHAPE_ITEMS = 16,
  MAX_GQL_ERRORS = 32,
  MAX_VALUE_DEPTH = 16
const GQL_AUTHZ_CODES: ReadonlySet<string> = new Set(['FORBIDDEN', 'UNAUTHENTICATED'])
const SEP = '\u0000'

const norm = (v: string | null | undefined): string =>
  typeof v === 'string' ? v.trim().toLowerCase() : ''
const edgeKey = (inferior: string, superior: string): string => `${inferior}${SEP}${superior}`
const isRec = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)
const pass = (reasonCode: string): FactPredicateOutcome => ({ ok: true, reasonCode })
const fail = (rejectedBy: string, failedStage: string): FactPredicateOutcome => ({
  ok: false,
  rejectedBy,
  failedStage,
})

function isGraphqlAuthzDenial(json: unknown): boolean {
  if (!isRec(json)) return false
  const errs = json.errors
  if (!Array.isArray(errs) || errs.length === 0 || errs.length > MAX_GQL_ERRORS) return false
  const data = json.data
  if (
    data !== undefined &&
    data !== null &&
    !(isRec(data) && Object.values(data).every(v => v === null))
  )
    return false
  return errs.every(e => {
    const code = isRec(e) && isRec(e.extensions) ? e.extensions.code : undefined
    return typeof code === 'string' && GQL_AUTHZ_CODES.has(code.trim().toUpperCase())
  })
}

/** Only 401/403 or an all-authz GraphQL envelope is `denied`. */
export function classifyCapabilityOutcome(f: CapabilityFact): CapabilityOutcome {
  if (f.replayVerified === false) return 'unstable'
  if (isHttpAuthDenied(f.status)) return f.isSubstantive ? 'neutral' : 'denied'
  if (!isHttp2xx(f.status)) return 'neutral'
  if (f.transport === 'graphql' && isGraphqlAuthzDenial(f.responseJson)) return 'denied'
  return f.semanticOutcome === 'ok' && f.isSubstantive && !f.hasTypedDenialError
    ? 'success'
    : 'neutral'
}

function argShape(node: unknown, depth = 0): string {
  if (depth > MAX_SHAPE_DEPTH) return '?'
  if (node === null || node === undefined) return 'n'
  if (Array.isArray(node))
    return `[${[...new Set(node.slice(0, MAX_SHAPE_ITEMS).map(x => argShape(x, depth + 1)))].sort().join(',')}]`
  if (isRec(node))
    return `{${Object.keys(node)
      .sort()
      .map(k => `${JSON.stringify(k)}:${argShape(node[k], depth + 1)}`)
      .join(',')}}`
  return typeof node === 'string'
    ? 's'
    : typeof node === 'number'
      ? 'd'
      : typeof node === 'boolean'
        ? 'b'
        : '?'
}

/** Exact request value encoding (sorted keys); `null` = too deep (fail closed). */
function canonValue(node: unknown, depth = 0): string | null {
  if (depth > MAX_VALUE_DEPTH) return null
  if (Array.isArray(node)) {
    const parts = node.map(x => canonValue(x, depth + 1))
    return parts.includes(null) ? null : `[${parts.join(',')}]`
  }
  if (isRec(node)) {
    const parts = Object.keys(node)
      .sort()
      .map(k => {
        const v = canonValue(node[k], depth + 1)
        return v === null ? null : `${JSON.stringify(k)}:${v}`
      })
    return parts.includes(null) ? null : `{${parts.join(',')}}`
  }
  return node === undefined ? 'u' : (JSON.stringify(node) ?? '?')
}

/** Query pairs are percent-encoded so `&`/`=` inside keys or values never collide. */
function splitTarget(pathAndQuery: string): { path: string; query: string } {
  const raw = pathAndQuery.split('#')[0] ?? '',
    qi = raw.indexOf('?')
  const pairs =
    qi >= 0
      ? [...new URLSearchParams(raw.slice(qi + 1))].map(
          ([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`,
        )
      : []
  return { path: qi >= 0 ? raw.slice(0, qi) : raw, query: pairs.sort().join('&') }
}

/** Lossy normalized path — ONLY widens guard/counter scope. */
function looseTarget(pathAndQuery: string): string {
  const { path, query } = splitTarget(pathAndQuery),
    segs: string[] = []
  for (const seg of path.toLowerCase().split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') segs.pop()
    else segs.push(seg)
  }
  return `/${segs.join('/')}?${query}`
}

/** Witness identity: byte-exact target + request values; `null` = never a witness. */
export function exactKey(f: CapabilityFact): string | null {
  const body =
    f.requestJson !== undefined && f.requestJson !== null
      ? canonValue(f.requestJson)
      : JSON.stringify(f.requestBody ?? null)
  const { path, query } = splitTarget(f.pathAndQuery)
  return body === null ? null : [norm(f.origin), f.operationKey, `${path}?${query}`, body].join(SEP)
}
/** Guard identity: loose target + argument shape. */
const targetKey = (f: CapabilityFact): string =>
  [norm(f.origin), f.operationKey, looseTarget(f.pathAndQuery), argShape(f.requestJson)].join(SEP)
/** Capability identity: operation + argument shape across ALL objects (object ACLs are not role evidence). */
export const opKey = (f: CapabilityFact): string =>
  [norm(f.origin), f.operationKey, argShape(f.requestJson)].join(SEP)

export interface CellStats {
  s: number
  d: number
  u: number
}
type ActorStats = Map<string, CellStats>
interface TenantCells {
  readonly exact: Map<string, ActorStats>
  readonly op: Map<string, ActorStats>
  readonly exactOp: Map<string, string>
}

export function bump(
  cells: Map<string, ActorStats>,
  key: string,
  actor: string,
  outcome: CapabilityOutcome,
): void {
  const byActor = cells.get(key) ?? new Map<string, CellStats>()
  cells.set(key, byActor)
  const st = byActor.get(actor) ?? { s: 0, d: 0, u: 0 }
  byActor.set(actor, st)
  if (outcome === 'success') st.s += 1
  else if (outcome === 'denied') st.d += 1
  else st.u += 1
}

function groupByTenant(facts: readonly CapabilityFact[]): Map<string, TenantCells> {
  const out = new Map<string, TenantCells>()
  for (const f of facts) {
    const tenant = norm(f.tenant),
      actor = norm(f.canonicalActor)
    if (!tenant || !actor) continue
    const outcome = classifyCapabilityOutcome(f)
    if (outcome === 'neutral') continue
    const cells = out.get(tenant) ?? { exact: new Map(), op: new Map(), exactOp: new Map() }
    out.set(tenant, cells)
    const op = opKey(f),
      exact = exactKey(f)
    bump(cells.op, op, actor, outcome)
    if (exact !== null) {
      bump(cells.exact, exact, actor, outcome)
      cells.exactOp.set(exact, op)
    }
  }
  return out
}

export const pureDenied = (st: CellStats | undefined): boolean =>
  Boolean(st && st.d > 0 && st.s === 0 && st.u === 0)
export const pureSuccess = (st: CellStats | undefined): boolean =>
  Boolean(st && st.s > 0 && st.d === 0 && st.u === 0)

function buildTenantLattice(cells: TenantCells): TenantCapabilityLattice {
  const principals = [...new Set([...cells.op.values()].flatMap(m => [...m.keys()]))].sort()
  if (principals.length > MAX_LATTICE_PRINCIPALS)
    return { principals: Object.freeze(principals), dominance: new Set<string>() }
  const counter = new Set<string>(),
    edges = new Map<string, Set<string>>()
  // Counter cells are operation-wide (any object).
  for (const byActor of cells.op.values()) {
    for (const [p, sp] of byActor)
      for (const [q, sq] of byActor) if (p !== q && sp.s > 0 && sq.d > 0) counter.add(edgeKey(p, q))
  }
  // Witness edge: byte-identical request AND operation-wide purity for both principals, never against a counter.
  for (const [exact, byActor] of cells.exact) {
    const opStats = cells.op.get(cells.exactOp.get(exact)!)!
    for (const [p, sp] of byActor) {
      if (!pureDenied(sp) || !pureDenied(opStats.get(p))) continue
      for (const [q, sq] of byActor)
        if (
          p !== q &&
          pureSuccess(sq) &&
          pureSuccess(opStats.get(q)) &&
          !counter.has(edgeKey(p, q))
        )
          edges.set(p, (edges.get(p) ?? new Set()).add(q))
    }
  }
  // Closure-cycle principals are poisoned; inferred edges contradicted by a counter cell are dropped.
  const reach = new Map(principals.map(p => [p, reachable(edges, p)] as const))
  const dominance = new Set<string>()
  for (const [p, from] of reach)
    for (const q of from)
      if (p !== q && !counter.has(edgeKey(p, q)) && !from.has(p) && !reach.get(q)!.has(q))
        dominance.add(edgeKey(p, q))
  return { principals: Object.freeze(principals), dominance }
}

/** Shared closure primitive: every node reachable from `from` over >= 1 edge (`from` itself only through a cycle). */
function reachable<T>(edges: ReadonlyMap<T, ReadonlySet<T>>, from: T): Set<T> {
  const seen = new Set<T>(),
    queue = [...(edges.get(from) ?? [])]
  for (let n = queue.shift(); n !== undefined; n = queue.shift()) {
    if (seen.has(n)) continue
    seen.add(n)
    queue.push(...(edges.get(n) ?? []))
  }
  return seen
}

/** Per-tenant lattice; oversized input fails closed to empty. */
export function buildCapabilityLattice(facts: readonly CapabilityFact[]): CapabilityLattice {
  const tenants = new Map<string, TenantCapabilityLattice>()
  if (facts.length > MAX_LATTICE_FACTS) return { tenants }
  for (const [tenant, cells] of groupByTenant(facts)) tenants.set(tenant, buildTenantLattice(cells))
  return { tenants }
}

/** True iff `inferior ≺ superior` inside `tenant` (never cross-tenant). */
export function assessCapabilityDominance(
  lattice: CapabilityLattice,
  tenant: string,
  inferior: string,
  superior: string,
): boolean {
  const p = norm(inferior),
    q = norm(superior),
    t = lattice.tenants.get(norm(tenant))
  return Boolean(t && p && q && p !== q && t.dominance.has(edgeKey(p, q)))
}

const uniqueById = (facts: readonly CapabilityFact[], id: string): CapabilityFact | null => {
  const hits = facts.filter(f => f.exchangeId === id)
  return hits.length === 1 ? hits[0]! : null
}

/** Request leaves into `out`; a raw body the builder left undecoded goes through the shared wire codec. */
function requestLeaves(f: CapabilityFact, out: Set<string>): LeafWalk {
  if (f.requestJson !== undefined && f.requestJson !== null)
    return collectLeaves(f.requestJson, out)
  if (typeof f.requestBody !== 'string' || !f.requestBody.trim()) return 'complete'
  const w = extractWireLeafSet({ body: f.requestBody })
  for (const l of w.leaves) out.add(norm(l.value))
  return w.truncated || w.bodyFormat === 'opaque' ? 'budget_exhausted' : 'complete'
}

/**
 * `yes` iff `subject` is a whole path segment, query value, or request leaf (case-folded); `unknown` when absent from
 * a request body the leaf walk could not fully see or decode (never proven absent).
 */
function referencesSubject(f: CapabilityFact, subject: string): 'yes' | 'no' | 'unknown' {
  if (!subject) return 'no'
  const tokens = new Set<string>(),
    { path } = splitTarget(f.pathAndQuery)
  for (const seg of path.split('/')) tokens.add(norm(seg))
  const raw = f.pathAndQuery.split('#')[0] ?? '',
    qi = raw.indexOf('?')
  if (qi >= 0) for (const [, v] of new URLSearchParams(raw.slice(qi + 1))) tokens.add(norm(v))
  const walk = requestLeaves(f, tokens)
  if (tokens.has(subject) || tokens.has(norm(encodeURIComponent(subject)))) return 'yes'
  return walk === 'complete' && !mentionsSubject(f, subject) ? 'no' : 'unknown'
}

const isWordChar = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c === '_')
/** Lenient `%XX` run decode (invalid UTF-8 becomes U+FFFD, never throws). */
const pctDecode = (s: string): string =>
  s.replace(/(?:%[0-9a-f]{2})+/gi, m =>
    new TextDecoder().decode(Uint8Array.from(m.slice(1).split('%'), h => parseInt(h, 16))),
  )
/** Lenient JSON `\uXXXX` / `\"` and XML numeric char-ref decode (out-of-range refs stay raw). */
const unescapeText = (s: string): string =>
  s.replace(
    /\\u([0-9a-f]{4})|\\(["\\/])|&#x([0-9a-f]{1,6});|&#([0-9]{1,7});/gi,
    (m, u?: string, c?: string, hx?: string, dec?: string) => {
      if (c) return c
      const cp = u ? parseInt(u, 16) : hx ? parseInt(hx, 16) : parseInt(dec ?? '', 10)
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m
    },
  )
/**
 * Delimited, case-folded mention of `subject` anywhere in the request body text (keys, structured part bodies, list
 * values; raw, percent-decoded, or JSON/XML-unescaped): a body mentioning it without an exact leaf match is never
 * proven absent.
 */
function mentionsSubject(f: CapabilityFact, subject: string): boolean {
  let text = typeof f.requestBody === 'string' ? f.requestBody : ''
  if (f.requestJson !== undefined && f.requestJson !== null) {
    try {
      text +=
        SEP + (typeof f.requestJson === 'string' ? f.requestJson : JSON.stringify(f.requestJson))
    } catch {
      return true
    }
  }
  const pct = pctDecode(text.replaceAll('+', ' '))
  text = [text, pct, unescapeText(text), unescapeText(pct)].join(SEP).toLowerCase()
  for (const needle of new Set([subject, norm(encodeURIComponent(subject))]))
    for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + 1))
      if (!isWordChar(text[i - 1]) && !isWordChar(text[i + needle.length])) return true
  return false
}

/** Non-read exchange that may have changed state (anything but a clean 4xx). */
const mayHaveMutated = (f: CapabilityFact): boolean =>
  !f.isReadOperation && !(typeof f.status === 'number' && f.status >= 400 && f.status < 500)

/**
 * Owner-demotion guard: confirms only when a strictly inferior actor (pre-mutation lattice, same tenant, post-epoch
 * evidence) made a successful mutation NAMING the target subject, after which the target lost a byte-identical
 * operation (before = success, after = 401/403) with no intervening state change. Self-targeting is rejected.
 */
export function evaluateSuperiorTargetMutation(
  input: SuperiorTargetMutationInput,
): FactPredicateOutcome {
  const a = norm(input.actor),
    t = norm(input.target)
  if (!a || !t) return fail('missing_principal', 'principal_binding')
  if (a === t) return fail('self_target_mutation', 'principal_binding')
  const as = norm(input.actorSubjectId) || a,
    ts = norm(input.targetSubjectId) || t
  if (as === ts) return fail('self_target_mutation', 'principal_binding')
  if (input.facts.length > MAX_LATTICE_FACTS)
    return fail('lattice_input_oversized', 'capability_lattice')
  const m = uniqueById(input.facts, input.mutationExchangeId)
  const b = uniqueById(input.facts, input.beforeExchangeId),
    r = uniqueById(input.facts, input.afterExchangeId)
  if (!m || !b || !r) return fail('exchange_not_found', 'exchange_binding')
  const tenant = norm(m.tenant)
  if (
    !tenant ||
    norm(m.canonicalActor) !== a ||
    m.isReadOperation ||
    !isHttp2xx(m.status) ||
    m.semanticOutcome !== 'ok' ||
    m.hasTypedDenialError ||
    m.replayVerified === false
  )
    return fail('mutation_not_effective', 'mutation')
  if (
    norm(b.canonicalActor) !== t ||
    norm(r.canonicalActor) !== t ||
    norm(b.tenant) !== tenant ||
    norm(r.tenant) !== tenant
  ) {
    return fail('readback_principal_mismatch', 'readback_binding')
  }
  const cell = targetKey(b),
    exact = exactKey(b)
  if (exact === null || exactKey(r) !== exact || targetKey(m) === cell)
    return fail('readback_not_onf_identical', 'readback_binding')
  const mPath = looseTarget(m.pathAndQuery).split('?')[0]!,
    bPath = looseTarget(b.pathAndQuery).split('?')[0]!
  if (bPath === mPath || bPath.startsWith(`${mPath}/`))
    return fail('readback_resource_mutated', 'readback_binding')
  if (!precedes(b, m) || !precedes(m, r)) return fail('readback_order', 'readback_binding')
  if (classifyCapabilityOutcome(b) !== 'success' || classifyCapabilityOutcome(r) !== 'denied') {
    return fail('capability_not_revoked', 'capability_readback')
  }
  const sameCell = input.facts.filter(f => norm(f.tenant) === tenant && targetKey(f) === cell)
  for (const f of sameCell) {
    const who = norm(f.canonicalActor),
      o = classifyCapabilityOutcome(f)
    if (who === t && o === 'unstable') return fail('readback_unstable', 'capability_readback')
    if (who === t && f.seq < m.seq && o === 'denied')
      return fail('target_access_unstable_before', 'capability_readback')
    if (who === t && f.seq > m.seq && o === 'success')
      return fail('target_access_restored', 'capability_readback')
    if (
      who !== t &&
      who &&
      o === 'denied' &&
      f.seq > m.seq &&
      sameCell.some(
        g =>
          norm(g.canonicalActor) === who &&
          g.seq < m.seq &&
          classifyCapabilityOutcome(g) === 'success',
      )
    )
      return fail('revocation_not_target_specific', 'capability_readback')
  }
  if (referencesSubject(m, ts) !== 'yes') return fail('mutation_not_target_bound', 'mutation')
  // BH83: seq is completion-ordered; a state change straddling the b..r window counts as intervening.
  const inWin = (f: CapabilityFact) => f !== b && f !== r && mayLieInWindow(f, b, r, [m])
  if (input.facts.some(f => f !== m && inWin(f) && mayHaveMutated(f)))
    return fail('intervening_mutation', 'capability_readback')
  // Stale epoch: drop evidence predating any state change naming either principal. A change the leaf walk could not
  // fully see fails closed: advancing would also drop counter cells, keeping would keep a stale witness.
  const named = input.facts.filter(f => f !== m && f.seq < m.seq && mayHaveMutated(f))
  const refs = named.map(f => [referencesSubject(f, as), referencesSubject(f, ts)])
  if (refs.some(x => !x.includes('yes') && x.includes('unknown')))
    return fail('leaf_walk_budget_exhausted', 'capability_lattice')
  // BH95: host order places evidence against each epoch change; one that straddles a change is unplaceable.
  const epochs = named.filter((_, i) => refs[i]!.includes('yes'))
  const prior = input.facts.filter(f => f.seq < m.seq && !epochs.includes(f))
  if (prior.some(f => epochs.some(e => !precedes(e, f) && !precedes(f, e))))
    return fail('epoch_order_unplaced', 'capability_lattice')
  const lattice = buildCapabilityLattice(prior.filter(f => epochs.every(e => precedes(e, f))))
  if (!assessCapabilityDominance(lattice, tenant, a, t))
    return fail('actor_not_strictly_inferior', 'capability_lattice')
  return pass('inferior_actor_revoked_superior_capability')
}
