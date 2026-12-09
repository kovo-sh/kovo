/**
 * Within-tier work ordering for the host earned-completion ledger: route-family diversity, so concurrent workers
 * spread across every resource family / API namespace instead of all receiving the alphabetically first route for the
 * whole run.
 *
 * Everything here is structural over the obligation signature (path segment shapes, HTTP method safety, attempt and
 * lease counts) — never target names, semantic words, or numeric caps. Tier semantics are always preserved: diversity
 * only reorders rows inside one impact tier. An optional model-ranked family order (`FamilyPriorityRanks`, produced
 * once per run by `llm-route-triage.ts`) becomes the primary within-tier key right after the anti-pileup lease /
 * attempt tallies; the structural risk score is then only the `--no-llm` / unranked tie-breaker. Static build-asset
 * exclusion is not decided here: every coverage caller
 * routes through the shared structural classifier (`core/discovery/harvest-route-class.ts`).
 *
 * Pure, synchronous, zero I/O, zero module-level mutable state (per-call memo maps only).
 */
import type { ObligationTier } from '../ports/kovo-scan-runtime.ts'

/** RFC 9110 safe methods plus the GraphQL read operation; anything else (incl. `ALL` / `EVENT`) may change state. */
export const SAFE_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'TRACE',
  'QUERY',
])

export const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** The obligation fields ordering reads (structural subset of `CoverageObligation`). */
export interface PrioritizedObligation {
  readonly key: string
  readonly method: string
  readonly pathTemplate: string
  readonly tier: ObligationTier
  readonly attempts: number
}

const pathOnly = (path: string): string => {
  const cut = path.search(/[?#]/)
  return cut === -1 ? path : path.slice(0, cut)
}

// ---- route family / namespace --------------------------------------------------------------------------------

/** Template placeholders: `:id`, `[id]`, `[...slug]`, `[[...slug]]`, `{id}`, `<id>`, `*` / `*rest`. */
const TEMPLATE_PARAM_RE = /^(?::.+|\[{1,2}[^\]]+\]{1,2}|\{[^}]+\}|<[^>]+>|\*.*)$/
/** Concrete object identifiers: UUIDs, decimal ids, 24-hex document ids. */
const CONCRETE_ID_RE =
  /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d+|[0-9a-f]{24})$/i
/** API version segment (`v1`, `v2beta`, `v1.2`). */
const VERSION_SEGMENT_RE = /^v\d+(?:[.\w-]*)$/i

const isObjectIdSegment = (s: string): boolean =>
  TEMPLATE_PARAM_RE.test(s) || CONCRETE_ID_RE.test(s)
const segmentsOf = (pathTemplate: string): string[] =>
  pathOnly(pathTemplate)
    .split('/')
    .filter(s => s.length > 0)

/** Route shape: every object-id segment replaced by `{id}` (concrete ids and template syntaxes collapse together). */
export function normalizeRouteShape(pathTemplate: string): string {
  return `/${segmentsOf(pathTemplate)
    .map(s => (isObjectIdSegment(s) ? '{id}' : s))
    .join('/')}`
}

/**
 * Resource family of a route: the path with every object-id segment removed, so a collection and its per-object
 * routes share one family (`/x/items` and `/x/items/[itemId]`) while nested sub-resources stay distinct.
 */
export function extractRouteFamily(pathTemplate: string): string {
  return `/${segmentsOf(pathTemplate)
    .filter(s => !isObjectIdSegment(s))
    .join('/')}`
}

/** API namespace: the first segment plus a following version segment (`/api/v1`, `/rest`, `/graphql`, `/`). */
export function extractApiNamespace(pathTemplate: string): string {
  const [first, second] = segmentsOf(pathTemplate)
  if (first === undefined || isObjectIdSegment(first)) return '/'
  return second !== undefined && VERSION_SEGMENT_RE.test(second)
    ? `/${first}/${second}`
    : `/${first}`
}

/**
 * Within-tier structural risk (higher = earlier): one point each for an object-id segment (template placeholder or
 * concrete id syntax) and a state-changing method (RFC 9110 method safety). Parameterized / mutating routes therefore
 * rank ahead of unparameterized collection GETs. Never reads path words: segment names carry no risk.
 */
export function computeObligationRiskScore(
  o: Pick<PrioritizedObligation, 'method' | 'pathTemplate'>,
): number {
  const parameterized = segmentsOf(o.pathTemplate).some(isObjectIdSegment)
  const mutating = !SAFE_METHODS.has(o.method.trim().toUpperCase())
  return Number(parameterized) + Number(mutating)
}

/** Route family -> priority rank (`0` = highest). Empty = unranked (structural risk ordering only). */
export type FamilyPriorityRanks = ReadonlyMap<string, number>
const NO_RANKS: FamilyPriorityRanks = new Map()

// ---- diversity index -----------------------------------------------------------------------------------------

interface RouteShape {
  readonly family: string
  readonly namespace: string
  readonly risk: number
}

/** Per-call family / namespace attempt and lease tallies (memoised route shapes; dropped when the call returns). */
class DiversityIndex {
  private readonly shapes = new Map<string, RouteShape>()
  readonly familyAttempts = new Map<string, number>()
  readonly namespaceAttempts = new Map<string, number>()
  readonly familyLeases = new Map<string, number>()
  readonly namespaceLeases = new Map<string, number>()

  readonly ranks: FamilyPriorityRanks

  constructor(
    all: Iterable<PrioritizedObligation>,
    leases: Iterable<PrioritizedObligation> = [],
    ranks: FamilyPriorityRanks = NO_RANKS,
  ) {
    this.ranks = ranks
    for (const o of all) {
      const s = this.shape(o)
      bump(this.familyAttempts, s.family, o.attempts)
      bump(this.namespaceAttempts, s.namespace, o.attempts)
    }
    for (const o of leases) {
      const s = this.shape(o)
      bump(this.familyLeases, s.family, 1)
      bump(this.namespaceLeases, s.namespace, 1)
    }
  }

  shape(o: PrioritizedObligation): RouteShape {
    const memoKey = `${o.method}\u0000${o.pathTemplate}`
    let s = this.shapes.get(memoKey)
    if (s === undefined) {
      s = {
        family: extractRouteFamily(o.pathTemplate),
        namespace: extractApiNamespace(o.pathTemplate),
        risk: computeObligationRiskScore(o),
      }
      this.shapes.set(memoKey, s)
    }
    return s
  }

  /** Lower = handed out first (see `selectDiverseNextObligation` for the key order). */
  compare(a: PrioritizedObligation, b: PrioritizedObligation): number {
    const sa = this.shape(a)
    const sb = this.shape(b)
    return (
      a.tier - b.tier ||
      tally(this.familyLeases, sa.family) - tally(this.familyLeases, sb.family) ||
      tally(this.familyAttempts, sa.family) - tally(this.familyAttempts, sb.family) ||
      this.rank(sa.family) - this.rank(sb.family) ||
      tally(this.namespaceLeases, sa.namespace) - tally(this.namespaceLeases, sb.namespace) ||
      tally(this.namespaceAttempts, sa.namespace) - tally(this.namespaceAttempts, sb.namespace) ||
      a.attempts - b.attempts ||
      sb.risk - sa.risk ||
      byString(a.key, b.key)
    )
  }

  /** Model rank of a family; an unranked family sorts after every ranked one (all-equal when no ranks are set). */
  private rank(family: string): number {
    return this.ranks.size === 0 ? 0 : (this.ranks.get(family) ?? Number.MAX_SAFE_INTEGER)
  }
}

const tally = (m: ReadonlyMap<string, number>, k: string): number => m.get(k) ?? 0
const bump = (m: Map<string, number>, k: string, by: number): void => {
  m.set(k, tally(m, k) + by)
}

/**
 * The next obligation to hand a worker from `candidates` (claimable rows), given every ledger obligation (attempt
 * history) and the obligations other workers currently hold (`activeLeases`). Order: tier; fewest active leases on
 * the route family (never pile two workers on one family while an unleased family exists); fewest attempts across
 * the family; model family rank (when `familyPriorityRanks` is non-empty); fewest leases / attempts across the API
 * namespace; fewest attempts on the row; highest structural risk; obligation key (final stable tie-break only).
 */
export function selectDiverseNextObligation<O extends PrioritizedObligation>(
  candidates: readonly O[],
  allObligations: Iterable<PrioritizedObligation>,
  activeLeases: Iterable<PrioritizedObligation>,
  familyPriorityRanks: FamilyPriorityRanks = NO_RANKS,
): O | undefined {
  const index = new DiversityIndex(allObligations, activeLeases, familyPriorityRanks)
  let best: O | undefined
  for (const c of candidates) if (best === undefined || index.compare(c, best) < 0) best = c
  return best
}

/**
 * Tier-preserving, route-family-interleaved order for frontier rendering and work listing: inside each tier, round
 * `r` lists the `r`-th best row of every family, families ordered by attempt history and alternated across API
 * namespaces, so the head of the list spans every resource family rather than one family's rows. With non-empty
 * `familyPriorityRanks` the families keep model-rank order (no namespace alternation overriding the ranking).
 */
export function orderObligationsByDiversity<O extends PrioritizedObligation>(
  obligations: readonly O[],
  allObligations: Iterable<PrioritizedObligation> = obligations,
  familyPriorityRanks: FamilyPriorityRanks = NO_RANKS,
): O[] {
  const index = new DiversityIndex(allObligations, [], familyPriorityRanks)
  const byTier = new Map<ObligationTier, Map<string, O[]>>()
  for (const o of [...obligations].sort((a, b) => index.compare(a, b))) {
    const families = byTier.get(o.tier) ?? new Map<string, O[]>()
    byTier.set(o.tier, families)
    const family = index.shape(o).family
    const rows = families.get(family)
    if (rows) rows.push(o)
    else families.set(family, [o])
  }
  const out: O[] = []
  for (const tier of [...byTier.keys()].sort((a, b) => a - b)) {
    const ranked = [...byTier.get(tier)!.values()]
    const families = index.ranks.size > 0 ? ranked : interleaveByNamespace(ranked, index)
    for (let round = 0, emitted = true; emitted; round++) {
      emitted = false
      for (const rows of families) {
        const row = rows[round]
        if (row === undefined) continue
        out.push(row)
        emitted = true
      }
    }
  }
  return out
}

/** Families (each already in best-first row order, list in best-first family order) alternated across namespaces. */
function interleaveByNamespace<O extends PrioritizedObligation>(
  families: readonly O[][],
  index: DiversityIndex,
): O[][] {
  const byNamespace = new Map<string, O[][]>()
  for (const rows of families) {
    const ns = index.shape(rows[0]!).namespace
    const group = byNamespace.get(ns)
    if (group) group.push(rows)
    else byNamespace.set(ns, [rows])
  }
  const groups = [...byNamespace.values()]
  const out: O[][] = []
  for (let round = 0; out.length < families.length; round++) {
    for (const group of groups) {
      const rows = group[round]
      if (rows !== undefined) out.push(rows)
    }
  }
  return out
}
