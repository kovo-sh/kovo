/**
 * Within-tier work ordering for the host earned-completion ledger: static build-asset exclusion and route-family
 * diversity, so concurrent workers spread across every resource family / API namespace instead of all receiving the
 * alphabetically first route for the whole run.
 *
 * Everything here is structural over the obligation signature (path segment shapes, HTTP method safety, attempt and
 * lease counts) — never target names, semantic words, or numeric caps. Tier semantics are always preserved: diversity
 * only reorders rows inside one impact tier.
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

// ---- static build assets -------------------------------------------------------------------------------------

/** Client bundle / stylesheet / source-map / image / font file extensions (never a request handler). */
const STATIC_ASSET_EXTS: ReadonlySet<string> = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.css',
  '.map',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.svg',
  '.ico',
  '.webp',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.otf',
])
/** Framework build-output mounts that only ever serve compiled assets. */
const BUILD_ASSET_PREFIXES: readonly string[] = ['/_next/static/', '/_next/image']
/** Conventional static mounts: an extension-bearing file under them is an asset. */
const STATIC_MOUNT_SEGMENTS: ReadonlySet<string> = new Set(['static', 'assets'])
/** A trailing `name.ext` file segment (alphanumeric extension). */
const FILE_EXT_RE = /\.([A-Za-z0-9]+)$/

const pathOnly = (path: string): string => {
  const cut = path.search(/[?#]/)
  return cut === -1 ? path : path.slice(0, cut)
}

/**
 * `true` for static frontend build assets (framework build mounts, asset-extension files, extension-bearing files
 * under a root `static` / `assets` mount). Query strings are ignored. API routes whose segments merely contain a
 * dot (`/api/v1/users/foo.bar`) are kept.
 */
export function isStaticAssetPath(path: string): boolean {
  const p = pathOnly(path)
  if (BUILD_ASSET_PREFIXES.some(prefix => p.startsWith(prefix))) return true
  const segments = p.split('/').filter(s => s.length > 0)
  const ext = FILE_EXT_RE.exec(segments[segments.length - 1] ?? '')?.[1]
  if (ext === undefined) return false
  if (STATIC_ASSET_EXTS.has(`.${ext.toLowerCase()}`)) return true
  return segments.length > 1 && STATIC_MOUNT_SEGMENTS.has(segments[0]!)
}

// ---- route family / namespace --------------------------------------------------------------------------------

/** Template placeholders: `:id`, `[id]`, `[...slug]`, `[[...slug]]`, `{id}`, `<id>`, `*` / `*rest`. */
const TEMPLATE_PARAM_RE = /^(?::.+|\[{1,2}[^\]]+\]{1,2}|\{[^}]+\}|<[^>]+>|\*.*)$/
/** Concrete object identifiers: UUIDs, decimal ids, 24-hex document ids. */
const CONCRETE_ID_RE =
  /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d+|[0-9a-f]{24})$/i
/** API version segment (`v1`, `v2beta`, `v1.2`). */
const VERSION_SEGMENT_RE = /^v\d+(?:[.\w-]*)$/i
/** Root mounts that conventionally carry a machine API (path-shape vocabulary, not target names). */
const API_ROOT_SEGMENTS: ReadonlySet<string> = new Set(['api', 'rest', 'graphql', 'trpc'])

const isObjectIdSegment = (s: string): boolean =>
  TEMPLATE_PARAM_RE.test(s) || CONCRETE_ID_RE.test(s)
const segmentsOf = (pathTemplate: string): string[] =>
  pathOnly(pathTemplate)
    .split('/')
    .filter(s => s.length > 0)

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
 * Within-tier structural risk (higher = earlier): one point each for an object-id segment, a state-changing method,
 * and an API mount (`/api`, `/rest`, `/graphql`, `/trpc`, or a root version segment). Parameterized / mutating API
 * routes therefore rank ahead of unparameterized collection GETs and non-API HTML routes.
 */
export function computeObligationRiskScore(
  o: Pick<PrioritizedObligation, 'method' | 'pathTemplate'>,
): number {
  const segments = segmentsOf(o.pathTemplate)
  const first = segments[0] ?? ''
  const api = API_ROOT_SEGMENTS.has(first.toLowerCase()) || VERSION_SEGMENT_RE.test(first)
  const parameterized = segments.some(isObjectIdSegment)
  const mutating = !SAFE_METHODS.has(o.method.trim().toUpperCase())
  return Number(parameterized) + Number(mutating) + Number(api)
}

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

  constructor(all: Iterable<PrioritizedObligation>, leases: Iterable<PrioritizedObligation> = []) {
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
      tally(this.namespaceLeases, sa.namespace) - tally(this.namespaceLeases, sb.namespace) ||
      tally(this.namespaceAttempts, sa.namespace) - tally(this.namespaceAttempts, sb.namespace) ||
      a.attempts - b.attempts ||
      sb.risk - sa.risk ||
      byString(a.key, b.key)
    )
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
 * the family; fewest leases / attempts across the API namespace; fewest attempts on the row; highest structural
 * risk; obligation key (final stable tie-break only).
 */
export function selectDiverseNextObligation<O extends PrioritizedObligation>(
  candidates: readonly O[],
  allObligations: Iterable<PrioritizedObligation>,
  activeLeases: Iterable<PrioritizedObligation>,
): O | undefined {
  const index = new DiversityIndex(allObligations, activeLeases)
  let best: O | undefined
  for (const c of candidates) if (best === undefined || index.compare(c, best) < 0) best = c
  return best
}

/**
 * Tier-preserving, route-family-interleaved order for frontier rendering and work listing: inside each tier, round
 * `r` lists the `r`-th best row of every family, families ordered by attempt history and alternated across API
 * namespaces, so the head of the list spans every resource family rather than one family's rows.
 */
export function orderObligationsByDiversity<O extends PrioritizedObligation>(
  obligations: readonly O[],
  allObligations: Iterable<PrioritizedObligation> = obligations,
): O[] {
  const index = new DiversityIndex(allObligations)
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
    const families = interleaveByNamespace([...byTier.get(tier)!.values()], index)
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
