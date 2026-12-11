/**
 * Single canonical oracle routing table for `kovo-run --prove <oracle>` / `kernel.prove` (`layer: verify`).
 *
 * Every name `listOracles()` advertises resolves here, so an engine can never be handed an oracle the
 * host then rejects as `oracle_not_routable`. Routing only picks WHICH untouched confirmation-kernel
 * settlement evaluates the evidence; it never confirms anything itself.
 *
 * `ORACLE_ROUTES` is derived from the route specs of `ORACLE_SPEC_REGISTRY`, and `describeOracles()` joins each
 * route with the registry-derived catalog dialects that settle through it. Every other name table here (canonical
 * list, alias lookup) is derived from it, and a catalog dialect naming an unroutable oracle fails closed at load.
 */
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { isOobLabel } from '../../oracle-spec.ts'
import { assertNever } from '../../run-status.ts'
import {
  type ProveSettlementKind,
  ROUTE_ORACLE_SPECS,
  type RouteOracleSpec,
} from './oracle-spec-registry.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG, type ProveDialectEntry } from './prove-dialects-catalog.ts'

export interface ProveOracleRoute {
  readonly canonical: string
  readonly settlement: ProveSettlementKind
  readonly aliases: readonly string[]
  /** Script-mode default when the caller omits `mode` (e.g. `cross_tenant_write` -> tenancy `write`). */
  readonly defaultMode?: string
  /** Kernel single-hop vulnClass used when the oracle name itself has no kernel spec. */
  readonly kernelVulnClass: string
  /** One sentence on how the settlement establishes its premise, rendered beside the route in oracle catalogs. */
  readonly note?: string
  /** The registry spec this route is derived from (summary, per-mode roles / params / example scripts). */
  readonly spec: RouteOracleSpec
}

const ORACLE_ROUTES: readonly ProveOracleRoute[] = Object.freeze(
  ROUTE_ORACLE_SPECS.map((spec): ProveOracleRoute => ({
    canonical: spec.canonicalName,
    settlement: spec.settlement,
    aliases: spec.aliases,
    ...(spec.defaultMode !== undefined ? { defaultMode: spec.defaultMode } : {}),
    kernelVulnClass: spec.kernelVulnClass,
    ...(spec.note !== undefined ? { note: spec.note } : {}),
    spec,
  })),
)

/** One manifest row: a canonical route plus the catalog dialects (script modes / mint kinds) it settles. */
export interface ProveOracleDescriptor extends ProveOracleRoute {
  readonly dialects: readonly ProveDialectEntry[]
}

const normalizeOracleName = (name: string): string => name.trim().toLowerCase()

const ORACLE_MANIFEST: readonly ProveOracleDescriptor[] = ORACLE_ROUTES.map(r => ({
  ...r,
  dialects: [],
}))

const ROUTE_BY_NAME: ReadonlyMap<string, ProveOracleDescriptor> = new Map(
  ORACLE_MANIFEST.flatMap(r => [r.canonical, ...r.aliases].map(n => [n, r] as const)),
)

// Join the schema-validated dialect catalog onto its routes; a dialect naming an unroutable oracle fails closed.
for (const d of DEFAULT_PROVE_DIALECTS_CATALOG.dialects) {
  const route = ROUTE_BY_NAME.get(normalizeOracleName(d.oracle))
  if (route === undefined) {
    throw new TypeError(
      `prove-oracle-routing: dialect "${d.id}" names unroutable oracle "${d.oracle}"`,
    )
  }
  ;(route.dialects as ProveDialectEntry[]).push(d)
}
for (const r of ORACLE_MANIFEST) {
  Object.freeze(r.dialects)
  Object.freeze(r)
}
Object.freeze(ORACLE_MANIFEST)

/** The single oracle manifest (routes joined with their catalog dialects), in routing-table order. */
export function describeOracles(): readonly ProveOracleDescriptor[] {
  return ORACLE_MANIFEST
}

/** Clean canonical routable oracle names, in table order. */
export const CANONICAL_PROVE_ORACLES: readonly string[] = Object.freeze(
  describeOracles().map(r => r.canonical),
)

/** Resolve a canonical name or alias (case/whitespace-insensitive); `null` when not in the table. */
export function resolveOracleRoute(name: unknown): ProveOracleDescriptor | null {
  if (typeof name !== 'string') return null
  return ROUTE_BY_NAME.get(normalizeOracleName(name)) ?? null
}

function requireRoute(canonical: string): ProveOracleDescriptor {
  const route = ROUTE_BY_NAME.get(canonical)
  if (route === undefined)
    throw new Error(`prove-oracle-routing: route ${canonical} missing from the manifest`)
  return route
}
const TENANCY_READ_ROUTE = requireRoute('cross_tenant_read')
const TENANCY_WRITE_ROUTE = requireRoute('cross_tenant_write')

/** Object-level tenancy route a surface's method exercises: state-changing -> `cross_tenant_write`, else read. */
export function tenancyRouteForMethod(method: unknown): ProveOracleDescriptor {
  return isStateChangingMethod(method) ? TENANCY_WRITE_ROUTE : TENANCY_READ_ROUTE
}

/**
 * The kernel single-hop vulnClass for `oracle`: the name itself when the kernel resolves it (unchanged
 * legacy behavior), else its route's `kernelVulnClass` when THAT resolves, else `null`.
 */
export function resolveKernelVulnClass(
  oracle: string,
  kernelResolves: (vulnClass: string) => boolean,
): string | null {
  if (kernelResolves(oracle)) return oracle
  const fallback = resolveOracleRoute(oracle)?.kernelVulnClass
  return fallback !== undefined && kernelResolves(fallback) ? fallback : null
}

/**
 * The kernel class a route settlement evaluates: the first of the script `mode`, the oracle name, then the route's
 * registry modes (declaration order) that the settlement's kernel class `domain` admits; `null` (fail closed) when
 * none does.
 */
export function settledKernelClass<C extends string>(
  oracle: string,
  mode: string | undefined,
  domain: Readonly<Record<C, true>>,
): C | null {
  const registryModes = resolveOracleRoute(oracle)?.spec.modes.map(m => m.mode) ?? []
  const keys = [mode, normalizeOracleName(oracle), ...registryModes]
  return keys.find((k): k is C => k !== undefined && Object.hasOwn(domain, k)) ?? null
}

function editDistance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j)
  for (let i = 1; i <= a.length; i++) {
    const cur = [i]
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      cur[j] = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + cost)
    }
    prev = cur
  }
  return prev[b.length]!
}

/** Similarity radius (edit distance) of a typo suggestion: beyond it no "closest match" is claimed (not a work cap). */
const TYPO_SUGGESTION_RADIUS = 2

const nameTokens = (n: string): string[] => n.split(/[^a-z0-9]+/).filter(Boolean)

/**
 * The routable name (canonical or alias) closest to an unroutable one: first by token / prefix containment (`csrf`
 * -> `csrf_bypass`, shortest containing name wins), then by edit distance <= `TYPO_SUGGESTION_RADIUS`; `null`
 * when nothing is close enough to suggest honestly.
 */
function closestProveOracleName(
  name: unknown,
): { readonly name: string; readonly route: ProveOracleRoute } | null {
  const needle = typeof name === 'string' ? normalizeOracleName(name) : ''
  if (needle === '') return null
  const names = [...ROUTE_BY_NAME.keys()]
  const needleTokens = nameTokens(needle)
  const contains = (candidate: string): boolean => {
    const tokens = nameTokens(candidate)
    return (
      candidate.startsWith(needle) ||
      needle.startsWith(candidate) ||
      (needleTokens.length > 0 && needleTokens.every(t => tokens.includes(t)))
    )
  }
  const contained = names
    .filter(contains)
    .sort((a, b) => a.length - b.length || a.localeCompare(b))[0]
  if (contained !== undefined) return { name: contained, route: ROUTE_BY_NAME.get(contained)! }
  let best: string | null = null
  let bestScore = TYPO_SUGGESTION_RADIUS + 1
  for (const n of names) {
    const score = editDistance(needle, n)
    if (score < bestScore) {
      best = n
      bestScore = score
    }
  }
  return best === null ? null : { name: best, route: ROUTE_BY_NAME.get(best)! }
}

/** The suggested name's registry contract: summary plus the required roles of its own mode, else default / first. */
function routeContractLine(name: string, route: ProveOracleRoute): string {
  const { spec } = route
  const m =
    spec.modes.find(x => x.mode === name) ??
    spec.modes.find(x => x.mode === spec.defaultMode) ??
    spec.modes[0]
  const roles = m ? `; ${m.mode} roles: ${m.requiredRoles.join(', ')}` : ''
  const via = name === route.canonical ? '' : ` -> ${route.canonical}`
  return `${name}${via} (${spec.summary.replace(/\.$/, '')}${roles})`
}

/** Actionable recovery hint attached to every `oracle_not_routable` verdict. */
export function oracleNotRoutableHint(name: unknown): string {
  const shown = typeof name === 'string' ? name : String(name)
  const closest = closestProveOracleName(name)
  return (
    `Use kovo-run --prove <oracle> with one of: [${CANONICAL_PROVE_ORACLES.join(', ')}]. ` +
    (closest === null
      ? `No routable name is close to "${shown}"; kovo-run --help lists every oracle and alias.`
      : `Closest match for "${shown}": ${routeContractLine(closest.name, closest.route)}.`)
  )
}

/**
 * Whether a route settles a non-AuthZ class: the custody settlements (injection, expression, timing, browser
 * execution, protocol state, file / header boundary) are non-AuthZ; tenancy, intra-tenant RBAC and the
 * authentication / signed-URL settlements are AuthZ. `terminal` hosts both the OOB custody route and the AuthZ
 * auth-bypass route, so it splits on the route's kernel class through the canonical taxonomy (`isOobLabel`).
 */
export function routeSettlesNonAuthz(
  route: Pick<ProveOracleRoute, 'settlement' | 'kernelVulnClass'>,
): boolean {
  const kind = route.settlement
  switch (kind) {
    case 'query_differential':
    case 'compute_expr':
    case 'timing_dose':
    case 'browser_exec':
    case 'protocol_state':
    case 'file_boundary':
    case 'header_contract':
      return true
    case 'tenancy':
    case 'intra_tenant_rbac':
    case 'auth_state_machine':
    case 'missing_authentication':
    case 'signed_url_upload_policy':
      return false
    case 'terminal':
      return isOobLabel(route.kernelVulnClass)
    default:
      return assertNever(kind, 'ProveSettlementKind')
  }
}
