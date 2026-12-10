/**
 * Single canonical oracle routing table for `kernel.runProofScript` / `kernel.prove` (`layer: verify`).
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

/** Closest canonical oracle to an unroutable name (by edit distance over canonical names and aliases). */
function closestProveOracle(name: unknown): ProveOracleRoute {
  const needle = typeof name === 'string' ? name.trim().toLowerCase() : ''
  let best: ProveOracleRoute = ORACLE_ROUTES[0]!
  let bestScore = Number.POSITIVE_INFINITY
  for (const [alias, route] of ROUTE_BY_NAME) {
    const score = editDistance(needle, alias)
    if (score < bestScore) {
      best = route
      bestScore = score
    }
  }
  return best
}

/** The closest route's registry contract: summary plus the required roles of its default (else first) mode. */
function routeContractLine(route: ProveOracleRoute): string {
  const { spec } = route
  const m = spec.modes.find(x => x.mode === spec.defaultMode) ?? spec.modes[0]
  const roles = m ? `; ${m.mode} roles: ${m.requiredRoles.join(', ')}` : ''
  return `${route.canonical} (${spec.summary.replace(/\.$/, '')}${roles})`
}

/** Actionable recovery hint attached to every `oracle_not_routable` verdict. */
export function oracleNotRoutableHint(name: unknown): string {
  return (
    `Use kernel.runProofScript({ oracle, script }) with one of: [${CANONICAL_PROVE_ORACLES.join(', ')}]. ` +
    `Closest match for "${typeof name === 'string' ? name : String(name)}": ` +
    `${routeContractLine(closestProveOracle(name))}.`
  )
}
