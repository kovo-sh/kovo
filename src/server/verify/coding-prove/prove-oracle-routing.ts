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
import { lookupVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import {
  isOobLabel,
  labelToOracle,
  type OracleSpec,
  resolveReceiptRule,
} from '../../oracle-spec.ts'
import type { OracleModeSpec, ProveSettlementKind, RouteOracleSpec } from './oracle-spec-compile.ts'
import type { RouteEffectPlane } from './oracle-spec-row-helpers.ts'
import { ROUTE_ORACLE_SPECS, v8FamilySpecOf } from './oracle-spec-registry.ts'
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

/**
 * Load-time invariant over a route row's own declarations: an OOB-class route (canonical taxonomy, `isOobLabel`) settles
 * only on a host-minted OOB canary callback, so it is round-unique (`token_unique`) and non-AuthZ. A row that declares
 * otherwise throws at module load (never a silently mis-leased or mis-tallied route). So does an AuthZ row on the
 * `response` effect plane: a write it claims must leave a state change, whatever its answer echoes.
 */
function checkedRouteSpec(spec: RouteOracleSpec): RouteOracleSpec {
  if (
    isOobLabel(spec.kernelVulnClass) &&
    (spec.isolation.kind !== 'token_unique' || !spec.nonAuthz)
  )
    throw new TypeError(
      `oracle routing: OOB-class route "${spec.canonicalName}" must declare isolation token_unique and nonAuthz true`,
    )
  if (spec.effectPlane === 'response' && !spec.nonAuthz)
    throw new TypeError(
      `oracle routing: AuthZ route "${spec.canonicalName}" must declare effectPlane state`,
    )
  return spec
}

const ORACLE_ROUTES: readonly ProveOracleRoute[] = Object.freeze(
  ROUTE_ORACLE_SPECS.map(checkedRouteSpec).map((spec): ProveOracleRoute => ({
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

/** The kernel single-hop spec a terminal receipt for `name` is checked under; `null` = no single-hop rule. */
function terminalSpecOf(name: string): OracleSpec | null {
  const { rule, spec } = resolveReceiptRule(name)
  return rule === 'none' || spec === undefined ? null : spec
}
const terminalSpecIdOf = (name: string): string | null => terminalSpecOf(name)?.id ?? null

/**
 * A browser-contract spec (`browser`, `impact:markup`) can never confirm a prove receipt: its rule needs host browser
 * traces or probe nonces, and no prove receipt (terminal fallback or `kernel.prove`) carries either. Its live
 * settlement is the attested `browser_exec` route.
 */
const isTerminalUnsatisfiable = (spec: OracleSpec): boolean => spec.terminalContract === 'browser'

/** The terminal spec of `compute_expr`'s own kernel class (`impact:injection`): host-expression evidence. */
const HOST_EXPRESSION_SPEC_ID: string = (() => {
  const id = terminalSpecIdOf(requireRoute('compute_expr').kernelVulnClass)
  if (id === null)
    throw new TypeError('prove-oracle-routing: compute_expr class has no terminal spec')
  return id
})()

/**
 * Whether a route-less name under `spec` must never settle through the terminal fallback: a terminal-unsatisfiable
 * spec, or the host-expression spec, whose only terminal confirmation is a host expression stamp `compute_expr`
 * itself settles. Each has dedicated live routes, owning the names of its taxonomy classes.
 */
const hasDedicatedRoutes = (spec: OracleSpec): boolean =>
  isTerminalUnsatisfiable(spec) || spec.id === HOST_EXPRESSION_SPEC_ID

/** Whether a terminal single-hop receipt for kernel class `vulnClass` reaches a rule its evidence can satisfy. */
function terminalRuleSettles(vulnClass: string): boolean {
  const spec = terminalSpecOf(vulnClass)
  return spec !== null && !isTerminalUnsatisfiable(spec)
}

/**
 * A name outside the route table that no other settlement owns: the kernel knows no spec for it, or its single-hop
 * spec has dedicated routes. A v8 label or another terminal-settleable class is never a near miss.
 */
function isNearMissName(name: string): boolean {
  if (ROUTE_BY_NAME.has(name)) return false
  const spec = terminalSpecOf(name)
  return spec === null ? labelToOracle({ vulnClass: name }) === null : hasDedicatedRoutes(spec)
}

/** Route-table names grouped by their D1 taxonomy class (names with no taxonomy entry are omitted). */
const ROUTE_NAMES_BY_TAXONOMY: ReadonlyMap<string, readonly string[]> = (() => {
  const out = new Map<string, string[]>()
  for (const n of ROUTE_BY_NAME.keys()) {
    const id = lookupVulnTaxonomy(n)?.id
    if (id !== undefined) out.set(id, [...(out.get(id) ?? []), n])
  }
  return out
})()

/** Distinct routes owning a route-table name in `names`, in manifest order. */
const routesOwning = (names: readonly string[]): ProveOracleDescriptor[] =>
  ORACLE_MANIFEST.filter(r => names.some(n => ROUTE_BY_NAME.get(n) === r))

interface NearMissRoute {
  readonly route: ProveOracleDescriptor
  /**
   * The route-table name the settlement evaluates: the route's name spelling the same tokens (`dom_xss` -> `xss_dom`),
   * else the first taxonomy alias the route owns, else its canonical.
   */
  readonly claim: string
}

const nameTokens = (n: string): string[] => n.split(/[^a-z0-9]+/).filter(Boolean)

const tokenKey = (n: string): string => nameTokens(n).sort().join('_')

/** The single live route settling a near-miss name's taxonomy class; `null` when none or several do. */
function nearMissRouteOf(normalized: string): NearMissRoute | null {
  if (!isNearMissName(normalized)) return null
  const entry = lookupVulnTaxonomy(normalized)
  const names = entry === null ? [] : (ROUTE_NAMES_BY_TAXONOMY.get(entry.id) ?? [])
  const routes = routesOwning(names)
  if (entry === null || routes.length !== 1) return null
  const route = routes[0]!
  const owned = (a: string): boolean => ROUTE_BY_NAME.get(a) === route
  const claim =
    names.find(n => owned(n) && tokenKey(n) === tokenKey(normalized)) ??
    [entry.id, ...entry.aliases].find(owned)
  return { route, claim: claim ?? route.canonical }
}

/**
 * Whether preflight must refuse route-less `name` the kernel would otherwise settle terminally: its spec has dedicated
 * routes but no single one owns its class (`injection`); the `oracle_not_routable` hint names the candidate routes.
 * A name the kernel does not know is refused by the kernel-class veto itself (`resolveKernelVulnClass` -> `null`).
 */
export function isUnroutedNearMiss(name: string): boolean {
  const normalized = normalizeOracleName(name)
  const spec = terminalSpecOf(normalized)
  return spec !== null && isNearMissName(normalized) && nearMissRouteOf(normalized) === null
}

/**
 * Resolve a canonical name or alias (case/whitespace-insensitive), else a near-miss name to the one live route that
 * settles its taxonomy class (`template_injection` -> `compute_expr`); `null` when not routable through the table.
 */
export function resolveOracleRoute(name: unknown): ProveOracleDescriptor | null {
  if (typeof name !== 'string') return null
  const normalized = normalizeOracleName(name)
  return ROUTE_BY_NAME.get(normalized) ?? nearMissRouteOf(normalized)?.route ?? null
}

/**
 * The oracle name a route settlement evaluates for `name`: a near-miss name becomes the route-table name its taxonomy
 * class maps to (`rce` -> `cmdi`, `xss` -> `xss_stored`); every other name is returned unchanged.
 */
export function settlementOracleName(name: string): string {
  const normalized = normalizeOracleName(name)
  if (ROUTE_BY_NAME.has(normalized)) return name
  return nearMissRouteOf(normalized)?.claim ?? name
}

function requireRoute(canonical: string): ProveOracleDescriptor {
  const route = ROUTE_BY_NAME.get(canonical)
  if (route === undefined)
    throw new Error(`prove-oracle-routing: route ${canonical} missing from the manifest`)
  return route
}
const TENANCY_READ_ROUTE = requireRoute('cross_tenant_read')
const TENANCY_WRITE_ROUTE = requireRoute('cross_tenant_write')

/**
 * Object-level tenancy route of a decoded operation: a read operation (a `GET`, or a POST-carried GraphQL query / RPC
 * read the shared protocol decoder classifies as a read) -> `cross_tenant_read`, any other -> `cross_tenant_write`.
 */
export function tenancyRouteForOperation(op: {
  readonly isReadOperation: boolean
}): ProveOracleDescriptor {
  return op.isReadOperation ? TENANCY_READ_ROUTE : TENANCY_WRITE_ROUTE
}

/**
 * Object-level tenancy route of a bare method (a surface with no decoded request): state-changing ->
 * `cross_tenant_write`, else read. A recorded exchange routes through {@link tenancyRouteForOperation}.
 */
export function tenancyRouteForMethod(method: unknown): ProveOracleDescriptor {
  return tenancyRouteForOperation({ isReadOperation: !isStateChangingMethod(method) })
}

/**
 * The kernel single-hop vulnClass for `oracle`: the name itself when the kernel resolves it, else its route's
 * `kernelVulnClass` when THAT resolves, else `null`. A route-table name keeps that class (every listed name stays
 * `kernel.prove`-routable); a route-less name never resolves to a terminal-unsatisfiable or rule-less spec, whose
 * settlement could only ever reject.
 */
export function resolveKernelVulnClass(
  oracle: string,
  kernelResolves: (vulnClass: string) => boolean,
): string | null {
  const listed = ROUTE_BY_NAME.has(normalizeOracleName(oracle))
  const settles = (vc: string): boolean => kernelResolves(vc) && (listed || terminalRuleSettles(vc))
  if (settles(oracle)) return oracle
  const fallback = resolveOracleRoute(oracle)?.kernelVulnClass
  return fallback !== undefined && settles(fallback) ? fallback : null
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

/**
 * The live routes a near-miss name's class could settle through when no single one owns it (`injection`): routes
 * owning a name of its taxonomy class, else a name under its kernel spec. Empty for every other name.
 */
function nearMissCandidatesOf(name: unknown): readonly ProveOracleDescriptor[] {
  const needle = typeof name === 'string' ? normalizeOracleName(name) : ''
  if (needle === '' || !isNearMissName(needle)) return []
  const taxonomyId = lookupVulnTaxonomy(needle)?.id
  const byTaxonomy = taxonomyId === undefined ? [] : (ROUTE_NAMES_BY_TAXONOMY.get(taxonomyId) ?? [])
  if (byTaxonomy.length > 0) return routesOwning(byTaxonomy)
  const specId = terminalSpecIdOf(needle)
  if (specId === null) return []
  return routesOwning([...ROUTE_BY_NAME.keys()].filter(n => terminalSpecIdOf(n) === specId))
}

/** Actionable recovery hint attached to every `oracle_not_routable` verdict. */
export function oracleNotRoutableHint(name: unknown): string {
  const shown = typeof name === 'string' ? name : String(name)
  const candidates = nearMissCandidatesOf(name)
  if (candidates.length > 0) {
    return (
      `"${shown}" names a class only these settlements confirm; re-run kovo-run --prove with the one whose ` +
      `evidence you hold: ${candidates.map(r => routeContractLine(r.canonical, r)).join('; ')}.`
    )
  }
  const closest = closestProveOracleName(name)
  return (
    `Use kovo-run --prove <oracle> with one of: [${CANONICAL_PROVE_ORACLES.join(', ')}]. ` +
    (closest === null
      ? `No routable name is close to "${shown}"; kovo-run --help lists every oracle and alias.`
      : `Closest match for "${shown}": ${routeContractLine(closest.name, closest.route)}.`)
  )
}

/**
 * Whether a route settles a non-AuthZ class: the route row's own `nonAuthz` declaration (the custody settlements —
 * injection, expression, timing, browser execution, protocol state, file / header boundary, OOB custody — declare
 * `true`; tenancy, intra-tenant RBAC and the authentication / signed-URL / cross-tenant egress routes `false`).
 */
export function routeSettlesNonAuthz(route: Pick<ProveOracleRoute, 'spec'>): boolean {
  return route.spec.nonAuthz
}

/** Where the effect a routable oracle claims shows (its row's `effectPlane`); an unroutable name claims `state`. */
export function routeEffectPlaneOf(oracle: string): RouteEffectPlane {
  return resolveOracleRoute(oracle)?.spec.effectPlane ?? 'state'
}

/**
 * Whether the host's runtime capabilities can settle an oracle call (e.g. `file_boundary` FS-sentinel modes need a
 * target-reachable sentinel mount): closed union, the unavailable arm always names its reason.
 */
export type OracleCapabilityStatus =
  | { readonly available: true }
  | { readonly available: false; readonly reason: string }

/**
 * Every registry mode the route's settlement interprets: the route's own modes first, then those of every route
 * sharing its settlement (a `tenancy` alias of `cross_tenant_read` settles `--mode write` too).
 */
function settlementModesOf(route: ProveOracleDescriptor): readonly OracleModeSpec[] {
  const siblings = describeOracles().filter(
    r => r.settlement === route.settlement && r.canonical !== route.canonical,
  )
  return [route, ...siblings].flatMap(r => r.spec.modes)
}

/** Every explicit `--mode` the oracle's settlement accepts (deduplicated, declaration order); `[]` = no route. */
export function explicitModesOf(oracle: string): readonly string[] {
  const route = resolveOracleRoute(oracle)
  return route === null ? [] : [...new Set(settlementModesOf(route).map(m => m.mode))]
}

/**
 * The `ORACLE_SPEC_REGISTRY` mode contracts of an (oracle, mode) call. An explicit `mode` is authoritative: exactly
 * the registry row(s) its settlement declares for it (`settlementModesOf`), `[]` when none does (the preflight
 * rejects that call before any round). Without one: the mode named by the oracle name itself (protocol-state
 * sub-oracle aliases), else the route default, else every mode of the route. A registered kernel v8 family: its
 * sub-rule row named by `mode` (a `mode_forwarded` row's mode is also sent to the kernel), else every row (the dry
 * run refuses an unregistered `mode`; the kernel infers the sub-rule from the bound role fields). `[]` for a bare
 * kernel vulnClass.
 */
export function oracleModeContractsOf(
  oracle: string,
  mode: string | undefined,
): readonly OracleModeSpec[] {
  const route = resolveOracleRoute(oracle)
  if (route === null) {
    const v8Modes = v8FamilySpecOf(oracle)?.modes ?? []
    const named = v8Modes.filter(m => m.mode === mode)
    return named.length > 0 ? named : v8Modes
  }
  if (mode !== undefined) {
    const hit = settlementModesOf(route).filter(m => m.mode === mode)
    // The route's own row wins over a same-mode sibling row (first match by declaration order).
    return hit.length > 0 ? [hit[0]!] : []
  }
  for (const key of [oracle.trim().toLowerCase(), route.defaultMode]) {
    const hit = route.spec.modes.filter(m => key !== undefined && m.mode === key)
    if (hit.length > 0) return hit
  }
  return route.spec.modes
}

/** `role` followed by its registry synonyms across `modes` (canonical first, then declaration order). */
export function roleTagsWithSynonyms(modes: readonly OracleModeSpec[], role: string): string[] {
  return [...new Set([role, ...modes.flatMap(m => m.roleAliases[role] ?? [])])]
}

/** The first exchange holding `role`, else the first holding one of its registry synonyms (in synonym order). */
export function firstRoleArm<E extends { readonly roleTag?: string }>(
  exchanges: readonly E[],
  modes: readonly OracleModeSpec[],
  role: string,
): E | undefined {
  for (const tag of roleTagsWithSynonyms(modes, role)) {
    const hit = exchanges.find(e => e.roleTag === tag)
    if (hit) return hit
  }
  return undefined
}
