/**
 * Single canonical oracle routing table for `kovo-run --prove <oracle>` (`layer: verify`).
 *
 * Every name `listOracles()` advertises resolves here, so an engine can never be handed an oracle the
 * host then rejects as `oracle_not_routable`. Routing only picks WHICH untouched confirmation-kernel
 * settlement evaluates the evidence; it never confirms anything itself.
 *
 * `ORACLE_ROUTES` is derived from the route specs of `ORACLE_SPEC_REGISTRY`, and `describeOracles()` joins each
 * route with the registry-derived catalog dialects that settle through it. Every other name table here (canonical
 * list, alias lookup) is derived from it, and a catalog dialect naming an unroutable oracle fails closed at load.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { lookupVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import type { BoundKernel } from '../../kernel/index.ts'
import {
  isOobLabel,
  labelToOracle,
  type OracleSpec,
  REGISTERED_V8_FAMILIES,
  resolveReceiptRule,
} from '../../oracle-spec.ts'
import {
  compileRoutePolicy,
  type OracleModeSpec,
  type ProveSettlementKind,
  type RouteOracleSpec,
  type RoutePolicy,
} from './oracle-spec-compile.ts'
import {
  isAccessFamily,
  type ProofFamily,
  type PublicServeBearing,
  type RouteEffectPlane,
  type RouteRow,
} from './oracle-spec-row-helpers.ts'
import { ORACLE_SPEC_REGISTRY, ROUTE_ORACLE_SPECS, v8FamilySpecOf } from './oracle-spec-registry.ts'
import { GENERATED_ROUTE_SPECS } from './oracles/generated-oracle-specs.ts'
import {
  DEFAULT_PROVE_DIALECTS_CATALOG,
  type ProveDialectEntry,
  type ProveMintKind,
} from './prove-dialects-catalog.ts'

/** One route plus its compiled control policies ({@link RoutePolicy}). */
export interface ProveOracleRoute extends RoutePolicy {
  readonly canonical: string
  readonly settlement: ProveSettlementKind
  /** The question a proof of the route answers, as its row declares it. */
  readonly proofFamily: ProofFamily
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
 * `sink_boundary` effect plane: its claim rests on served data, changed state or a cross-site page, never on a sink. So does a non-AuthZ
 * row that declares pre-probe arms: only the tenancy / RBAC kernels judge them. So does a `proofFamily` its effect plane
 * cannot show, and an access-control one ({@link isAccessFamily}) on a non-AuthZ row.
 */
function checkedRoutePolicy(spec: RouteOracleSpec): RoutePolicy & Pick<RouteRow, 'proofFamily'> {
  const row = GENERATED_ROUTE_SPECS[spec.canonicalName]
  if (row === undefined)
    throw new TypeError(`oracle routing: route "${spec.canonicalName}" has no discovered row`)
  const policy = compileRoutePolicy(row, spec)
  if (
    isOobLabel(spec.kernelVulnClass) &&
    (spec.isolation.kind !== 'token_unique' || !spec.nonAuthz)
  )
    throw new TypeError(
      `oracle routing: OOB-class route "${spec.canonicalName}" must declare isolation token_unique and nonAuthz true`,
    )
  if (spec.effectPlane === 'sink_boundary' && !spec.nonAuthz)
    throw new TypeError(
      `oracle routing: AuthZ route "${spec.canonicalName}" must declare effectPlane state or cross_site_boundary`,
    )
  if (policy.preProbeIntent !== 'none' && spec.nonAuthz)
    throw new TypeError(
      `oracle routing: route "${spec.canonicalName}" brokers ${policy.preProbeIntent} pre-probe arms and must declare nonAuthz false`,
    )
  const { proofFamily } = row
  if (
    (isAccessFamily(proofFamily) && (spec.nonAuthz || spec.effectPlane !== 'state')) ||
    (proofFamily === 'input_execution' && spec.effectPlane !== 'sink_boundary') ||
    (proofFamily === 'cross_site') !== (spec.effectPlane === 'cross_site_boundary')
  )
    throw new TypeError(
      `oracle routing: route "${spec.canonicalName}" cannot answer proofFamily ${proofFamily}`,
    )
  return { ...policy, proofFamily }
}

const ORACLE_ROUTES: readonly ProveOracleRoute[] = Object.freeze(
  ROUTE_ORACLE_SPECS.map((spec): ProveOracleRoute => ({
    ...checkedRoutePolicy(spec),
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

/**
 * The `--oracle` names that answer another question than access control, as every prompt and reject hint prints them: each
 * registry route whose row declares such a `proofFamily`, in menu order. Guidance only: it classifies nothing, and is not
 * the `nonAuthz` route flag.
 */
export const NON_AUTHZ_PROVING_PATHS: string = describeOracles()
  .filter(r => !isAccessFamily(r.proofFamily))
  .map(r => r.canonical)
  .join(', ')

/** The one line an AuthZ rejection adds when its cause may be a claim of the wrong family. */
export const NON_AUTHZ_PIVOT =
  'Check the source sink before you retry tenancy_canary or leave the route: if it belongs to a non-AuthZ family, prove ' +
  `it there, under one of these names for --oracle: ${NON_AUTHZ_PROVING_PATHS}.`

/** The kernel single-hop spec a terminal receipt for `name` is checked under; `null` = no single-hop rule. */
function terminalSpecOf(name: string): OracleSpec | null {
  // A route-less name's receipt cites no OOB event.
  const { rule, spec } = resolveReceiptRule(name, { oobEventIds: [] })
  return rule === 'none' || spec === undefined ? null : spec
}
const terminalSpecIdOf = (name: string): string | null => terminalSpecOf(name)?.id ?? null

/**
 * Whether route-less `name` settles on the kernel's inbound `webhook` rule (a tampered-signature control refused, the same
 * delivery signed under an attacker-supplied inline key accepted). Every fact that rule reads is a host-recorded exchange
 * and no route owns it, so it stays live on the terminal arm until the stored-confirmation census decides its retirement.
 */
export const settlesOnWebhookRule = (name: string): boolean =>
  resolveReceiptRule(normalizeOracleName(name), { oobEventIds: [] }).rule === 'webhook'

/**
 * A browser-contract spec (`browser`, `impact:markup`) can never confirm a prove receipt: its rule needs host browser
 * traces or probe nonces, and no prove receipt (terminal fallback) carries either. Its live
 * settlement is the attested `browser_exec` route.
 */
const isTerminalUnsatisfiable = (spec: OracleSpec): boolean => spec.terminalContract === 'browser'

/** Whether a terminal single-hop receipt for kernel class `vulnClass` reaches a rule its evidence can satisfy. */
function terminalRuleSettles(vulnClass: string): boolean {
  const spec = terminalSpecOf(vulnClass)
  return spec !== null && !isTerminalUnsatisfiable(spec)
}

/**
 * A name outside the route table: a kernel single-hop label or a name the kernel does not know. Only the `webhook` rule
 * ({@link settlesOnWebhookRule}) settles a route-less name through the terminal fallback; every other one folds onto the one
 * route owning its class or is refused. A v8 label is no near miss.
 */
function isNearMissName(name: string): boolean {
  if (ROUTE_BY_NAME.has(name)) return false
  return terminalSpecOf(name) !== null || labelToOracle({ vulnClass: name }) === null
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
   * else the first taxonomy alias the route owns, else its canonical. A kernel family's route settles by its exact id only.
   */
  readonly claim: string
}

const isKernelFamily = (name: string): boolean => REGISTERED_V8_FAMILIES.some(f => f === name)

/**
 * The route-table names standing for a taxonomy class. A kernel family's own name also heads classes its route never settles
 * (`business_logic` workflow skips are `prerequisite_omission`), so it stands for none.
 */
const routeNamesOfClass = (taxonomyId: string): readonly string[] =>
  (ROUTE_NAMES_BY_TAXONOMY.get(taxonomyId) ?? []).filter(n => !isKernelFamily(n))

const nameTokens = (n: string): string[] => n.split(/[^a-z0-9]+/).filter(Boolean)

const tokenKey = (n: string): string => nameTokens(n).sort().join('_')

/** The single live route settling a near-miss name's taxonomy class; `null` when none or several do. */
function nearMissRouteOf(normalized: string): NearMissRoute | null {
  if (!isNearMissName(normalized)) return null
  const entry = lookupVulnTaxonomy(normalized)
  const names = entry === null ? [] : routeNamesOfClass(entry.id)
  const routes = routesOwning(names)
  if (entry === null || routes.length !== 1) return null
  const route = routes[0]!
  if (isKernelFamily(route.canonical)) return { route, claim: route.canonical }
  const owned = (a: string): boolean => ROUTE_BY_NAME.get(a) === route
  const claim =
    names.find(n => owned(n) && tokenKey(n) === tokenKey(normalized)) ??
    [entry.id, ...entry.aliases].find(owned)
  return { route, claim: claim ?? route.canonical }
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
 * Whether `name` is one declared oracle `kovo-run --oracle` settles: a route name ({@link resolveOracleRoute}), a kernel v8
 * family by its exact id (most have no route row), or the kernel's inbound `webhook` rule. The prove host's preflight
 * (`isRoutableOracle`) also takes the universal proof's id, which names no oracle a lead could be about.
 */
export const namesDeclaredOracle = (name: string): boolean =>
  resolveOracleRoute(name) !== null || isKernelFamily(name) || settlesOnWebhookRule(name)

/** Whether `name` resolves to a route every mode of which requires a `kind` mint. */
export function everyModeMints(name: unknown, kind: ProveMintKind): boolean {
  return resolveOracleRoute(name)?.dialects.every(d => d.mintKinds.includes(kind)) === true
}

/**
 * The oracle name a route settlement evaluates for `name`: a near-miss name becomes the route-table name its taxonomy
 * class maps to (`rce` -> `cmdi`, `xss` -> `xss_stored`), an alias of a kernel family's route that family's id
 * (`race_condition` -> `economic_conservation`); every other name is returned unchanged.
 */
export function settlementOracleName(name: string): string {
  const normalized = normalizeOracleName(name)
  const listed = ROUTE_BY_NAME.get(normalized)
  // The terminal arm dispatches a kernel family by its exact id, so an alias of its route settles as that family.
  if (listed !== undefined) return isKernelFamily(listed.canonical) ? listed.canonical : name
  return nearMissRouteOf(normalized)?.claim ?? name
}

declare const canonicalOracle: unique symbol
/** A route's canonical name, minted only by {@link parseOracleRef}. */
export type CanonicalOracleId = string & { readonly [canonicalOracle]: true }

/**
 * What an oracle name speaks for: a whole `route`, one `narrower` class of a route that settles several distinct ones
 * (`cmdi` of `compute_expr`), or a name no route owns.
 */
export type OracleRef =
  | { readonly kind: 'route'; readonly canonical: CanonicalOracleId }
  | { readonly kind: 'narrower'; readonly canonical: CanonicalOracleId; readonly sub: string }
  | { readonly kind: 'unlisted'; readonly normalized: string }

/**
 * The class `name` declares within `route`: the route's own kernel class when both share a taxonomy entry (`sql_injection`
 * and `sqli_boolean` are both `sqli`), else the name itself when it has a taxonomy entry or is a registry mode; `null`
 * when the registry does not say (`cors`, or the canonical name of a multi-class route).
 */
function declaredClassOf(route: ProveOracleDescriptor, name: string): string | null {
  const id = lookupVulnTaxonomy(name)?.id
  if (id !== undefined && id === lookupVulnTaxonomy(route.kernelVulnClass)?.id) return id
  return id !== undefined || route.spec.modes.some(m => m.mode === name) ? name : null
}

/** Whether the route's own names declare more than one class, so one name's proof is none of another's. */
const settlesSeveralClasses = (route: ProveOracleDescriptor): boolean =>
  new Set(route.aliases.map(a => declaredClassOf(route, a)).filter(c => c !== null)).size > 1

/**
 * Normalize an oracle name (canonical, alias in any case, or near miss) into its {@link OracleRef}. An alias of a
 * multi-class route whose class the registry does not declare stays narrower under its own name (never the whole route).
 */
export function parseOracleRef(name: string): OracleRef {
  const route = resolveOracleRoute(name)
  if (route === null) return { kind: 'unlisted', normalized: normalizeOracleName(name) }
  const canonical = route.canonical as CanonicalOracleId
  const settled = normalizeOracleName(settlementOracleName(name))
  const declared = declaredClassOf(route, settled)
  if (!settlesSeveralClasses(route) || (declared === null && !route.aliases.includes(settled)))
    return { kind: 'route', canonical }
  return { kind: 'narrower', canonical, sub: declared ?? settled }
}

/**
 * The refs a confirmation of `oracle` proves. On a multi-class route: the first of the host-`attested` names (receipt
 * facts, most specific first), the called name, then the route's kernel class (the class a receipt naming none persists
 * under) that declares a class of this route; plus the called name itself when the registry declares no class for it.
 */
export function confirmedOracleRefs(
  oracle: string,
  attested: readonly unknown[],
): readonly OracleRef[] {
  const called = parseOracleRef(oracle)
  const route = resolveOracleRoute(oracle)
  if (route === null || !settlesSeveralClasses(route)) return [called]
  const classOf = (name: unknown): string | null =>
    typeof name === 'string' && resolveOracleRoute(name) === route
      ? declaredClassOf(route, normalizeOracleName(settlementOracleName(name)))
      : null
  const sub = [...attested, oracle, route.kernelVulnClass].map(classOf).find(c => c !== null)
  const undeclared = called.kind === 'narrower' && classOf(oracle) === null
  if (sub === undefined) return [called]
  const canonical = route.canonical as CanonicalOracleId
  return [{ kind: 'narrower', canonical, sub }, ...(undeclared ? [called] : [])]
}

/** Whether a confirmation proving `confirmed` settles a lead naming `lead`: a whole-route lead takes any class of it. */
export function oracleRefSettles(lead: OracleRef, confirmed: OracleRef): boolean {
  switch (lead.kind) {
    case 'route':
      return confirmed.kind !== 'unlisted' && confirmed.canonical === lead.canonical
    case 'narrower':
      return (
        confirmed.kind === 'narrower' &&
        confirmed.canonical === lead.canonical &&
        confirmed.sub === lead.sub
      )
    case 'unlisted':
      return confirmed.kind === 'unlisted' && confirmed.normalized === lead.normalized
    default:
      return assertNever(lead, 'OracleRef')
  }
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
 * The kernel single-hop vulnClass for `oracle`: the name itself when the kernel resolves it, else its route's
 * `kernelVulnClass` when THAT resolves, else `null`. A route-table name keeps that class (every listed name stays
 * `kernel.prove`-routable); a route-less name resolves to its own single-hop class only under the `webhook` rule (else to its
 * route's), never to a terminal-unsatisfiable or rule-less spec, whose settlement could only ever reject.
 */
export function resolveKernelVulnClass(
  oracle: string,
  kernelResolves: (vulnClass: string) => boolean,
): string | null {
  const listed = ROUTE_BY_NAME.has(normalizeOracleName(oracle))
  const settles = (vc: string): boolean => kernelResolves(vc) && (listed || terminalRuleSettles(vc))
  if ((listed || settlesOnWebhookRule(oracle)) && kernelResolves(oracle)) return oracle
  const fallback = resolveOracleRoute(oracle)?.kernelVulnClass
  return fallback !== undefined && settles(fallback) ? fallback : null
}

/** {@link resolveKernelVulnClass} over the specs `core`'s own kernel resolves. */
export function kernelVulnClassOf(
  core: { readonly kernel: Pick<BoundKernel, 'terminalOracles'> },
  oracle: string,
): string | null {
  const specs = core.kernel.terminalOracles
  return resolveKernelVulnClass(oracle, vc => specs.resolveOracleSpec({ vulnClass: vc }) !== null)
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
 * settling exactly that kernel class, else owning a name of its taxonomy class, else a name under its kernel spec.
 * Empty for every other name.
 */
function nearMissCandidatesOf(name: unknown): readonly ProveOracleDescriptor[] {
  const needle = typeof name === 'string' ? normalizeOracleName(name) : ''
  if (needle === '' || !isNearMissName(needle)) return []
  const byKernelClass = ORACLE_MANIFEST.filter(r => r.kernelVulnClass === needle)
  if (byKernelClass.length > 0) return byKernelClass
  const taxonomyId = lookupVulnTaxonomy(needle)?.id
  const byTaxonomy = taxonomyId === undefined ? [] : routeNamesOfClass(taxonomyId)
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
  return (
    `"${shown}" is not a routable oracle. Use kovo-run --prove <oracle> with one of: ` +
    `[${ORACLE_SPEC_REGISTRY.map(s => s.canonicalName).join(', ')}]; kovo-run --help lists every oracle and alias.`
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

/**
 * The routes a label speaks for: the route it names (canonical, alias or near miss), else every route whose capsules are
 * sealed under it (`sealedAs`: `browser_exec` -> `xss_stored`).
 */
export function routesOfLabel(label: string): readonly ProveOracleDescriptor[] {
  const route = resolveOracleRoute(label)
  if (route !== null) return [route]
  const sealed = normalizeOracleName(label)
  return ORACLE_MANIFEST.filter(r => normalizeOracleName(r.spec.sealedAs) === sealed)
}

/** The distinct questions a verdict of an oracle or sealed label answers (`[]`: no route speaks for it, so it answers none). */
export function proofFamiliesOf(label: string): readonly ProofFamily[] {
  return [...new Set(routesOfLabel(label).map(r => r.proofFamily))]
}

/** Whether every route the sealed claim speaks for proves an access-control defect (a claim no route names does not). */
export function isAuthzClaim(claim: string): boolean {
  const families = proofFamiliesOf(claim)
  return families.length > 0 && families.every(isAccessFamily)
}

/**
 * Where the effect an oracle or sealed label claims shows (its routes' `effectPlane`). A label no route speaks for, or
 * whose routes disagree, claims `state`.
 */
export function routeEffectPlaneOf(oracle: string): RouteEffectPlane {
  const planes = new Set(routesOfLabel(oracle).map(r => r.spec.effectPlane))
  const [only] = planes
  return planes.size === 1 && only !== undefined ? only : 'state'
}

/** Every route's `publicServe` exceptions, by sealed name; a family two routes declare throws at load. */
const DECLARED_PUBLIC_SERVE: ReadonlyMap<string, PublicServeBearing> = (() => {
  const out = new Map<string, PublicServeBearing>()
  for (const { canonical, spec } of ORACLE_MANIFEST)
    for (const [family, bearing] of Object.entries(spec.publicServe ?? {})) {
      if (out.has(family))
        throw new TypeError(
          `oracle routing: route "${canonical}" re-declares publicServe of "${family}"`,
        )
      out.set(family, bearing)
    }
  return out
})()

/**
 * What an anonymous 2xx on the probed object says of a claim sealed as `label`: what a route declares of that very name,
 * else what the `nonAuthz` of its routes implies. A name no route speaks
 * for, or whose routes disagree, stays refutable (fail closed).
 */
export function publicServeBearingOf(label: string): PublicServeBearing {
  const declared = DECLARED_PUBLIC_SERVE.get(label)
  if (declared !== undefined) return declared
  const routes = routesOfLabel(label)
  return routes.length > 0 && routes.every(routeSettlesNonAuthz) ? 'immaterial' : 'refutes'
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

/** Every exchange bound to one settlement role: a single-exchange slot is read only from the `one` arm. */
export type RoleArm<E> =
  | { readonly kind: 'none' }
  | { readonly kind: 'one'; readonly arm: E }
  | {
      readonly kind: 'several'
      readonly tags: readonly string[]
      readonly arms: readonly [E, E, ...E[]]
    }

/** The exchanges holding `role` or any of its registry synonyms, in host order (`tags`: the distinct tags they hold). */
export function roleArmOf<E extends { readonly roleTag?: string }>(
  exchanges: readonly E[],
  modes: readonly OracleModeSpec[],
  role: string,
): RoleArm<E> {
  const names = new Set(roleTagsWithSynonyms(modes, role))
  const held = exchanges.filter(e => e.roleTag !== undefined && names.has(e.roleTag))
  const [first, second, ...rest] = held
  if (first === undefined) return { kind: 'none' }
  if (second === undefined) return { kind: 'one', arm: first }
  const tags = [...new Set(held.flatMap(e => (e.roleTag === undefined ? [] : [e.roleTag])))]
  return { kind: 'several', tags, arms: [first, second, ...rest] }
}

/** The sole arm of each asked role (`undefined`: unbound), or the gap naming every role that holds several. */
export type SoleRoleArms<R extends string, E> =
  | { readonly kind: 'sole'; readonly arms: Readonly<Record<R, E | undefined>> }
  | { readonly kind: 'ambiguous'; readonly code: 'ambiguous_role_slot'; readonly why: string }

/** Reads single-exchange `roles`; the host never picks among several bound exchanges (an over-filled slot is a gap). */
export function soleRoleArms<
  R extends string,
  E extends { readonly roleTag?: string; readonly exchangeId: string },
>(
  exchanges: readonly E[],
  modes: readonly OracleModeSpec[],
  roles: readonly R[],
): SoleRoleArms<R, E> {
  const several: string[] = []
  const armOf = (role: R): E | undefined => {
    const read = roleArmOf(exchanges, modes, role)
    switch (read.kind) {
      case 'none':
        return undefined
      case 'one':
        return read.arm
      case 'several':
        several.push(
          `${role} holds ${read.arms.length} exchanges (${read.arms.map(e => e.exchangeId).join(', ')}; ` +
            `bound as ${read.tags.join(', ')})`,
        )
        return undefined
      default:
        return assertNever(read, 'RoleArm')
    }
  }
  const arms = Object.fromEntries(roles.map(r => [r, armOf(r)])) as Record<R, E | undefined>
  if (several.length === 0) return { kind: 'sole', arms }
  const why =
    `Each role is judged on exactly one exchange, but ${several.join('; ')}. ` +
    'Bind one exchange per role, and prove each further candidate in its own round.'
  return { kind: 'ambiguous', code: 'ambiguous_role_slot', why }
}
