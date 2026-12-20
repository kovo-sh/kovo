/**
 * Code-first GraphQL operations of the host protocol surface.
 * NestJS / code-first schemas ship no SDL file, so their root operations reach the host only as typed operation suffixes
 * on AST routes and policy-lead route hints (`POST /graphql#gql:query:company`, `POST /metadata#gql:mutation:deleteFoo`).
 * This module lifts those suffixes into SDL-equivalent `GraphqlSdlOperation`s (owning transport endpoint recorded in
 * `file`) and collapses suffixed routes onto one transport row per endpoint. Operation kinds come only from the typed
 * suffix (never from operation-name vocabulary).
 */
import type { GraphqlSdlOperation } from '../discovery/route-ir/graphql-sdl.ts'
/** The one policy-lead field the GraphQL op surface reads: its route hint (`POST /graphql#gql:query:company`). */
export interface RouteHintedLead {
  readonly routeHint?: string
}
import type { GridRoute } from './proxy-grid.ts'

const GQL_OP_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/
const ROUTE_HINT_RE = /^(?:GET|POST)\s+(\/\S+)$/i
/** Upper bound on ops lifted from one route table (hostile / huge schemas stay bounded; SDL ops always win dedup). */
export const MAX_SUFFIX_GRAPHQL_OPERATIONS = 5_000


/** An absolute, whitespace-free URL path (SDL `file`s are repo-relative, so they never qualify as a mount). */
const isTransportPath = (path: string): boolean => path.startsWith('/') && !/\s/.test(path)

/** Parse `<transport>#gql:<kind>:<f1>,<f2>` into ops; `null` when not a typed GraphQL operation suffix. */
export function parseGraphqlOperationSuffix(rawPath: string): { readonly transportPath: string; readonly ops: ReadonlyArray<{ type: 'Query' | 'Mutation'; field: string }> } | null {
  const hashIdx = rawPath.indexOf('#'); if (hashIdx <= 0) return null
  const transportPath = (rawPath.slice(0, hashIdx).split('?')[0] ?? '').trim(), suffix = rawPath.slice(hashIdx + 1).trim()
  // The typed `#gql:` suffix (AST-attested) is the GraphQL evidence; the transport path is never name-matched.
  if (!isTransportPath(transportPath) || !suffix) return null
  if (suffix.startsWith('gql:')) {
    const [kind = '', fields = ''] = suffix.slice(4).split(':', 2), lk = kind.toLowerCase()
    if (lk !== 'query' && lk !== 'mutation') return null
    const ops = fields.split(',').map(f => f.trim()).filter(f => GQL_OP_NAME_RE.test(f) && !f.startsWith('__')).map(field => ({ type: lk === 'query' ? 'Query' as const : 'Mutation' as const, field }))
    return ops.length > 0 ? { transportPath, ops } : null
  }
  // A bare `<transport>#<opName>` suffix declares no operation kind; only the typed `#gql:<kind>:` form is lifted.
  return null
}

/** Lift route / policy-lead operation suffixes into SDL-equivalent ops (`file` = owning transport path, e.g. `/metadata`). */
export function deriveSuffixGraphqlOperations(
  routes: readonly GridRoute[],
  policyLeads?: readonly RouteHintedLead[],
): GraphqlSdlOperation[] {
  const out: GraphqlSdlOperation[] = [], seen = new Set<string>()
  const take = (raw: string): void => {
    const parsed = parseGraphqlOperationSuffix(raw); if (!parsed) return
    for (const op of parsed.ops) {
      const k = `${op.type}:${op.field}`
      if (seen.has(k) || out.length >= MAX_SUFFIX_GRAPHQL_OPERATIONS) continue
      seen.add(k); out.push({ type: op.type, field: op.field, file: parsed.transportPath, line: 0 })
    }
  }
  for (const r of routes) take(r.pathTemplate)
  for (const lead of policyLeads ?? []) { const m = lead.routeHint ? ROUTE_HINT_RE.exec(lead.routeHint.trim()) : null; if (m) take(m[1]!) }
  return out
}

/** Collapse operation-suffixed GraphQL routes onto one transport row per `origin method endpoint` (first row wins). */
export function collapseSuffixedGraphqlRoutes(routes: readonly GridRoute[]): GridRoute[] {
  if (!routes.some(r => parseGraphqlOperationSuffix(r.pathTemplate))) return [...routes]
  const out: GridRoute[] = [], seen = new Set<string>()
  for (const r of routes) {
    const parsed = parseGraphqlOperationSuffix(r.pathTemplate), pathTemplate = parsed?.transportPath ?? r.pathTemplate
    const key = `${r.origin.trim().toLowerCase()} ${r.method.toUpperCase()} ${pathTemplate}`
    if (seen.has(key)) continue
    seen.add(key); out.push(parsed ? { ...r, routeKey: key, pathTemplate } : r)
  }
  return out
}

/**
 * Single sweep-stage entry: merge suffix-derived ops into `sdlOperations` (SDL first, deduped by `type:field`) and hand back
 * transport-only routes. Idempotent, so every stage may call it on its own deps without double counting.
 */
export function withSuffixGraphqlOperations<
  T extends {
    readonly routes?: readonly GridRoute[]
    readonly sdlOperations?: readonly GraphqlSdlOperation[]
    readonly policyLeads?: readonly RouteHintedLead[]
  },
>(deps: T): T {
  const routes = deps.routes ?? [], derived = deriveSuffixGraphqlOperations(routes, deps.policyLeads)
  const collapsed = collapseSuffixedGraphqlRoutes(routes), routesChanged = collapsed.length !== routes.length || collapsed.some((r, i) => r !== routes[i])
  const sdl = deps.sdlOperations ?? [], have = new Set(sdl.map(op => `${op.type}:${op.field}`)), extra = derived.filter(op => !have.has(`${op.type}:${op.field}`))
  if (extra.length === 0 && !routesChanged) return deps
  return { ...deps, ...(deps.routes ? { routes: collapsed } : {}), ...(sdl.length > 0 || extra.length > 0 ? { sdlOperations: [...sdl, ...extra] } : {}) }
}

const RUNTIME_MOUNT_PREFIX = 'runtime:'
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Owning transport mount recorded on an op: suffix-derived (`/metadata`) or Phase-0 introspected (`runtime:/metadata`).
 * `null` for SDL files (the planners then target the primary transport). */
export function graphqlOperationMount(op: Pick<GraphqlSdlOperation, 'file'>): string | null {
  const raw = op.file.startsWith(RUNTIME_MOUNT_PREFIX) ? op.file.slice(RUNTIME_MOUNT_PREFIX.length) : op.file
  const path = (raw.split('?')[0] ?? '').trim()
  return isTransportPath(path) ? path : null
}

export interface GraphqlOperationAtMount { readonly type: GraphqlSdlOperation['type']; readonly field: string; readonly mount: string }
export interface GraphqlSurface { readonly mounts: readonly string[]; readonly operations: readonly GraphqlOperationAtMount[] }
export interface GraphqlSurfaceDeps {
  readonly routes: readonly GridRoute[]; readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly policyLeads?: readonly RouteHintedLead[]
}

/**
 * Resolve every merged op (SDL + route/policy-lead suffixes, via `withSuffixGraphqlOperations`) onto the transport mount the
 * sweep planners target: the op's own mount when recorded, else the evidenced mount (typed-suffix route or recorded op
 * mount) carrying the most typed ops (ties: sort order), else `/graphql`. Mounts are never inferred from path names.
 * Returns the sorted mount list and the ops in stable `mount, type, field` order.
 */
export function resolveGraphqlSurface(deps: GraphqlSurfaceDeps): GraphqlSurface {
  const { routes, policyLeads } = deps
  const merged = withSuffixGraphqlOperations({ routes, sdlOperations: deps.sdlOperations ?? [], policyLeads: policyLeads ?? [] })
  const opsAtMount = new Map<string, number>()
  for (const r of routes) {
    const parsed = r.isAuthInfra ? null : parseGraphqlOperationSuffix(r.pathTemplate)
    if (parsed) opsAtMount.set(parsed.transportPath, opsAtMount.get(parsed.transportPath) ?? 0)
  }
  for (const op of merged.sdlOperations) {
    const own = graphqlOperationMount(op)
    if (own) opsAtMount.set(own, (opsAtMount.get(own) ?? 0) + 1)
  }
  const mounts = new Set<string>(opsAtMount.keys())
  const primary = [...opsAtMount].sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]))[0]?.[0] ?? null
  const operations: GraphqlOperationAtMount[] = []
  for (const op of merged.sdlOperations) {
    const mount = graphqlOperationMount(op) ?? primary ?? '/graphql'
    mounts.add(mount)
    operations.push({ type: op.type, field: op.field, mount })
  }
  operations.sort((a, b) => cmp(a.mount, b.mount) || cmp(a.type, b.type) || cmp(a.field, b.field))
  return { mounts: [...mounts].sort(), operations }
}
