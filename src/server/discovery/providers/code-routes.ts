/**
 * `code-routes` (Council 9 Wave 2A): Phase-0 projection of the repository's declared-spec `RouteGuardIR`.
 *
 * Thin hook over the ONE surface walk (`../surface-topology.ts`): projects the declared-spec
 * `RouteGuardIR` records (OpenAPI / Swagger documents) of the run's repository (the declared documents of its
 * topology walk) onto the discovery surface — one `EndpointObservation` per HTTP / server-action operation (with its
 * `file:line` anchor) and one `DiscoveredParamCandidate` per declared parameter slot. The declared-spec producer emits
 * HTTP operations only; GraphQL root operations (code-first servers included, via their emitted schema) reach the surface through the ONE SDL codec (`phase0/static-routes.ts`), each
 * anchored at its declaring field `file:line`, so this provider never re-projects them. Zero network.
 *
 * Origin attribution (`placeDeclaredRoute`): a declared server naming an origin the grant can read attaches there, any
 * other record to every approved readable origin (none: the unattributed count is truncation telemetry). Every monorepo
 * workspace unit stays in scope (the host never guesses which sub-app an origin deploys). Extraction ceilings are forwarded as structured truncation records.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { ParamLocation } from '../../../domain.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import { placeDeclaredRoute } from '../graph/world-graph-openapi.ts'
import { extractDeclaredRouteIR, multiplexSuffixOf, routeTemplateOf } from '../route-ir/declared-spec-routes.ts'
import { DECLARED_SPEC_ROUTE_IR_BUDGET } from '../route-ir/walker.ts'
import { readSurfaceTopology } from '../surface-topology.ts'
import type {
  DeclaredTransportTemplate, RouteGuardIRRecord, RouteIRParamLocation, RouteIRResult, RouteIRSourceFile,
} from '../route-ir/types.ts'
import type { DiscoveredParamCandidate, EndpointObservation, Phase0TruncationRecord, SurfaceDelta } from '../spi.ts'

const CODE_ROUTES_PROVIDER_ID = 'code-routes'
const RUNTIME_SPEC_PROVIDER_ID = 'runtime-spec'

const SLOT_LOCATION: Readonly<Record<RouteIRParamLocation, ParamLocation>> = {
  path: 'path',
  query: 'query',
  header: 'header',
  cookie: 'cookie',
  form: 'form',
  body: 'json',
  xml: 'xml',
  input: 'json',
}

export interface CodeRoutesSource {
  /**
   * Repository root: the ONE source (the walker's declared-spec budget admits documents up to
   * `DECLARED_SPEC_MAX_FILE_BYTES` and reports every ceiling hit; a generic source snapshot's narrower per-file cap
   * would drop real-sized specs silently, so Phase-0 hands the snapshot's own `reposDir` here, never its source cache).
   */
  readonly root: string
}

/** Canonical `scheme://host[:port]` for an http(s) URL/origin, else `null`. */
function canonicalHttpOrigin(raw: string): string | null {
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null
}

function projectRecord(
  origin: string, path: DeclaredTransportTemplate, r: RouteGuardIRRecord, providerId: string,
): { endpoint: EndpointObservation; params: DiscoveredParamCandidate[] } {
  const { method } = r
  const routeTemplate = normalizeRouteTemplate(path, { collapseConcreteIds: false }) // a declared literal is a route word
  const params = r.paramSlots.map(s => ({
    origin, method, routeTemplate, name: s.name, location: SLOT_LOCATION[s.location], source: providerId,
  }))
  return { endpoint: { origin, method, routeTemplate, code: { file: r.sourceFile, line: r.line } }, params }
}

/** `canRead` answered once per distinct origin (a live grant reads the run row on every call). */
function originScope(grant: Pick<Grant, 'canRead'>): (origin: string) => boolean {
  const answers = new Map<string, boolean>()
  return origin => {
    const known = answers.get(origin)
    if (known !== undefined) return known
    const readable = grant.canRead(origin)
    answers.set(origin, readable)
    return readable
  }
}

/** Project a `RouteIRResult` onto a `SurfaceDelta` for the approved origins. */
function routeIRDelta(
  approvedOrigins: readonly string[], grant: Pick<Grant, 'canRead'>, result: RouteIRResult, providerId: string,
): SurfaceDelta {
  const inScope = originScope(grant)
  const approved = new Set(approvedOrigins.map(canonicalHttpOrigin).filter((o): o is string => o !== null))
  const origins = [...approved].filter(inScope)
  const http = result.records.filter(r =>
    (r.protocol === 'http' || r.protocol === 'server_action') && r.pathTemplate.startsWith('/'))
  const truncations: Phase0TruncationRecord[] = result.truncated.map(t => ({
    providerId, budget: t.budget, limit: t.limit, dropped: t.dropped, ...(t.reason ? { reason: t.reason } : {}),
  }))
  const endpoints: EndpointObservation[] = []
  const params: DiscoveredParamCandidate[] = []
  /** The parameters (`location name`) held per route: colliding records share one endpoint row. */
  const held = new Map<string, Set<string>>()
  let unattributed = 0
  for (const r of http) {
    const { routes } = placeDeclaredRoute(r, origins, inScope)
    if (routes.length === 0) unattributed += 1
    for (const { origin, routePath } of routes) {
      const projected = projectRecord(origin, routeTemplateOf(routePath), r, providerId)
      // Multiplexed siblings share one endpoint row (persistence folds it) and each contributes its own parameters.
      const { method, routeTemplate } = projected.endpoint
      const key = `${origin} ${method} ${routeTemplate}${multiplexSuffixOf(r.multiplex)}`
      const slots = held.get(key) ?? new Set<string>()
      const first = !held.has(key)
      if (first) endpoints.push(projected.endpoint)
      held.set(key, slots)
      // A second declaration of the route (another document or server) adds the parameters the first did not name; a renamed
      // path parameter (`{id}` / `{userId}`) is the position the first already named.
      for (const param of projected.params) {
        if (!first && param.location === 'path') continue
        const slot = `${param.location} ${param.name}`
        if (!slots.has(slot)) params.push(param)
        slots.add(slot)
      }
    }
  }
  if (unattributed > 0) {
    const reason = 'no approved readable origin'
    truncations.push({ providerId, budget: 'originAttribution', limit: origins.length, dropped: unattributed, reason })
  }
  return { endpoints, params, truncations }
}

/**
 * Declared-spec route IR of the whole repository source (every workspace unit stays in scope) projected onto the
 * approved origins. Black-box scans attach no repository and never call this. An unreadable root is one cause-coded
 * truncation (Phase-0 goes on without the repository), never a silently empty surface.
 */
export function extractCodeRoutesDelta(
  source: CodeRoutesSource, origins: readonly string[], grant: Pick<Grant, 'canRead'>, signal: AbortSignal,
): SurfaceDelta {
  if (signal.aborted) throw signal.reason ?? new DOMException('discovery aborted', 'AbortError')
  const topology = readSurfaceTopology(source.root, signal)
  if (topology.ok) return routeIRDelta(origins, grant, topology.value.openapiRoutes, CODE_ROUTES_PROVIDER_ID)
  const { kind, code } = topology.error
  switch (kind) {
    case 'root_unreadable': {
      const limit = DECLARED_SPEC_ROUTE_IR_BUDGET.maxFiles
      const unreadable = { providerId: CODE_ROUTES_PROVIDER_ID, budget: 'maxFiles', limit, dropped: 1, reason: `unreadable:${code}` }
      return { endpoints: [], params: [], truncations: [unreadable] }
    }
    default: return assertNever(kind, 'RepoRootUnreadable.kind')
  }
}

/**
 * Declared-spec route IR of ONE runtime-served OpenAPI / Swagger document, attributed to the origin that served it
 * unless a declared server names another readable one (same codec and attribution as the repo walk). A body that is not a structural spec document yields an empty delta.
 */
export function extractRuntimeSpecRoutesDelta(
  origin: string, document: RouteIRSourceFile, grant: Pick<Grant, 'canRead'>, signal: AbortSignal,
): SurfaceDelta {
  const result = extractDeclaredRouteIR({ source: { kind: 'files', files: [document] }, signal })
  return routeIRDelta([origin], grant, result, RUNTIME_SPEC_PROVIDER_ID)
}

/**
 * Repo-relative code location: `qualifiedFile` is a workspace path under the repos dir (`<owner>/<repo>/apps/…`,
 * e.g. the opaque `local/<hash>/` mount). The longest mounted repo owning it becomes `repo` and is stripped from
 * `file`, so `${repo}/${file}` (reports, SARIF, twin scorers) never doubles the mount prefix. Files outside any
 * mount keep their path and fall back to the first segment as `repo` (legacy attribution).
 */
export function repoRelativeCodeLocation(qualifiedFile: string, mountedRepos: readonly string[]): { repo: string; file: string } {
  const owner = [...mountedRepos].filter(Boolean).sort((a, b) => b.length - a.length).find(m => qualifiedFile.startsWith(`${m}/`))
  if (owner) return { repo: owner, file: qualifiedFile.slice(owner.length + 1) }
  return { repo: qualifiedFile.split('/')[0] || 'repo', file: qualifiedFile }
}

/** Inverse of {@link repoRelativeCodeLocation}: the workspace path (`repo/file`) without doubling a legacy prefix. */
export function repoQualifiedPath(loc: { readonly repo: string; readonly file: string }): string {
  return !loc.repo || loc.file === loc.repo || loc.file.startsWith(`${loc.repo}/`) ? loc.file : `${loc.repo}/${loc.file}`
}
