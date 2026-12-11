/**
 * `code-routes` (Council 9 Wave 2A): Phase-0 projection of the repository's declared-spec `RouteGuardIR`.
 *
 * Thin hook over `extractDeclaredRouteIR` (`../route-ir/declared-spec-routes.ts`): projects the declared-spec
 * `RouteGuardIR` records (OpenAPI / Swagger documents) of the run's repository (in-memory `StaticWorkspaceSnapshot`
 * sources when available, else a bounded walk of the repo root) onto the discovery surface — one `EndpointObservation`
 * per HTTP / server-action operation (with its `file:line` anchor) and one `DiscoveredParamCandidate` per declared
 * parameter slot. The declared-spec producer emits HTTP operations only; GraphQL root operations (code-first servers
 * included, via their emitted schema) reach the surface through the ONE SDL codec (`phase0/static-routes.ts`), each
 * anchored at its declaring field `file:line`, so this provider never re-projects them. Zero network.
 *
 * Origin attribution: records are attributed only to a single approved origin; multi- or zero-origin targets report
 * the unattributed count as truncation telemetry. Every monorepo workspace unit stays in scope (the host never guesses
 * which sub-app an origin deploys). Extraction ceilings are forwarded as structured truncation records.
 */
import { dottedModuleSegment } from '../../core/url/dotted-module-path.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { UniversalParamLocation } from '../../../replay-spec.ts'
import { extractDeclaredRouteIR } from '../route-ir/declared-spec-routes.ts'
import type { RouteGuardIRRecord, RouteIRParamLocation, RouteIRResult, RouteIRSourceFile } from '../route-ir/types.ts'
import type { DiscoveredParamCandidate, EndpointObservation, Phase0TruncationRecord, SurfaceDelta } from '../spi.ts'

const CODE_ROUTES_PROVIDER_ID = 'code-routes'
const RUNTIME_SPEC_PROVIDER_ID = 'runtime-spec'

const SLOT_LOCATION: Readonly<Record<RouteIRParamLocation, UniversalParamLocation>> = {
  path: 'path',
  query: 'query',
  body: 'json',
  input: 'json',
}

export interface CodeRoutesSource {
  /** Repository root (walked only when `files` is absent). */
  readonly root?: string
  /** In-memory repo sources (`StaticWorkspaceSnapshot.sourceByPath`). */
  readonly files?: ReadonlyMap<string, string>
}

/** Canonical `scheme://host[:port]` for an http(s) URL/origin, else `null`. */
function canonicalHttpOrigin(raw: string): string | null {
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null
}

function projectRecord(
  origin: string, r: RouteGuardIRRecord, providerId: string,
): { endpoint: EndpointObservation; params: DiscoveredParamCandidate[] } {
  const method = r.method === 'ALL' ? 'GET' : r.method
  const routeTemplate = normalizeRouteTemplate(r.pathTemplate)
  const params = r.paramSlots.map(s => ({
    origin, method, routeTemplate, name: s.name, location: SLOT_LOCATION[s.location], source: providerId,
  }))
  return { endpoint: { origin, method, routeTemplate, code: { file: r.sourceFile, line: r.line } }, params }
}

/** Project a `RouteIRResult` onto a `SurfaceDelta` for the approved origins (pure, no I/O). */
function routeIRDelta(approvedOrigins: readonly string[], result: RouteIRResult, providerId: string): SurfaceDelta {
  const origins = [...new Set(approvedOrigins.map(canonicalHttpOrigin).filter((o): o is string => o !== null))]
  const http = result.records.filter(r =>
    (r.protocol === 'http' || r.protocol === 'server_action') && r.pathTemplate.startsWith('/') && !dottedModuleSegment(r.pathTemplate))
  const truncations: Phase0TruncationRecord[] = result.truncated.map(t => ({
    providerId, budget: t.budget, limit: t.limit, dropped: t.dropped, ...(t.reason ? { reason: t.reason } : {}),
  }))
  const endpoints: EndpointObservation[] = []
  const params: DiscoveredParamCandidate[] = []
  if (http.length > 0 && origins.length !== 1) {
    truncations.push({
      providerId, budget: 'originAttribution', limit: 1, dropped: http.length,
      reason: origins.length === 0 ? 'no approved origin' : 'multi-origin target without a per-route origin mapping',
    })
  } else if (http.length > 0) {
    const seen = new Set<string>()
    for (const r of http) {
      const projected = projectRecord(origins[0]!, r, providerId)
      const key = `${projected.endpoint.method} ${projected.endpoint.routeTemplate}`
      if (seen.has(key)) continue
      seen.add(key)
      endpoints.push(projected.endpoint)
      params.push(...projected.params)
    }
  }
  return { endpoints, params, truncations }
}

/**
 * Declared-spec route IR of the whole repository source (every workspace unit stays in scope) projected onto the
 * approved origins; `null` when no repository source is attached (black-box scans: nothing to extract).
 */
export function extractCodeRoutesDelta(source: CodeRoutesSource, origins: readonly string[], signal: AbortSignal): SurfaceDelta | null {
  if ((source.files?.size ?? 0) === 0 && !source.root) return null
  if (signal.aborted) throw signal.reason ?? new DOMException('discovery aborted', 'AbortError')
  const result = source.files
    ? extractDeclaredRouteIR({ source: { kind: 'files', files: source.files }, signal })
    : extractDeclaredRouteIR({ source: { kind: 'root', root: source.root! }, signal })
  return routeIRDelta(origins, result, CODE_ROUTES_PROVIDER_ID)
}

/**
 * Declared-spec route IR of ONE runtime-served OpenAPI / Swagger document, attributed to the origin that served it
 * (same codec as the repo walk). A body that is not a structural spec document yields an empty delta.
 */
export function extractRuntimeSpecRoutesDelta(origin: string, document: RouteIRSourceFile, signal: AbortSignal): SurfaceDelta {
  const result = extractDeclaredRouteIR({ source: { kind: 'files', files: [document] }, signal })
  return routeIRDelta([origin], result, RUNTIME_SPEC_PROVIDER_ID)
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
