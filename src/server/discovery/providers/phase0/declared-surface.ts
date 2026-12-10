/**
 * Offline declared-surface ingestion (zero network): the project's imported OpenAPI / Swagger references through the
 * ONE canonical document reader (`declaredSpecDocumentOperations`, shared with the repo route IR), plus the mounted
 * repositories' GraphQL SDL operation routes. Every declared operation keeps its declared method (DELETE / PATCH /
 * body-only POST included). Untrusted spec bytes are parsed inside the bounded untrusted-compute worker pool.
 */
import type { ParamLocation } from '../../../../domain.ts'
import { UntrustedComputeAbortedError } from '../../../core/ports/runtime-discovery.ts'
import {
  graphqlOperationSuffixOf,
  graphqlTransportPathOf,
} from '../../../core/url/operation-suffix.ts'
import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { Store } from '../../../store.ts'
import {
  declaredSpecDocumentOperations,
  isOpenApiDocument,
} from '../../graph/world-graph-openapi.ts'
import type { Phase0SurfaceClassifier } from '../index.ts'
import { phase0MountedRepos } from './repo-files.ts'
import { isDeclaredPathSlot } from './surface-classifier.ts'
import { withRepoRelativeCodeLocations } from './static-route-merge.ts'
import { extractStaticSdlRoutes } from './static-routes.ts'
import type { DeclaredSurfaceSummary } from './types.ts'
import { parseJsonOrYamlInWorker } from './untrusted-tasks.ts'

export interface DeclaredSurfaceInput {
  readonly storage: Store
  readonly runId: string
  readonly scopeRevision: number
  /** Normalized target origins; the first is the primary origin repo SDL routes attach to. */
  readonly origins: readonly string[]
  readonly reposDir: string | undefined
  readonly staticSnapshot: StaticWorkspaceSnapshot | undefined
  readonly signal: AbortSignal
  readonly classify: Phase0SurfaceClassifier
}

/** Declared `in` locations that travel as request parameters (OpenAPI `in` values; `body` is read from bodyKeys). */
const DECLARED_PARAM_LOCATIONS: Readonly<Record<string, ParamLocation>> = Object.freeze({
  path: 'path',
  query: 'query',
  header: 'header',
  cookie: 'cookie',
  formData: 'form',
})

function originOf(raw: string | null): string | null {
  return raw && URL.canParse(raw) ? new URL(raw).origin : null
}

function isAbort(err: unknown, signal: AbortSignal): boolean {
  return signal.aborted || err instanceof UntrustedComputeAbortedError
}

/** Persist one parsed OpenAPI / Swagger document's operations on `origins`; returns (endpoints, params) upserted. */
function persistDeclaredDocument(
  input: DeclaredSurfaceInput,
  doc: Record<string, unknown>,
  origins: readonly string[],
): { endpoints: number; params: number } {
  const { storage, runId, scopeRevision, classify } = input
  let endpoints = 0
  let params = 0
  for (const op of declaredSpecDocumentOperations(doc)) {
    const pathTemplate = normalizeRouteTemplate(op.routePath)
    const authRequirement = op.securitySchemes.length > 0 ? op.securitySchemes.join('|') : null
    const slots: Array<{ name: string; location: ParamLocation }> = [
      ...op.params.flatMap(p => {
        const location = DECLARED_PARAM_LOCATIONS[p.location]
        return location ? [{ name: p.name, location }] : []
      }),
      ...op.bodyKeys.map(name => ({ name, location: 'json' as const })),
    ]
    for (const origin of origins) {
      const ep = storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin,
        method: op.method,
        pathTemplate,
        source: 'openapi',
        authRequirement,
        riskScore: classify.riskOf(op.method, pathTemplate),
      })
      endpoints += 1
      for (const slot of slots) {
        if (!classify.isUseful(slot.name, slot.location)) continue
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name: slot.name,
          location: slot.location,
          isCsrf: classify.isCsrf(slot.name),
          isObjectId: isDeclaredPathSlot(slot.location),
          source: 'openapi',
        })
        params += 1
      }
    }
  }
  return { endpoints, params }
}

/** Repo GraphQL SDL operation routes on the primary origin: shared transport row + one canonical row per operation. */
function persistRepoSdlRoutes(input: DeclaredSurfaceInput, origin: string): number {
  const { storage, runId, scopeRevision, reposDir, staticSnapshot } = input
  const { routes } = withRepoRelativeCodeLocations(
    extractStaticSdlRoutes(reposDir ?? '', staticSnapshot),
    phase0MountedRepos(reposDir, staticSnapshot),
  )
  for (const route of routes) {
    const base = {
      runId,
      scopeRevision,
      origin,
      method: route.method,
      source: 'repo_ast' as const,
      framework: route.framework,
      sinkKinds: route.sinkKinds,
      riskScore: route.riskScore,
      codeLocation: route.codeLocation,
    }
    const operation = graphqlOperationSuffixOf(route.pathTemplate)
    // per-operation guards never relabel the shared transport row (black-box probes target the transport)
    storage.upsertEndpoint({
      ...base,
      pathTemplate: graphqlTransportPathOf(route.pathTemplate),
      authRequirement: operation ? null : route.authRequirement,
      ownershipGuard: operation ? null : route.ownershipGuard,
    })
    if (operation) {
      const { pathTemplate, authRequirement, ownershipGuard } = route
      storage.upsertEndpoint({ ...base, pathTemplate, authRequirement, ownershipGuard })
    }
  }
  return routes.length
}

/**
 * Ingest every declared surface source for the run's target `origins`. Project references declared for an origin
 * attach to that origin (it may be an IdP / API origin outside the live targets); origin-less references attach to
 * every target origin. Unparseable `openapi` references are counted (`unparsedSpecs`), never silently dropped.
 */
export async function ingestDeclaredSurface(
  input: DeclaredSurfaceInput,
): Promise<DeclaredSurfaceSummary> {
  const { storage, runId, origins, signal } = input
  const summary: DeclaredSurfaceSummary = {
    specs: 0,
    unparsedSpecs: 0,
    endpoints: 0,
    params: 0,
    sdlRoutes: 0,
  }
  if (origins.length === 0) return summary
  for (const spec of storage.listProjectSpecsFull(storage.run(runId).projectId)) {
    if (spec.kind !== 'openapi') continue
    summary.specs += 1
    const specOrigin = originOf(spec.origin)
    if (spec.origin && !specOrigin) {
      summary.unparsedSpecs += 1
      continue
    }
    let doc: unknown
    try {
      doc = await parseJsonOrYamlInWorker(spec.content, { signal })
    } catch (err) {
      if (isAbort(err, signal)) throw err
      summary.unparsedSpecs += 1
      continue
    }
    if (!isOpenApiDocument(doc)) {
      summary.unparsedSpecs += 1
      continue
    }
    const persisted = persistDeclaredDocument(input, doc, specOrigin ? [specOrigin] : origins)
    summary.endpoints += persisted.endpoints
    summary.params += persisted.params
  }
  if (input.reposDir || input.staticSnapshot)
    summary.sdlRoutes = persistRepoSdlRoutes(input, origins[0]!)
  return summary
}
