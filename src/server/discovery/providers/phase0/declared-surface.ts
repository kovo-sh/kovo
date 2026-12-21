/**
 * Offline declared-surface ingestion (zero network): the project's imported OpenAPI / Swagger references through the
 * ONE canonical document reader (`declaredSpecDocumentOperations`, shared with the repo route IR), plus the mounted
 * repositories' GraphQL SDL operation routes. Every declared operation keeps its declared method (DELETE / PATCH /
 * body-only POST included). Untrusted spec bytes are parsed inside the bounded untrusted-compute worker pool.
 */
import type { ParamLocation } from '../../../../domain.ts'
import { UntrustedComputeAbortedError } from '../../../core/ports/runtime-discovery.ts'
import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'
import { splitOperationSuffix } from '../../../protocol/operation-key.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { Store } from '../../../store.ts'
import {
  declaredSpecDocumentOperations,
  isOpenApiDocument,
  resolveOpenApiServerMount,
} from '../../graph/world-graph-openapi.ts'
import { phase0MountedRepos } from './repo-files.ts'
import { NEUTRAL_ENDPOINT_RISK, upsertSurfaceParam } from './surface-classifier.ts'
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
}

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
  endpointsByOrigin: Record<string, number>,
): { endpoints: number; params: number } {
  const { storage, runId, scopeRevision } = input
  let endpoints = 0
  let params = 0
  for (const op of declaredSpecDocumentOperations(doc)) {
    const pathTemplate = normalizeRouteTemplate(op.routePath)
    const authRequirement = op.securitySchemes.length > 0 ? op.securitySchemes.join('|') : null
    const slots: Array<{ name: string; location: ParamLocation }> = [
      ...op.params,
      ...op.bodyKeys.map(name => ({ name, location: op.bodyLocation })),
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
        riskScore: NEUTRAL_ENDPOINT_RISK,
      })
      endpoints += 1
      endpointsByOrigin[origin] = (endpointsByOrigin[origin] ?? 0) + 1
      for (const slot of slots) {
        const row = { runId, endpointId: ep.id, ...slot, source: 'openapi' }
        if (upsertSurfaceParam(storage, row)) params += 1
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
    const { path: transportPath, opId: operation } = splitOperationSuffix(route.pathTemplate)
    // per-operation guards never relabel the shared transport row (black-box probes target the transport)
    storage.upsertEndpoint({
      ...base,
      pathTemplate: operation ? transportPath : route.pathTemplate,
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
 * Origins one parsed project reference attaches to (`null`: its declared `origin` is unparseable). A reference declared
 * for an origin attaches to that origin; an origin-less one to the target origin its default server names, else every
 * target origin. The ONE attachment rule shared by Phase-0 persistence and the run plane's `openapi-routes.jsonl` seed.
 */
export function declaredReferenceOrigins(
  declaredOrigin: string | null,
  doc: Record<string, unknown>,
  origins: readonly string[],
): readonly string[] | null {
  const specOrigin = originOf(declaredOrigin)
  if (declaredOrigin && !specOrigin) return null
  return specOrigin ? [specOrigin] : originlessReferenceOrigins(doc, origins)
}

/**
 * Origins an origin-less reference attaches to: the target origin its absolute default server URL names, else every
 * target origin (a server URL naming a non-target host never moves rows outside the targets).
 */
function originlessReferenceOrigins(
  doc: Record<string, unknown>,
  origins: readonly string[],
): readonly string[] {
  const serverOrigin = resolveOpenApiServerMount(doc).origin
  return serverOrigin !== null && origins.includes(serverOrigin) ? [serverOrigin] : origins
}

/**
 * Ingest every declared surface source for the run's target `origins`. Project references declared for an origin
 * attach to that origin (it may be an IdP / API origin outside the live targets); origin-less references attach to
 * the target origin their default server names, else every target origin. Unparseable `openapi` references are
 * counted (`unparsedSpecs`), never silently dropped. `endpointsByOrigin` keys every declared-document row by the origin
 * it attached to (repo SDL routes are counted in `sdlRoutes` only).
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
    endpointsByOrigin: {},
  }
  if (origins.length === 0) return summary
  for (const spec of storage.listProjectSpecsFull(storage.run(runId).projectId)) {
    if (spec.kind !== 'openapi') continue
    summary.specs += 1
    if (spec.origin && !originOf(spec.origin)) {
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
    const targets = declaredReferenceOrigins(spec.origin, doc, origins) ?? []
    const persisted = persistDeclaredDocument(input, doc, targets, summary.endpointsByOrigin)
    summary.endpoints += persisted.endpoints
    summary.params += persisted.params
  }
  // SDL rows describe the GraphQL transport, never a REST surface: counted in `sdlRoutes` only, so they never gate the
  // primary origin's runtime OpenAPI / Swagger probe (`endpointsByOrigin` feeds `staticRowsByOrigin`).
  if (input.reposDir || input.staticSnapshot) {
    summary.sdlRoutes = persistRepoSdlRoutes(input, origins[0]!)
  }
  return summary
}
