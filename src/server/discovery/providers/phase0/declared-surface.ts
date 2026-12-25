/**
 * Offline declared-surface ingestion (zero network): the project's imported OpenAPI / Swagger references through the
 * ONE canonical document reader (`declaredSpecDocumentOperations`, shared with the repo route IR), plus the mounted
 * repositories' GraphQL SDL operation routes. Every declared operation keeps its declared method (DELETE / PATCH /
 * body-only POST included). Untrusted spec bytes are parsed inside the bounded untrusted-compute worker pool.
 */
import type { ParamLocation } from '../../../../domain.ts'
import type { Grant } from '../../../boundary/transport/broker.ts'
import { UntrustedComputeAbortedError } from '../../../core/ports/runtime-discovery.ts'
import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'
import { splitOperationSuffix } from '../../../protocol/operation-key.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { Store } from '../../../store.ts'
import {
  declaredSpecDocumentOperations,
  isOpenApiDocument,
  placeDeclaredRoute,
} from '../../graph/world-graph-openapi.ts'
import { phase0MountedRepos } from './repo-files.ts'
import { upsertSurfaceParam } from './surface-classifier.ts'
import { withRepoRelativeCodeLocations } from './static-route-merge.ts'
import { extractStaticSdlRoutes } from './static-routes.ts'
import type { DeclaredSurfaceSummary } from './types.ts'
import { parseJsonOrYamlInWorker } from './untrusted-tasks.ts'

export interface DeclaredSurfaceInput {
  readonly storage: Store
  readonly runId: string
  readonly scopeRevision: number
  /** Normalized target origins. */
  readonly origins: readonly string[]
  /** Origin scope: a declared server's origin receives rows only when the grant can read it. */
  readonly grant: Pick<Grant, 'canRead'>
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

/** Persist one parsed OpenAPI / Swagger document's operations within `scope`; returns (endpoints, params) upserted. */
function persistDeclaredDocument(
  input: DeclaredSurfaceInput,
  doc: Record<string, unknown>,
  scope: DeclaredReferenceScope,
  endpointsByOrigin: Record<string, number>,
): { endpoints: number; params: number } {
  const { storage, runId, scopeRevision } = input
  let endpoints = 0
  let params = 0
  for (const op of declaredSpecDocumentOperations(doc)) {
    const authRequirement = op.securitySchemes.length > 0 ? op.securitySchemes.join('|') : null
    const slots: Array<{ name: string; location: ParamLocation }> = [
      ...op.params,
      ...op.bodyKeys.map(name => ({ name, location: op.bodyLocation })),
    ]
    for (const { origin, routePath } of placeDeclaredRoute(op, scope.targets, scope.inScope)
      .routes) {
      const ep = storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin,
        method: op.method,
        pathTemplate: normalizeRouteTemplate(routePath, { collapseConcreteIds: false }),
        source: 'openapi',
        authRequirement,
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

/** Repo GraphQL SDL operation routes on every readable target origin: shared transport row + one canonical row per operation. */
function persistRepoSdlRoutes(input: DeclaredSurfaceInput): number {
  const { storage, runId, scopeRevision, reposDir, staticSnapshot } = input
  const { routes } = withRepoRelativeCodeLocations(
    extractStaticSdlRoutes(reposDir ?? '', staticSnapshot),
    phase0MountedRepos(reposDir, staticSnapshot),
  )
  const origins = input.origins.filter(origin => input.grant.canRead(origin))
  for (const origin of origins) {
    for (const route of routes) {
      const base = {
        runId,
        scopeRevision,
        origin,
        method: route.method,
        source: 'repo_ast' as const,
        framework: route.framework,
        sinkKinds: route.sinkKinds,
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
  }
  return routes.length * origins.length
}

/** Where one project reference's operations attach: the inputs of `placeDeclaredRoute`. */
export interface DeclaredReferenceScope {
  readonly targets: readonly string[]
  readonly inScope: (origin: string) => boolean
}

/**
 * Attachment scope of one project reference (`null`: its declared `origin` is unparseable). An operator-declared origin
 * overrides every server origin in the document; an origin-less reference follows its servers within `inScope`, else
 * attaches to every target. Shared by Phase-0 persistence and the run plane's `openapi-routes.jsonl` seed.
 */
export function declaredReferenceScope(
  declaredOrigin: string | null,
  scope: DeclaredReferenceScope,
): DeclaredReferenceScope | null {
  if (!declaredOrigin) return scope
  const specOrigin = originOf(declaredOrigin)
  return specOrigin ? { targets: [specOrigin], inScope: origin => origin === specOrigin } : null
}

/**
 * Ingest every declared surface source for the run's target `origins`. Project references declared for an origin
 * attach to that origin (it may be an IdP / API origin outside the live targets); origin-less references attach to
 * the readable origins their servers name, else every target origin. Unparseable `openapi` references are
 * counted (`unparsedSpecs`), never silently dropped. `endpointsByOrigin` keys every declared-document row by the origin
 * it attached to (repo SDL routes are counted in `sdlRoutes` only).
 */
export async function ingestDeclaredSurface(
  input: DeclaredSurfaceInput,
): Promise<DeclaredSurfaceSummary> {
  const { storage, runId, origins, grant, signal } = input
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
    const scope = declaredReferenceScope(spec.origin, {
      targets: origins,
      inScope: origin => grant.canRead(origin),
    })
    if (scope === null) {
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
    const persisted = persistDeclaredDocument(input, doc, scope, summary.endpointsByOrigin)
    summary.endpoints += persisted.endpoints
    summary.params += persisted.params
  }
  // SDL rows describe the GraphQL transport, never a REST surface: counted in `sdlRoutes` only, so they never gate an
  // origin's runtime OpenAPI / Swagger probe (`endpointsByOrigin` feeds `staticRowsByOrigin`).
  if (input.reposDir || input.staticSnapshot) {
    summary.sdlRoutes = persistRepoSdlRoutes(input)
  }
  return summary
}
