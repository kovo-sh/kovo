/**
 * Offline declared-surface ingestion (zero network): the project's imported OpenAPI / Swagger references through the
 * ONE canonical document reader (`readDeclaredSpecDocument`, shared with the repo route IR), plus the mounted
 * repositories' GraphQL SDL operation routes. Every declared operation keeps its declared method (DELETE / PATCH /
 * body-only POST included). Untrusted spec bytes are parsed inside the bounded untrusted-compute worker pool.
 */
import type { ParamLocation } from '../../../../domain.ts'
import { assertNever } from '../../../../shared/run-status.ts'
import type { Grant } from '../../../boundary/transport/broker.ts'
import { isSecretWorkspacePath } from '../../../core/fs/secret-workspace-path.ts'
import { UntrustedComputeAbortedError } from '../../../core/ports/runtime-discovery.ts'
import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'
import type { Store } from '../../../store.ts'
import {
  type DeclaredSecurity,
  type DeclaredSpecReadGaps,
  isOpenApiDocument,
  placeDeclaredRoute,
  readDeclaredSpecDocument,
  type ServerMountGap,
} from '../../graph/world-graph-openapi.ts'
import { declaredBodyFieldPaths } from '../../graph/world-graph-openapi-body.ts'
import { repoQualifiedPath } from '../code-routes.ts'
import { upsertSurfaceParam } from './surface-classifier.ts'
import { withRepoRelativeCodeLocations } from './static-route-merge.ts'
import { extractStaticSdlRoutes } from './static-routes.ts'
import type { DeclaredReadCompleteness, DeclaredSurfaceSummary } from './types.ts'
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
  /** `owner/repo` of every mount under `reposDir`. */
  readonly mountedRepos: readonly string[]
  readonly signal: AbortSignal
}

function originOf(raw: string | null): string | null {
  return raw && URL.canParse(raw) ? new URL(raw).origin : null
}

function isAbort(err: unknown, signal: AbortSignal): boolean {
  return signal.aborted || err instanceof UntrustedComputeAbortedError
}

/**
 * The endpoint row's `authRequirement` text: alternatives joined by `|`, schemes required together by `+`, scopes in
 * brackets (`oauth[admin,read]+apiKey|anonymous`). `null`: the document declares nothing.
 */
function authRequirementOf(security: DeclaredSecurity): string | null {
  switch (security.kind) {
    case 'undeclared':
      return null
    case 'anonymous_only':
      return 'anonymous'
    case 'required': {
      const alternatives = security.alternatives.map(uses =>
        uses
          .map(({ scheme, scopes }) =>
            scopes.length === 0 ? scheme : `${scheme}[${scopes.join(',')}]`,
          )
          .join('+'),
      )
      return [...alternatives, ...(security.allowsAnonymous ? ['anonymous'] : [])].join('|')
    }
    default:
      return assertNever(security, 'DeclaredSecurity')
  }
}

/** Persist one parsed OpenAPI / Swagger document's operations within `scope`: rows upserted, and what it left unread. */
function persistDeclaredDocument(
  input: DeclaredSurfaceInput,
  doc: Record<string, unknown>,
  scope: DeclaredReferenceScope,
  endpointsByOrigin: Record<string, number>,
): { readonly endpoints: number; readonly params: number; readonly gaps: DeclaredSpecReadGaps } {
  const { storage, runId, scopeRevision } = input
  let endpoints = 0
  let params = 0
  const { operations, ...gaps } = readDeclaredSpecDocument(doc, { kind: 'single_document' })
  for (const op of operations) {
    const authRequirement = authRequirementOf(op.security)
    const slots: Array<{ name: string; location: ParamLocation }> = [
      ...op.params,
      ...declaredBodyFieldPaths(op.bodies),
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
  return { endpoints, params, gaps }
}

/**
 * Repo GraphQL SDL operations on every readable target origin, as path-less `#gql:<kind>:<field>` rows: no transport row is
 * stored, because no request has shown which path serves the schema. An operation of a document whose path custody
 * withholds is kept without its location: the path must not reach a worker.
 */
function persistRepoSdlRoutes(
  input: DeclaredSurfaceInput,
  reposDir: string,
): {
  readonly rows: number
  readonly unread: number
} {
  const { storage, runId, scopeRevision } = input
  const { routes, unread } = withRepoRelativeCodeLocations(
    extractStaticSdlRoutes(reposDir),
    input.mountedRepos,
  )
  const origins = input.origins.filter(origin => input.grant.canRead(origin))
  for (const origin of origins) {
    for (const route of routes) {
      const { method, pathTemplate, framework, sinkKinds, codeLocation } = route
      const { authRequirement, ownershipGuard } = route
      storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin,
        method,
        pathTemplate,
        source: 'repo_ast',
        framework,
        sinkKinds,
        codeLocation: isSecretWorkspacePath(repoQualifiedPath(codeLocation)) ? null : codeLocation,
        authRequirement,
        ownershipGuard,
      })
    }
  }
  return { rows: routes.length * origins.length, unread }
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

/** Plain-English notes on what a partial read may be missing (`[]` when it is complete). */
export function declaredReadWarnings(read: DeclaredReadCompleteness): string[] {
  switch (read.kind) {
    case 'complete':
      return []
    case 'partial': {
      const notes: string[] = []
      if (read.unresolvedRefs > 0)
        notes.push(`${read.unresolvedRefs} spec reference(s) ($ref) point at nothing readable`)
      if (read.incompleteBodies > 0)
        notes.push(`${read.incompleteBodies} request body schema(s) could not be read in full`)
      if (read.serverMountGaps.length > 0)
        notes.push(`some spec servers were not fully read: ${read.serverMountGaps.join(', ')}`)
      if (read.refusedPathKeys > 0)
        notes.push(
          `${read.refusedPathKeys} spec path(s) are not well-formed routes and were refused`,
        )
      if (read.unreadSdlDocuments > 0)
        notes.push(`${read.unreadSdlDocuments} GraphQL schema file(s) could not be read`)
      return notes
    }
    default:
      return assertNever(read, 'DeclaredReadCompleteness.kind')
  }
}

/**
 * Ingest every declared surface source for the run's target `origins`. Project references declared for an origin
 * attach to that origin (it may be an IdP / API origin outside the live targets); origin-less references attach to
 * the readable origins their servers name, else every target origin. Unparseable `openapi` references are
 * counted (`unparsedSpecs`) and partial reads reported (`completeness`), never silently dropped. `endpointsByOrigin` keys every declared-document row by the origin
 * it attached to (repo SDL routes are counted in `sdlRoutes` only).
 */
export async function ingestDeclaredSurface(
  input: DeclaredSurfaceInput,
): Promise<DeclaredSurfaceSummary> {
  const { storage, runId, origins, grant, signal } = input
  const summary: Omit<DeclaredSurfaceSummary, 'completeness'> = {
    specs: 0,
    unparsedSpecs: 0,
    endpoints: 0,
    params: 0,
    sdlRoutes: 0,
    endpointsByOrigin: {},
  }
  if (origins.length === 0) return { ...summary, completeness: { kind: 'complete' } }
  let unresolvedRefs = 0
  let incompleteBodies = 0
  let refusedPathKeys = 0
  let unreadSdlDocuments = 0
  const serverMountGaps = new Set<ServerMountGap>()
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
    unresolvedRefs += persisted.gaps.unresolvedPathRefs
    incompleteBodies += persisted.gaps.incompleteBodies
    refusedPathKeys += persisted.gaps.refusedPathKeys
    for (const gap of persisted.gaps.serverMountGaps) serverMountGaps.add(gap)
  }
  // SDL rows describe the GraphQL transport, never a REST surface: counted in `sdlRoutes` only, so they never gate an
  // origin's runtime OpenAPI / Swagger probe (`endpointsByOrigin` feeds `staticRowsByOrigin`).
  if (input.reposDir) {
    const sdl = persistRepoSdlRoutes(input, input.reposDir)
    summary.sdlRoutes = sdl.rows
    unreadSdlDocuments = sdl.unread
  }
  const partial =
    unresolvedRefs > 0 ||
    incompleteBodies > 0 ||
    serverMountGaps.size > 0 ||
    refusedPathKeys > 0 ||
    unreadSdlDocuments > 0
  return {
    ...summary,
    completeness: partial
      ? {
          kind: 'partial',
          unresolvedRefs,
          incompleteBodies,
          serverMountGaps: [...serverMountGaps],
          refusedPathKeys,
          unreadSdlDocuments,
        }
      : { kind: 'complete' },
  }
}
