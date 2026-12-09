/**
 * Phase-0 static stages: workspace GraphQL SDL route ingestion and declared-surface ingestion.
 */
import { mergeTechTags, techTagsFromManifests } from '../../../../../templates/tech-tags.ts'
import {
  graphqlOperationSuffixOf,
  graphqlTransportPathOf,
  operationSuffixOfTemplate,
} from '../../../../core/url/operation-suffix.ts'
import type { Phase0RunCtx } from '../context.ts'
import { ingestDeclaredApiSurfaceAsync } from '../declared-surface.ts'
import { noteDeclaredGraphqlMount } from '../json-harvest.ts'
import {
  CSRF_PARAM_RE,
  hasPrototypePollutionSegment,
  hasUnexpandedJsTemplateArtifact,
} from '../js-harvest.ts'
import { phase0MountedRepos, readRepoManifests } from '../repo-files.ts'
import { dedupeStaticRoutes, withRepoRelativeCodeLocations } from '../static-route-merge.ts'
import { extractStaticSdlRoutes } from '../static-routes.ts'
import type { DeclaredSurfaceSummary } from '../types.ts'

export async function phase0ExtractStaticGraph(run: Phase0RunCtx): Promise<void> {
  const { params, techFingerprint, normalizedOrigins, emitPhase0Stage, frameworksDetected } = run
  // Repo dependency manifests contribute tech tags even when live responses are uninformative (or when Tier 0 sends no requests at all).
  for (const tag of mergeTechTags(
    techTagsFromManifests(readRepoManifests(params.reposDir ?? '', 200, run.staticSnapshot)),
  )) {
    techFingerprint.add(tag)
  }

  // 1. White-box static routes (runs at ALL tiers including Tier 0). GraphQL SDL documents add their
  //    schema-declared operation routes (wire codec, not a framework scan); source navigation stays with
  //    the agent's universal tools (container rg / ast-grep / read_source).
  if ((params.reposDir || run.staticSnapshot) && normalizedOrigins.length > 0) {
    emitPhase0Stage('static_ast', 'Extracting static GraphQL SDL routes.', {
      hostsDone: 0,
      hostsTotal: normalizedOrigins.length,
      force: true,
    })
    const primaryOrigin = normalizedOrigins[0]!
    const sdlExtracted = withRepoRelativeCodeLocations(
      extractStaticSdlRoutes(params.reposDir ?? '', run.staticSnapshot),
      phase0MountedRepos(params.reposDir, run.staticSnapshot),
    )
    const merged = dedupeStaticRoutes(sdlExtracted.routes)
    for (const fw of sdlExtracted.frameworks) frameworksDetected.add(fw)
    persistMergedStaticRoutes(run, merged.routes, primaryOrigin)
    run.repoStaticExtraction = {
      sdlRoutes: sdlExtracted.routes.length,
      mergedRoutes: merged.routes.length,
      duplicateRoutes: merged.duplicates,
      frameworks: [...sdlExtracted.frameworks],
    }
  }
}

/** Persists deduped static routes (transport + canonical operation rows, params) on the primary origin. */
function persistMergedStaticRoutes(
  run: Phase0RunCtx,
  routes: ReturnType<typeof dedupeStaticRoutes>['routes'],
  origin: string,
): void {
  const { storage, runId, scopeRevision, dynamicPaths, dynamicParams } = run
  for (const route of routes) {
    if (hasUnexpandedJsTemplateArtifact(route.pathTemplate)) continue
    const ep = storage.upsertEndpoint({
      runId,
      scopeRevision,
      origin,
      method: route.method,
      pathTemplate: graphqlTransportPathOf(route.pathTemplate), // shared transport row (black-box probes); each operation also gets its own canonical row below
      source: 'repo_ast',
      framework: route.framework,
      authRequirement: graphqlOperationSuffixOf(route.pathTemplate) ? null : route.authRequirement, // per-operation guards never relabel the shared endpoint
      ownershipGuard: graphqlOperationSuffixOf(route.pathTemplate) ? null : route.ownershipGuard,
      sinkKinds: route.sinkKinds,
      riskScore: route.riskScore,
      codeLocation: route.codeLocation,
    })
    run.endpointsDiscovered += 1
    // canonical operation row (`POST /graphql#gql:mutation:x`): distinct operations never collapse into one transport row
    if (operationSuffixOfTemplate(route.pathTemplate))
      storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin,
        method: route.method,
        pathTemplate: route.pathTemplate,
        source: 'repo_ast',
        framework: route.framework,
        authRequirement: route.authRequirement,
        ownershipGuard: route.ownershipGuard,
        sinkKinds: route.sinkKinds,
        riskScore: route.riskScore,
        codeLocation: route.codeLocation,
      })
    dynamicPaths.add(graphqlTransportPathOf(route.pathTemplate))
    // A declared GraphQL operation route names its transport mount: Phase 0 probes that mount live per origin.
    noteDeclaredGraphqlMount(run.staticGraphqlMounts, origin, route.pathTemplate)
    for (const p of graphqlOperationSuffixOf(route.pathTemplate) ? [] : route.params) {
      // operation args are GraphQL variables, not top-level JSON params
      if (!p.name || hasPrototypePollutionSegment(p.name)) continue
      storage.upsertEndpointParam({
        runId,
        endpointId: ep.id,
        name: p.name,
        location: p.location,
        isCsrf: CSRF_PARAM_RE.test(p.name),
        isObjectId: p.isObjectId,
        source: 'repo_ast',
      })
      dynamicParams.add(p.name)
      run.paramsDiscovered += 1
    }
  }
}

export async function phase0IngestDeclaredSurface(run: Phase0RunCtx): Promise<void> {
  const { MAX_DECLARED_SPECS } = run.host
  const {
    normalizedOrigins,
    storage,
    runId,
    scopeRevision,
    dynamicPaths,
    dynamicParams,
    signal,
    noteTruncation,
    mergeRuntimeOpenApiOp,
    mergeRuntimeGraphqlCatalog,
  } = run
  // 1b. Lossless ingestion of the grey-box API reference. Offline: every declared operation is
  // recorded with its declared method (DELETE/PATCH/body-only POST included), so a variant that
  // renames resources still gets the full declared surface without any noun wordlist.

  if (normalizedOrigins.length > 0) {
    // The project reference may describe several origins (SPA shell, API, IdP). Ingesting only
    // the primary origin silently dropped every declared operation of the others, so the engine
    // never saw body-only API routes or the IdP token/JWKS endpoints.
    const total: DeclaredSurfaceSummary = {
      specs: 0,
      endpoints: 0,
      params: 0,
      methods: {},
      declaredOpsSeen: 0,
      declaredOpsMatched: 0,
      declaredTolerantCapped: 0,
    }
    // Declared references may cover origins the run never scopes as targets (external IdP, CDN).
    // Ingest them so the surface is complete, while the live crawl below stays target-only.
    const declaredOrigins = new Set(normalizedOrigins)
    try {
      for (const spec of storage.listProjectSpecsFull(storage.run(runId).projectId)) {
        if (!spec.origin) continue
        try {
          declaredOrigins.add(new URL(spec.origin).origin)
        } catch {
          /* malformed spec origin */
        }
      }
    } catch {
      /* no project specs */
    }
    for (const origin of declaredOrigins) {
      const part = await ingestDeclaredApiSurfaceAsync({
        storage,
        runId,
        scopeRevision,
        origin,
        dynamicPaths,
        dynamicParams,
        signal,
      })
      total.specs += part.specs
      total.endpoints += part.endpoints
      total.params += part.params
      total.declaredOpsSeen += part.declaredOpsSeen
      total.declaredOpsMatched += part.declaredOpsMatched
      total.declaredTolerantCapped += part.declaredTolerantCapped
      if (part.specsTruncated) {
        total.specsTruncated = (total.specsTruncated ?? 0) + part.specsTruncated
        noteTruncation(
          'declared_specs',
          MAX_DECLARED_SPECS,
          MAX_DECLARED_SPECS + part.specsTruncated,
          origin,
        )
      }
      for (const [method, count] of Object.entries(part.methods))
        total.methods[method] = (total.methods[method] ?? 0) + count
      for (const op of part.openApiOperations ?? []) mergeRuntimeOpenApiOp(op)
      for (const cat of part.graphqlCatalogs ?? []) mergeRuntimeGraphqlCatalog(cat)
    }
    run.declaredSurface = total
    run.endpointsDiscovered += total.endpoints
    run.paramsDiscovered += total.params
    if (total.declaredOpsSeen > 0) {
      storage.event(
        runId,
        'phase0.declared_surface',
        `Ingested ${total.endpoints} new declared operation(s); ${total.declaredOpsMatched}/${total.declaredOpsSeen} declared operation(s) are visible in the store.`,
        total,
      )
    }
  }
}
