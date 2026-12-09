/**
 * Lossless ingestion of the project's declared API references (OpenAPI, GraphQL SDL,
 * route maps) into the endpoint store, parsed inside the untrusted-compute worker.
 */
import { UntrustedComputeAbortedError } from '../../../core/ports/runtime-discovery.ts'
import type { Store } from '../../../store.ts'
import { parseGraphqlSdl } from '../../../surface-engine.ts'
import { phase0Host } from './host.ts'
import { originOrRaw } from './origin-runtime.ts'
import { CSRF_PARAM_RE, OBJECT_ID_PARAM_RE, hasUnexpandedJsTemplateArtifact } from './js-harvest.ts'
import {
  countTolerantOpenApiOperations,
  harvestTolerantOpenApiOperations,
  parseOpenApiDoc,
} from './openapi-doc.ts'
import { buildRuntimeGraphqlCatalogFromSchema } from './runtime-catalogs.ts'
import { listEndpointsPaged } from './surface-catalog.ts'
import type { ExtractedHtmlSurface } from './surface-parsers.ts'
import type { DeclaredSurfaceSummary } from './types.ts'
import { extractHtmlLinksAndScriptsInWorker, parseJsonOrYamlInWorker } from './untrusted-tasks.ts'

/**
 * Outcome of one untrusted-worker inspection. A worker failure is `incomplete` with its reason: callers record it
 * (see {@link noteIncompleteInspection}) and never mistake it for an inspected document with no links / operations.
 * Aborts still throw so the caller's abort-propagation path stops the stage.
 */
export type WorkerInspection<T> =
  | { readonly kind: 'inspected'; readonly value: T }
  | { readonly kind: 'incomplete'; readonly reason: string }

async function inspectInWorker<T>(
  task: () => Promise<T>,
  signal?: AbortSignal,
): Promise<WorkerInspection<T>> {
  try {
    return { kind: 'inspected', value: await task() }
  } catch (err) {
    if (signal?.aborted || err instanceof UntrustedComputeAbortedError) throw err
    return { kind: 'incomplete', reason: err instanceof Error ? err.message : String(err) }
  }
}

/** Parse an untrusted JSON / YAML body in the worker pool; a worker failure is a typed `incomplete` result. */
export function inspectJsonOrYamlInWorker(
  rawBody: string,
  signal?: AbortSignal,
): Promise<WorkerInspection<unknown>> {
  return inspectInWorker(() => parseJsonOrYamlInWorker(rawBody, { signal }), signal)
}

/** Extract links / scripts / forms from untrusted HTML in the worker pool; a worker failure is typed `incomplete`. */
export function inspectHtmlInWorker(
  html: string,
  origin: string,
  signal?: AbortSignal,
): Promise<WorkerInspection<ExtractedHtmlSurface>> {
  return inspectInWorker(() => extractHtmlLinksAndScriptsInWorker(html, origin, { signal }), signal)
}

/** Surface one incomplete worker inspection as a typed `phase0.inspection_incomplete` event (never a silent skip). */
export function noteIncompleteInspection(
  storage: Pick<Store, 'event'>,
  runId: string,
  input: {
    readonly origin: string
    readonly stage: string
    readonly path: string
    readonly reason: string
  },
): void {
  storage.event(
    runId,
    'phase0.inspection_incomplete',
    `Untrusted ${input.stage} inspection of ${input.path} on ${input.origin} did not complete.`,
    { ...input },
  )
}

type DeclaredSpec = { readonly kind: string; readonly content: string }

/** One declared spec read for an origin plus its worker pre-parse (absent = parse on the host thread). */
export interface DeclaredSpecDoc {
  readonly spec: DeclaredSpec
  readonly parsed?: WorkerInspection<unknown>
}

/**
 * The project's declared references for `origin` (one read). A reference can describe several origins (SPA shell,
 * API, IdP, CDN); only documents declared for this origin (or for no origin) are returned.
 */
function readDeclaredSpecs(storage: Store, runId: string, origin: string): DeclaredSpec[] {
  const wanted = originOrRaw(origin)
  return storage.listProjectSpecsFull(storage.run(runId).projectId).filter(spec => {
    if (!spec.origin) return true
    return URL.canParse(spec.origin) && new URL(spec.origin).origin === wanted
  })
}

const looksOpenApiSpec = (spec: DeclaredSpec): boolean => {
  const head = spec.content.slice(0, 400)
  return (
    /openapi|swagger/i.test(spec.kind) ||
    /"(?:openapi|swagger)"\s*:/.test(head) ||
    /^\s*openapi\s*:/m.test(head)
  )
}

/**
 * Offline ingestion of the grey-box API reference (OpenAPI/Swagger) that the harness imported for
 * this project. Every declared operation is kept with its declared method — including DELETE,
 * PATCH and body-only POST routes — without requiring an id segment or a known body field.
 * Deduped by (origin, METHOD, pathTemplate). No network request is made here. `declared` carries the
 * async path's single spec read + worker pre-parses; without it the specs are read and parsed here.
 */
export function ingestDeclaredApiSurfaceWithDocs(
  input: {
    storage: Store
    runId: string
    scopeRevision: number
    origin: string
    dynamicPaths?: Set<string>
    dynamicParams?: Set<string>
  },
  declared?: readonly DeclaredSpecDoc[],
): DeclaredSurfaceSummary {
  const { MAX_DECLARED_SPECS, scoreEndpointRisk } = phase0Host()
  const result: DeclaredSurfaceSummary = {
    specs: 0,
    endpoints: 0,
    params: 0,
    methods: {},
    declaredOpsSeen: 0,
    declaredOpsMatched: 0,
    declaredTolerantCapped: 0,
  }
  const { storage, runId, scopeRevision, origin } = input
  const docs: readonly DeclaredSpecDoc[] =
    declared ?? readDeclaredSpecs(storage, runId, origin).map(spec => ({ spec }))
  const specs = docs.map(d => d.spec)
  // Full paged view: the dedupe baseline must include every stored row, not just the first page.
  const known = new Set<string>()
  try {
    for (const endpoint of listEndpointsPaged(storage, runId, { origin })) {
      known.add(`${origin}|${endpoint.method.toUpperCase()}|${endpoint.pathTemplate}`)
    }
  } catch {
    /* empty run: no known endpoints */
  }
  const dynamicPaths = input.dynamicPaths ?? new Set<string>()
  const dynamicParams = input.dynamicParams ?? new Set<string>()
  const seen = new Set<string>()
  const noteDeclared = (method: string, pathTemplate: string) => {
    const normalized = method.trim().toUpperCase()
    const key = `${origin}|${normalized}|${pathTemplate}`
    seen.add(key)
    if (known.has(key)) return
    known.add(key)
    result.endpoints += 1
    result.methods[normalized] = (result.methods[normalized] ?? 0) + 1
  }

  if (specs.length > MAX_DECLARED_SPECS) {
    result.specsTruncated = specs.length - MAX_DECLARED_SPECS
    try {
      storage.event(
        runId,
        'phase0.truncation',
        `Declared API specs capped at ${MAX_DECLARED_SPECS} of ${specs.length} for ${origin}.`,
        {
          category: 'declared_specs',
          cap: MAX_DECLARED_SPECS,
          observed: specs.length,
          dropped: specs.length - MAX_DECLARED_SPECS,
          origin,
        },
      )
    } catch {
      /* metrics only */
    }
  }
  let sdlParseErrors = 0
  let sdlWithoutRootFields = 0
  for (const [specIndex, { spec, parsed: preParsed }] of docs
    .slice(0, MAX_DECLARED_SPECS)
    .entries()) {
    if (
      spec.kind === 'graphql' ||
      /\btype\s+(?:Query|Mutation|Subscription)\s*\{/.test(spec.content)
    ) {
      let catalog: ReturnType<typeof buildRuntimeGraphqlCatalogFromSchema> | undefined
      try {
        const schema = parseGraphqlSdl(spec.content)
        catalog = buildRuntimeGraphqlCatalogFromSchema(schema, '/graphql', origin)
      } catch {
        sdlParseErrors += 1
      }
      // Advisory catalog only: the transport mount is confirmed live (seed pool), never written as a synthetic endpoint.
      if (catalog?.fields.length) {
        result.graphqlCatalogs = [...(result.graphqlCatalogs ?? []), catalog]
      } else if (catalog) {
        sdlWithoutRootFields += 1
      }
      if (spec.kind === 'graphql') continue
    }
    if (!looksOpenApiSpec(spec)) continue
    result.specs += 1
    // An incomplete worker pre-parse goes straight to the tolerant textual scan below (recorded by the async path).
    const parsed =
      preParsed?.kind === 'incomplete'
        ? { endpoints: 0, params: 0, operations: [] }
        : parseOpenApiDoc(
            spec.content,
            origin,
            storage,
            runId,
            scopeRevision,
            dynamicPaths,
            dynamicParams,
            preParsed ? { parsedDoc: preParsed.value } : undefined,
          )
    result.params += parsed.params
    if (parsed.endpoints > 0) {
      // Lossless path: no operation cap. Enumerate exactly what the parser persisted.
      const collected = result.openApiOperations ?? []
      for (const op of parsed.operations) {
        noteDeclared(op.method, op.pathTemplate)
        collected.push({
          method: op.method,
          path: op.pathTemplate,
          serviceOrigin: origin,
          ...(op.operationId ? { operationId: op.operationId } : {}),
          ...(op.security !== undefined ? { security: op.security } : {}),
          ...(op.authRequirement !== undefined ? { authRequirement: op.authRequirement } : {}),
          ...(op.parameters ? { parameters: op.parameters } : {}),
          ...(op.requestBodyKeys ? { requestBodyKeys: op.requestBodyKeys } : {}),
          ...(op.tags ? { tags: op.tags } : {}),
        })
      }
      result.openApiOperations = collected
      continue
    }
    // Stored references can be truncated or carry a redaction placeholder, so JSON/YAML parsing
    // fails. Fall back to the tolerant textual scan used by the route-derivation port; it keeps
    // every declared operation with its declared method, bounded by a safety cap that is logged.
    const tolerantOps = harvestTolerantOpenApiOperations(spec.content)
    const declaredTolerantOps = countTolerantOpenApiOperations(spec.content)
    if (declaredTolerantOps > tolerantOps.length) {
      result.declaredTolerantCapped += 1
      try {
        storage.event(
          runId,
          'phase0.declared_surface_capped',
          `Tolerant API-reference scan truncated at ${tolerantOps.length} of ${declaredTolerantOps} declared operation(s) (malformed/redacted reference).`,
          { specIndex, cap: tolerantOps.length, declaredTolerantOps, origin },
        )
      } catch {
        /* metrics only */
      }
    }
    for (const op of tolerantOps) {
      if (hasUnexpandedJsTemplateArtifact(op.pathTemplate)) continue
      const ep = storage.upsertEndpoint({
        runId,
        scopeRevision,
        origin,
        method: op.method,
        pathTemplate: op.pathTemplate,
        source: 'openapi',
        riskScore: scoreEndpointRisk(op.method, op.pathTemplate),
      })
      dynamicPaths.add(op.pathTemplate)
      for (const p of op.params) {
        storage.upsertEndpointParam({
          runId,
          endpointId: ep.id,
          name: p.name,
          location: p.location,
          isCsrf: CSRF_PARAM_RE.test(p.name),
          isObjectId: p.location === 'path' || OBJECT_ID_PARAM_RE.test(p.name),
          source: 'openapi',
        })
        dynamicParams.add(p.name)
        result.params += 1
      }
      noteDeclared(op.method, op.pathTemplate)
    }
  }

  if (sdlParseErrors + sdlWithoutRootFields > 0) {
    storage.event(
      runId,
      'phase0.graphql_sdl_skipped',
      'Some declared GraphQL schemas yielded no catalog.',
      {
        origin,
        parseErrors: sdlParseErrors,
        withoutRootFields: sdlWithoutRootFields,
      },
    )
  }

  // Integrity read: `seen` must be fully visible through the same paged ingestion view.
  // `endpoints` above stays incremental (idempotent re-ingestion reports 0), while these two
  // metrics describe the declared surface itself.
  result.declaredOpsSeen = seen.size
  if (seen.size > 0) {
    try {
      const persisted = new Set(
        listEndpointsPaged(storage, runId, { origin }).map(
          endpoint => `${origin}|${endpoint.method.toUpperCase()}|${endpoint.pathTemplate}`,
        ),
      )
      let matched = 0
      for (const key of seen) if (persisted.has(key)) matched += 1
      result.declaredOpsMatched = matched
    } catch {
      /* metrics only */
    }
  }
  return result
}

/** Worker-isolated async variant: one spec read, OpenAPI docs pre-parsed inside `UntrustedComputePool`. */
export async function ingestDeclaredApiSurfaceAsync(input: {
  storage: Store
  runId: string
  scopeRevision: number
  origin: string
  dynamicPaths?: Set<string>
  dynamicParams?: Set<string>
  signal?: AbortSignal
}): Promise<DeclaredSurfaceSummary> {
  const { MAX_DECLARED_SPECS } = phase0Host()
  const specs = readDeclaredSpecs(input.storage, input.runId, input.origin)
  const docs: DeclaredSpecDoc[] = []
  for (const [specIndex, spec] of specs.entries()) {
    if (specIndex >= MAX_DECLARED_SPECS || spec.kind === 'graphql' || !looksOpenApiSpec(spec)) {
      docs.push({ spec })
      continue
    }
    const parsed = await inspectJsonOrYamlInWorker(spec.content, input.signal)
    if (parsed.kind === 'incomplete')
      noteIncompleteInspection(input.storage, input.runId, {
        origin: input.origin,
        stage: 'declared_spec',
        path: `spec[${specIndex}]`,
        reason: parsed.reason,
      })
    docs.push({ spec, parsed })
  }
  return ingestDeclaredApiSurfaceWithDocs(input, docs)
}
