/**
 * Live wire OpenAPI feedback: the operations a `2xx` response body declares when it IS an OpenAPI 3.x / Swagger 2.x
 * JSON document (the structural `isOpenApiDocument` test: `openapi` / `swagger` version string + `paths` object).
 * Reads through the ONE declared-spec reader (`declaredSpecDocumentOperations`, which mounts every `paths` key under
 * the `servers[0].url` pathname or the Swagger 2 `basePath`): no framework extractor, no wordlist. Any other body —
 * non-JSON, a JSON array, a JSON object without the version + `paths` keys — declares nothing (`null`).
 */
import { isOpenApiDocument } from '../../core/http/openapi-document.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  declaredSpecDocumentOperations,
  resolveOpenApiServerMount,
} from '../../discovery/graph/world-graph-openapi.ts'
import type { OpenapiRouteRow } from './seam-surface.ts'

/** One served operation as the route ledger keys it (`METHOD /template`, cross-origin servers keep their origin). */
export interface ServedSpecOperation {
  readonly method: string
  readonly pathTemplate: string
  readonly guardChain: readonly string[]
  readonly paramSlots: OpenapiRouteRow['paramSlots']
}

/** The operations `body` declares, or `null` when it is not an OpenAPI / Swagger JSON document. */
export function servedSpecOperationsOf(
  body: string,
  target: string,
): readonly ServedSpecOperation[] | null {
  let doc: unknown
  try {
    doc = JSON.parse(body)
  } catch {
    return null // not a JSON document, so not a served spec (the exchange stays an ordinary sighting)
  }
  if (!isOpenApiDocument(doc)) return null
  const { origin } = resolveOpenApiServerMount(doc)
  const where = origin === null || origin === new URL(target).origin ? '' : origin
  return declaredSpecDocumentOperations(doc).map(op => ({
    method: canonicalMethod(op.method),
    pathTemplate: `${where}${normalizePathTemplate(op.routePath)}`,
    guardChain: op.securitySchemes,
    paramSlots: op.params.map(p => ({ name: p.name, location: p.location })),
  }))
}
