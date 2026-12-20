/**
 * Live wire OpenAPI feedback: the route rows a `2xx` response body declares when it IS an OpenAPI 3.x / Swagger 2.x
 * document (JSON or YAML). Reads through the ONE declared-spec codec (`extractDeclaredRouteIR` over an in-memory
 * `files` source, the same codec as the repo walk and the runtime-spec discovery path): the registered
 * `DECLARED_SPEC_ROUTE_IR_BUDGET` admission + record ceiling with its truncation rows, `routeTemplateOf` templates and
 * the full `slotsOf` param slots (request-body keys included). Rows are the `openapiRouteRow` projection the repo walk
 * writes to `openapi-routes.jsonl`; only `sourceFile` points at the archived exchange body and a cross-origin
 * `servers[0].url` keeps its origin on the template. Any other body declares nothing (`records: []`).
 */
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { isOpenApiDocument } from '../../core/http/openapi-document.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { resolveOpenApiServerMount } from '../../discovery/graph/world-graph-openapi.ts'
import { parseJsonOrYaml } from '../../discovery/providers/phase0/surface-parsers.ts'
import { extractDeclaredRouteIR } from '../../discovery/route-ir/declared-spec-routes.ts'
import type { RouteIRTruncation } from '../../discovery/route-ir/types.ts'
import { openapiRouteRow, type OpenapiRouteRow } from './seam-surface.ts'

/** One archived body's declared rows plus the codec's truncation / parse telemetry (never silent). */
export interface ServedSpecRoutes {
  /** `op`: the ledger's `METHOD /template` key (`normalizePathTemplate`d, cross-origin servers keep their origin). */
  readonly rows: readonly { readonly op: string; readonly row: OpenapiRouteRow }[]
  readonly truncated: readonly RouteIRTruncation[]
  readonly parseFailures: number
}

/**
 * The route rows archived `body` declares (`artifact`: its `/kovo-scratch/exchanges/<stem>.body` path). The walker
 * admits declared specs by extension, so the in-memory source is named `<stem>.json`; the codec parses JSON or YAML.
 */
export function servedSpecRoutesOf(
  body: string,
  artifact: string,
  target: string,
): ServedSpecRoutes {
  const stem = artifact.slice(artifact.lastIndexOf('/') + 1)
  const ir = extractDeclaredRouteIR({
    source: { kind: 'files', files: [{ path: `served-spec/${stem}.json`, content: body }] },
    signal: null,
  })
  const { truncated, diagnostics } = ir
  if (ir.records.length === 0)
    return { rows: [], truncated, parseFailures: diagnostics.parseFailures }
  // The codec admitted a structural spec document: read its default server's origin (the shared mount resolver).
  const doc = parseJsonOrYaml(body)
  const origin = isOpenApiDocument(doc) ? resolveOpenApiServerMount(doc).origin : null
  const where = origin === null || origin === new URL(target).origin ? '' : origin
  const rows = ir.records.map(r => {
    const row = openapiRouteRow(r)
    const pathTemplate = `${where}${row.pathTemplate}`
    return {
      op: `${canonicalMethod(row.method)} ${where}${normalizePathTemplate(row.pathTemplate)}`,
      row: {
        ...row,
        opKey: `http:${row.method} ${pathTemplate}`,
        pathTemplate,
        sourceFile: artifact,
      },
    }
  })
  return { rows, truncated, parseFailures: diagnostics.parseFailures }
}
