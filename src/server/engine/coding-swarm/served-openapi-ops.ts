/**
 * Live wire OpenAPI feedback: the route rows a `2xx` response body declares when it IS an OpenAPI 3.x / Swagger 2.x
 * document (JSON or YAML). Reads through the ONE declared-spec codec (`extractDeclaredRouteIR` over an in-memory
 * `files` source, the same codec as the repo walk and the runtime-spec discovery path): the registered
 * `DECLARED_SPEC_ROUTE_IR_BUDGET` admission + record ceiling with its truncation rows, `routeTemplateOf` templates and
 * the full `slotsOf` param slots (request-body keys included). Rows are the `openapiRouteRow` projection the repo walk
 * writes to `openapi-routes.jsonl`; only `sourceFile` points at the archived exchange body. A cross-origin
 * `servers[0].url` keeps its origin on the template only when that origin is in scope; an out-of-scope (placeholder)
 * origin rebinds to the live target while its mounted pathname stays on the template.
 */
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { ParamLocation } from '../../../domain/verification.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { isOpenApiDocument } from '../../core/http/openapi-document.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { resolveOpenApiServerMount } from '../../discovery/graph/world-graph-openapi.ts'
import { parseJsonOrYaml } from '../../discovery/providers/phase0/surface-parsers.ts'
import { extractDeclaredRouteIR } from '../../discovery/route-ir/declared-spec-routes.ts'
import type { RouteIRParamLocation, RouteIRTruncation } from '../../discovery/route-ir/types.ts'
import type { EndpointParamRow, EndpointRow } from '../../storage/store-session-types.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { statusBucketOf } from './kovo-run-render.ts'
import { assertNever } from './seam-contracts.ts'
import { openapiRouteRow, type OpenapiRouteRow } from './seam-surface.ts'

/** One archived body's declared rows plus the codec's truncation / parse telemetry (never silent). */
export interface ServedSpecRoutes {
  /** `op`: the ledger's `METHOD /template` key (`normalizePathTemplate`d, in-scope cross-origin servers keep their origin). */
  readonly rows: readonly { readonly op: string; readonly row: OpenapiRouteRow }[]
  readonly truncated: readonly RouteIRTruncation[]
  readonly parseFailures: number
  /** The default server's origin was out of scope and rebound to the live target (`served_spec_server_origin_rebound`). */
  readonly rebound: boolean
}

/**
 * The route rows archived `body` declares (`artifact`: its `/kovo-scratch/exchanges/<stem>.body` path). The walker
 * admits declared specs by extension, so the in-memory source is named `<stem>.json`; the codec parses JSON or YAML.
 * `allowedOrigins` (absent: every origin is kept): a cross-origin `servers[0].url` outside it rebinds to the target.
 */
export function servedSpecRoutesOf(
  body: string,
  artifact: string,
  target: string,
  allowedOrigins?: ReadonlySet<string>,
): ServedSpecRoutes {
  const stem = artifact.slice(artifact.lastIndexOf('/') + 1)
  const ir = extractDeclaredRouteIR({
    source: { kind: 'files', files: [{ path: `served-spec/${stem}.json`, content: body }] },
    signal: null,
  })
  const { truncated, diagnostics } = ir
  if (ir.records.length === 0)
    return { rows: [], truncated, parseFailures: diagnostics.parseFailures, rebound: false }
  // The codec admitted a structural spec document: read its default server's origin (the shared mount resolver). The
  // codec already mounted the server pathname on every record, so a rebind only drops the origin.
  const doc = parseJsonOrYaml(body)
  const origin = isOpenApiDocument(doc) ? resolveOpenApiServerMount(doc).origin : null
  const crossOrigin = origin !== null && origin !== new URL(target).origin
  const rebound = crossOrigin && allowedOrigins !== undefined && !allowedOrigins.has(origin)
  const where = crossOrigin && !rebound ? origin : ''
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
  return { rows, truncated, parseFailures: diagnostics.parseFailures, rebound }
}

/** One explore round's archived exchanges to scan for served OpenAPI / Swagger documents (`foldServedSpecs`). */
export interface ServedSpecFold {
  readonly exchanges: readonly ProveExploreExchange[]
  /** Host directory the round's exchange bodies are archived in (`<scratchDir>/exchanges`). */
  readonly exchangesDir: string
  /** Host directory of the run-shared plane (`/kovo-shared`): its `openapi-routes.jsonl` always grows. */
  readonly plane: string
}

/** The run-scoped state `servedSpecOpsOf` reads and grows (owned and disposed by the run's route ledger). */
export interface ServedSpecScan {
  readonly target: string
  /** Origins in scope for `servers[0].url`: the target plus every explore exchange's origin (scope-checked egress). */
  readonly wireOrigins: Set<string>
  /** Body digests of the served documents already folded (one read per distinct document). */
  readonly digests: Set<string>
  readonly counter: (name: string, delta?: number) => void
}

/**
 * Every `2xx` exchange whose full archived body (JSON or YAML) is an OpenAPI 3.x / Swagger 2.x document yields its
 * operations (document order). An unarchived, clipped or unreadable body is never parsed (`route_ledger.served_body_*`,
 * fail closed); an out-of-scope default server origin is rebound (`route_ledger.served_spec_server_origin_rebound`).
 */
export function servedSpecOpsOf(
  f: ServedSpecFold,
  s: ServedSpecScan,
): ServedSpecRoutes['rows'][number][] {
  for (const ex of f.exchanges)
    if (URL.canParse(ex.path, s.target)) s.wireOrigins.add(new URL(ex.path, s.target).origin)
  const out: ServedSpecRoutes['rows'][number][] = []
  for (const ex of f.exchanges) {
    if (statusBucketOf(ex.status) !== '2xx' || s.digests.has(ex.bodyDigest)) continue
    if (ex.archive === undefined || ex.archive.bodyTruncated) {
      s.counter(`route_ledger.served_body_${ex.archive === undefined ? 'unarchived' : 'truncated'}`)
      continue
    }
    let body: string
    try {
      body = readFileSync(join(f.exchangesDir, posix.basename(ex.archive.artifact)), 'utf8')
    } catch {
      s.counter('route_ledger.served_body_read_error')
      continue
    }
    const spec = servedSpecRoutesOf(body, ex.archive.artifact, s.target, s.wireOrigins)
    for (const t of spec.truncated)
      s.counter(`route_ledger.served_spec_truncated.${t.budget}`, t.dropped)
    if (spec.parseFailures > 0)
      s.counter('route_ledger.served_spec_parse_failures', spec.parseFailures)
    if (spec.rows.length === 0) continue
    s.digests.add(ex.bodyDigest)
    s.counter('route_ledger.served_spec_documents')
    if (spec.rebound) s.counter('route_ledger.served_spec_server_origin_rebound')
    out.push(...spec.rows)
  }
  return out
}

/** Persisted param location -> the declared-spec route-IR slot location (`json` body keys, GraphQL variables). */
function slotLocationOf(location: ParamLocation): RouteIRParamLocation {
  switch (location) {
    case 'json':
      return 'body'
    case 'graphql_var':
      return 'input'
    case 'query':
    case 'form':
    case 'path':
    case 'header':
    case 'xml':
    case 'cookie':
      return location
    default:
      return assertNever(location, 'ParamLocation')
  }
}

/** The two `Store` reads `phase0OpenapiRowsOf` needs (the run's endpoints by source + its params). */
interface Phase0OpenapiStore {
  readonly findingsRepo: {
    iterateEndpoints(runId: string, filter: { source: 'openapi' }): Iterable<EndpointRow>
  }
  listEndpointParams(runId: string): readonly EndpointParamRow[]
}

/**
 * The Phase-0 runtime-spec discovery's persisted `source === 'openapi'` operations as `openapi-routes.jsonl` rows
 * (`seedSharedPlane` writes them before turn 1). A row on another origin than `targetOrigin` keeps that origin on its
 * template (the served-spec convention); `sourceFile` names the persisted endpoint row (no repo file declares it).
 */
export function phase0OpenapiRowsOf(
  storage: Phase0OpenapiStore,
  runId: string,
  targetOrigin: string,
): OpenapiRouteRow[] {
  const slots = new Map<string, OpenapiRouteRow['paramSlots'][number][]>()
  for (const p of storage.listEndpointParams(runId)) {
    if (p.source !== 'openapi') continue
    const list = slots.get(p.endpointId) ?? []
    list.push({ name: p.name, location: slotLocationOf(p.location) })
    slots.set(p.endpointId, list)
  }
  const rows: OpenapiRouteRow[] = []
  for (const ep of storage.findingsRepo.iterateEndpoints(runId, { source: 'openapi' })) {
    const where =
      ep.origin.toLowerCase() === targetOrigin.toLowerCase() ? '' : ep.origin.toLowerCase()
    const method = ep.method.toUpperCase()
    const pathTemplate = `${where}${ep.pathTemplate}`
    rows.push({
      opKey: `http:${method} ${pathTemplate}`,
      method,
      pathTemplate,
      sourceFile: `phase0:endpoint/${ep.id}`,
      line: 0,
      guardChain: ep.authRequirement?.split('|').filter(s => s !== '') ?? [],
      paramSlots: slots.get(ep.id) ?? [],
    })
  }
  return rows
}
