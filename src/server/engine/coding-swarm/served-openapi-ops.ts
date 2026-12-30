/**
 * Live wire OpenAPI feedback: the route rows a `2xx` response body declares when it IS an OpenAPI 3.x / Swagger 2.x
 * document (JSON or YAML). Reads through the ONE declared-spec codec (`extractDeclaredRouteIR` over an in-memory
 * `files` source, the same codec as the repo walk and the runtime-spec discovery path): the registered
 * `DECLARED_SPEC_ROUTE_IR_BUDGET` admission + record ceiling with its truncation rows, `routeTemplateOf` templates and
 * the full `slotsOf` param slots (request-body keys included). Rows are the `openapiRouteRow` projection the repo walk
 * writes to `openapi-routes.jsonl`; only `sourceFile` points at the archived exchange body. Operations belong to the
 * origin that served the document unless their effective `servers` name another in-scope origin; an out-of-scope (placeholder)
 * origin rebinds to the serving origin while its mounted pathname stays. Any origin but the target's stays on the template.
 */
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { isOpenApiDocument } from '../../core/http/openapi-document.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  placeDeclaredRoute,
  placeServerMounts,
  resolveOpenApiServerMounts,
  type DeclaredSpecReadGaps,
  type ServerMountGap,
} from '../../discovery/graph/world-graph-openapi.ts'
import { parseJsonOrYaml } from '../../discovery/providers/phase0/surface-parsers.ts'
import {
  extractDeclaredRouteIR,
  multiplexSuffixOf,
  routeTemplateOf,
} from '../../discovery/route-ir/declared-spec-routes.ts'
import { declaredReferenceScope } from '../../discovery/providers/phase0/declared-surface.ts'
import type { RouteIRTruncation } from '../../discovery/route-ir/types.ts'
import type { ProjectSpec } from '../../storage/store-session-types.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { statusBucketOf } from './kovo-run-render.ts'
import { openapiRouteRow, PROJECT_SPEC_SOURCE_DIR, type OpenapiRouteRow } from './seam-surface.ts'

/** One archived body's declared rows plus the codec's truncation / parse telemetry (never silent). */
export interface ServedSpecRoutes extends DeclaredSpecReadGaps {
  /** `op`: `METHOD /template[multiplex suffix]` (`normalizePathTemplate`d, in-scope cross-origin servers keep their origin). */
  readonly rows: readonly { readonly op: string; readonly row: OpenapiRouteRow }[]
  readonly truncated: readonly RouteIRTruncation[]
  readonly parseFailures: number
  /** Some operation named only out-of-scope server origins and rebound to the serving origin (`served_spec_server_origin_rebound`). */
  readonly rebound: boolean
  /** Path the document's operations are mounted under on the target (`''`: its root; `null`: no routes, or another origin). */
  readonly mount: string | null
}

/**
 * The route rows archived `body` declares (`artifact`: its `/kovo-scratch/exchanges/<stem>.body` path). The walker
 * admits declared specs by extension, so the in-memory source is named `<stem>.json`; the codec parses JSON or YAML.
 * `at.served` is the origin that answered with the document, `at.target` the run's primary one (rows on it are bare paths).
 * `allowedOrigins` (absent: every origin is kept): a cross-origin `servers[].url` outside it rebinds to `at.served`.
 */
export function servedSpecRoutesOf(
  body: string,
  artifact: string,
  at: { readonly served: string; readonly target: string },
  allowedOrigins?: ReadonlySet<string>,
): ServedSpecRoutes {
  const stem = artifact.slice(artifact.lastIndexOf('/') + 1)
  const ir = extractDeclaredRouteIR({
    source: { kind: 'files', files: [{ path: `served-spec/${stem}.json`, content: body }] },
    signal: null,
  })
  const { truncated, diagnostics } = ir
  if (ir.records.length === 0)
    return { rows: [], truncated, ...diagnostics, rebound: false, mount: null }
  const [served, target] = [new URL(at.served).origin, new URL(at.target).origin]
  const inScope = (origin: string): boolean =>
    origin === served || origin === target || (allowedOrigins?.has(origin) ?? true)
  let rebound = false
  const rows = ir.records.flatMap(r => {
    const placed = placeDeclaredRoute(r, [served], inScope)
    rebound ||= placed.rebound
    return placed.routes.map(route => {
      const where = route.origin === target ? '' : route.origin
      const path = routeTemplateOf(route.routePath)
      return {
        op: `${canonicalMethod(r.method)} ${where}${normalizePathTemplate(path)}${multiplexSuffixOf(r.multiplex)}`,
        row: { ...openapiRouteRow(r, route, target), sourceFile: artifact },
      }
    })
  })
  // The codec admitted a structural spec document: its document-level mount on the target feeds the mount evidence
  // (`diagnostics.serverMountGaps` already carries the document's server gaps).
  const doc = parseJsonOrYaml(body)
  const mounts = isOpenApiDocument(doc) ? resolveOpenApiServerMounts(doc).mounts : []
  const onTarget = placeServerMounts(mounts, [served], inScope).placed.find(
    m => m.origin === target,
  )
  const mount = onTarget?.basePrefix ?? null
  return { rows, truncated, ...diagnostics, rebound, mount }
}

/** One explore round's archived exchanges to scan for served OpenAPI / Swagger documents (`foldServedSpecs`). */
export interface ServedSpecFold {
  readonly exchanges: readonly ProveExploreExchange[]
  /** Host directory the round's exchange bodies are archived in (`<scratchDir>/exchanges`). */
  readonly exchangesDir: string
  /** Host directory of the run-shared plane (`/kovo-shared`): its `openapi-routes.jsonl` always grows. */
  readonly plane: string
}

/** The run-scoped state `servedSpecOpsOf` reads and grows (owned by the run's `RunSurfaceAdapter`). */
export interface ServedSpecScan {
  readonly target: string
  /** Origins in scope for `servers[].url`: the target plus every archived exchange's origin (scope-checked egress). */
  readonly wireOrigins: Set<string>
  /** `servedDocumentKey`s already folded (one read per distinct document and serving origin). */
  readonly digests: Set<string>
  /** Records a mount one of the target's served documents declares (`ServedSpecRoutes.mount`). */
  readonly recordMount: (path: string) => void
  readonly counter: (name: string, delta?: number) => void
}

/** One archived `2xx` body, whole. */
export interface ServedBody {
  readonly exchange: ProveExploreExchange
  /** The origin that answered. */
  readonly origin: string
  readonly text: string
}

/** A served document's identity: the same bytes on two origins declare two sets of operations. */
export const servedDocumentKey = (origin: string, bodyDigest: string): string =>
  `${origin} ${bodyDigest}`

/**
 * Every `2xx` exchange whose full archived body (JSON or YAML) is an OpenAPI 3.x / Swagger 2.x document yields its
 * operations (document order). An unarchived, clipped or unreadable body is never parsed (`route_ledger.served_body_*`,
 * fail closed); an out-of-scope server origin is rebound (`route_ledger.served_spec_server_origin_rebound`). `onBody` sees
 * each body read, whatever it holds.
 */
export function servedSpecOpsOf(
  f: ServedSpecFold,
  s: ServedSpecScan,
  onBody: (body: ServedBody) => void = () => {},
): ServedSpecRoutes['rows'][number][] {
  // `ex.path` never names an origin: the archive carries the recorded exchange's own.
  for (const ex of f.exchanges) if (ex.archive !== undefined) s.wireOrigins.add(ex.archive.origin)
  const out: ServedSpecRoutes['rows'][number][] = []
  for (const ex of f.exchanges) {
    if (statusBucketOf(ex.status) !== '2xx') continue
    if (ex.archive === undefined) {
      s.counter('route_ledger.served_body_unarchived')
      continue
    }
    const { origin: served, artifact, bodyTruncated } = ex.archive
    const key = servedDocumentKey(served, ex.bodyDigest)
    if (s.digests.has(key)) continue
    if (bodyTruncated) {
      s.counter('route_ledger.served_body_truncated')
      continue
    }
    let body: string
    try {
      body = readFileSync(join(f.exchangesDir, posix.basename(artifact)), 'utf8')
    } catch {
      s.counter('route_ledger.served_body_read_error')
      continue
    }
    onBody({ exchange: ex, origin: served, text: body })
    out.push(
      ...admitServedSpec(
        s,
        key,
        servedSpecRoutesOf(body, artifact, { served, target: s.target }, s.wireOrigins),
      ),
    )
  }
  return out
}

/** Tally one parsed body's codec telemetry; a structural spec's document key joins `digests` and its rows are returned. */
function admitServedSpec(
  s: ServedSpecScan,
  key: string,
  spec: ServedSpecRoutes,
): ServedSpecRoutes['rows'][number][] {
  for (const t of spec.truncated)
    s.counter(`route_ledger.served_spec_truncated.${t.budget}`, t.dropped)
  if (spec.parseFailures > 0)
    s.counter('route_ledger.served_spec_parse_failures', spec.parseFailures)
  if (spec.unresolvedPathRefs > 0)
    s.counter('route_ledger.served_spec_unresolved_path_refs', spec.unresolvedPathRefs)
  if (spec.incompleteBodies > 0)
    s.counter('route_ledger.served_spec_incomplete_bodies', spec.incompleteBodies)
  for (const gap of spec.serverMountGaps)
    s.counter(`route_ledger.served_spec_server_mount_gap.${gap}`)
  if (spec.rows.length === 0) return []
  s.digests.add(key)
  if (spec.mount !== null) s.recordMount(spec.mount)
  s.counter('route_ledger.served_spec_documents')
  if (spec.rebound) s.counter('route_ledger.served_spec_server_origin_rebound')
  return [...spec.rows]
}

/** The two `Store` reads `projectSpecOpenapiRowsOf` needs (the project's stored specs + the run event log). */
interface ProjectSpecOpenapiStore {
  listProjectSpecsFull(
    projectId: string,
  ): readonly Pick<ProjectSpec, 'id' | 'kind' | 'origin' | 'content'>[]
  event(runId: string, kind: string, message: string, detail: Record<string, unknown>): unknown
}

/**
 * The project's stored OpenAPI / Swagger references as `openapi-routes.jsonl` rows (`seedSharedPlane` writes them
 * before turn 1, black-box included). Each document reads through the ONE declared-spec codec (`extractDeclaredRouteIR`
 * + `openapiRouteRow`, as the repo walk and `servedSpecRoutesOf`), so a reference that repeats a repo spec yields the
 * repo walk's exact `opKey` (declared param names kept) and dedupes against it. It attaches to the origins Phase-0
 * persists it on (`declaredReferenceScope`); a row on another origin than `origins[0]` keeps that origin on its
 * template (the served-spec convention). Truncation and unparseable references are logged, never silent.
 */
export function projectSpecOpenapiRowsOf(
  storage: ProjectSpecOpenapiStore,
  run: { readonly id: string; readonly projectId: string },
  origins: readonly string[],
): OpenapiRouteRow[] {
  const primary = origins[0]
  if (primary === undefined) return []
  const rows: OpenapiRouteRow[] = []
  const truncated: RouteIRTruncation[] = []
  let parseFailures = 0
  let unresolvedPathRefs = 0
  let incompleteBodies = 0
  const serverMountGaps = new Set<ServerMountGap>()
  for (const spec of storage.listProjectSpecsFull(run.projectId)) {
    if (spec.kind !== 'openapi') continue
    const doc = parseJsonOrYaml(spec.content)
    const scope = isOpenApiDocument(doc)
      ? declaredReferenceScope(spec.origin, { targets: origins, inScope: o => origins.includes(o) })
      : null
    if (scope === null) {
      parseFailures += 1
      continue
    }
    const ir = extractDeclaredRouteIR({
      source: {
        kind: 'files',
        files: [{ path: `${PROJECT_SPEC_SOURCE_DIR}${spec.id}.json`, content: spec.content }],
      },
      signal: null,
    })
    truncated.push(...ir.truncated)
    parseFailures += ir.diagnostics.parseFailures
    unresolvedPathRefs += ir.diagnostics.unresolvedPathRefs
    incompleteBodies += ir.diagnostics.incompleteBodies
    for (const gap of ir.diagnostics.serverMountGaps) serverMountGaps.add(gap)
    for (const r of ir.records) {
      for (const route of placeDeclaredRoute(r, scope.targets, scope.inScope).routes)
        rows.push(openapiRouteRow(r, route, primary))
    }
  }
  const partial =
    truncated.length > 0 ||
    parseFailures > 0 ||
    unresolvedPathRefs > 0 ||
    incompleteBodies > 0 ||
    serverMountGaps.size > 0
  if (partial)
    storage.event(
      run.id,
      'surface.project_spec_routes',
      'Project spec route seeding was partial.',
      {
        truncated,
        parseFailures,
        unresolvedPathRefs,
        incompleteBodies,
        serverMountGaps: [...serverMountGaps],
      },
    )
  return rows
}
