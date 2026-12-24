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
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { isOpenApiDocument } from '../../core/http/openapi-document.ts'
import { HOST_PROBE_CALLER } from '../../core/ports/kovo-scan-runtime-http.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { resolveOpenApiServerMount } from '../../discovery/graph/world-graph-openapi.ts'
import { parseJsonOrYaml } from '../../discovery/providers/phase0/surface-parsers.ts'
import { extractDeclaredRouteIR } from '../../discovery/route-ir/declared-spec-routes.ts'
import { declaredReferenceOrigins } from '../../discovery/providers/phase0/declared-surface.ts'
import type { RouteIRTruncation } from '../../discovery/route-ir/types.ts'
import {
  buildMountedSpecProbePlan,
  walkMountedSpecPlan,
  type MountedSpecFetchOutcome,
} from '../../discovery/providers/runtime-spec-discovery.ts'
import { readCompleteBrokerBody } from '../../boundary/transport/broker-captured-body.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { readBrokerRefusalCode, type SeamBrokerRefusalCode } from './broker-refusal.ts'
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { ANONYMOUS_PERSONA } from '../../core/ports/kernel-host-ports.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'
import type { ProjectSpec } from '../../storage/store-session-types.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { statusBucketOf } from './kovo-run-render.ts'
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
  /** Mounted spec / link-followed paths `probeObservedMountSpecs` sent that drew a response (never resent). */
  readonly mountProbed: Set<string>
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
    out.push(
      ...admitServedSpec(
        s,
        ex.bodyDigest,
        servedSpecRoutesOf(body, ex.archive.artifact, s.target, s.wireOrigins),
      ),
    )
  }
  return out
}

/** Tally one parsed body's codec telemetry; a structural spec's digest joins `digests` and its rows are returned. */
function admitServedSpec(
  s: ServedSpecScan,
  digest: string,
  spec: ServedSpecRoutes,
): ServedSpecRoutes['rows'][number][] {
  for (const t of spec.truncated)
    s.counter(`route_ledger.served_spec_truncated.${t.budget}`, t.dropped)
  if (spec.parseFailures > 0)
    s.counter('route_ledger.served_spec_parse_failures', spec.parseFailures)
  if (spec.rows.length === 0) return []
  s.digests.add(digest)
  s.counter('route_ledger.served_spec_documents')
  if (spec.rebound) s.counter('route_ledger.served_spec_server_origin_rebound')
  return [...spec.rows]
}

/** The run broker egress `probeObservedMountSpecs` sends its GETs through (one persona, the run's stop signal). */
export interface MountSpecProbePort {
  readonly send: KovoScanRuntime['broker']['send']
  readonly persona: string
  readonly signal: AbortSignal
  /** The run's attested persona auth pathnames (`auth_path` mount evidence). */
  readonly authPaths: readonly string[]
}

/** The run's mount-spec probe egress: the broker as the roster's first persona (anonymous without a roster). */
export function mountSpecProbePortOf(
  rt: Pick<MinimalSwarmRuntime, 'broker' | 'personas' | 'authPaths'>,
  signal: AbortSignal,
): MountSpecProbePort {
  return {
    send: (persona, req) => rt.broker.send(persona, { ...req, caller: HOST_PROBE_CALLER }),
    persona: rt.personas?.[0]?.id ?? ANONYMOUS_PERSONA,
    signal,
    authPaths: rt.authPaths ?? [],
  }
}

/** Why a mount-spec probe walk stopped: the run's stop signal, or a structural broker refusal (circuit open, denied). */
type MountSpecProbeStop = 'aborted' | SeamBrokerRefusalCode

/**
 * How a mount-spec probe walk ended: `found` (a spec was admitted), `absent` (every location drew a response and none
 * held a new spec), or `unsettled` (a stop or a transport error left locations unanswered: retry them next round).
 */
export type MountSpecProbeOutcome =
  | { readonly kind: 'found'; readonly rows: ServedSpecRoutes['rows'][number][] }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unsettled'; readonly reason: MountSpecProbeStop | 'send_failed' }

/**
 * Live-observed mount-prefix spec probing: once live traffic reveals mount prefixes Phase-0 never saw, GET the
 * conventional spec locations under each (`buildMountedSpecProbePlan`, root locations dropped: Phase-0 owns them)
 * through the run broker, walked by the ONE mounted spec-probe loop Phase-0 uses (`walkMountedSpecPlan`: direct
 * locations, each body's same-origin RFC 8288 `Link: rel="service-desc"` targets followed). The first body the ONE
 * declared-spec codec admits wins (`servedSpecRoutesOf`). A path that drew a response is never resent (`mountProbed`). A non-`2xx` or a broker-cut
 * body (the reserved cut mark, or fewer bytes than its `content-length`: never parsed) is skipped and counted. A
 * transport error is skipped and counted but leaves its path unsent, and a structural broker refusal or the run's stop
 * signal ends the walk (`mount_spec_probe_stopped.<reason>`): either settles the walk `unsettled`, so the caller keeps
 * its prefixes open and the next round retries exactly the paths that never drew a response.
 */
export async function probeObservedMountSpecs(
  port: MountSpecProbePort,
  prefixes: readonly string[],
  s: ServedSpecScan,
): Promise<MountSpecProbeOutcome> {
  const full = buildMountedSpecProbePlan(prefixes)
  const mounted = (path: string): boolean => prefixes.some(p => path.startsWith(`${p}/`))
  const plan = {
    directPaths: full.directPaths.filter(mounted),
    linksetPaths: full.linksetPaths.filter(mounted),
  }
  const origin = new URL(s.target).origin
  let sendFailed = false
  const fetchBody = async (path: string): Promise<MountedSpecFetchOutcome<MountSpecProbeStop>> => {
    if (port.signal.aborted) return { kind: 'stop', reason: 'aborted' }
    if (s.mountProbed.has(path)) return { kind: 'skip' }
    s.mountProbed.add(path)
    s.counter('route_ledger.mount_spec_probe_sends')
    let res: Awaited<ReturnType<MountSpecProbePort['send']>>
    try {
      res = await port.send(port.persona, {
        method: 'GET',
        url: new URL(path, origin).href,
        followRedirects: true,
        round: { kind: 'no_round', reason: 'mount_spec_probe' },
      })
    } catch (err) {
      s.mountProbed.delete(path) // no response drawn: the path stays open for the next round
      if (port.signal.aborted) return { kind: 'stop', reason: 'aborted' }
      const refusal = readBrokerRefusalCode(err)
      if (refusal !== null) return { kind: 'stop', reason: refusal }
      s.counter('route_ledger.mount_spec_probe_send_failed') // transport error: counted, skipped, retried
      sendFailed = true
      return { kind: 'skip' }
    }
    if (statusBucketOf(res.status) !== '2xx') return { kind: 'skip' }
    const declared = Number(res.headers['content-length'])
    const captured = readCompleteBrokerBody({
      body: res.body,
      bodyTruncated:
        carriesBrokerCutMark(res.headers) ||
        (Number.isFinite(declared) && Buffer.byteLength(res.body) < declared),
    })
    if (captured.kind === 'truncated') {
      s.counter('route_ledger.mount_spec_probe_body_truncated')
      return { kind: 'skip' }
    }
    return { kind: 'body', text: captured.text, linkHeader: headerCI(res.headers, 'link') }
  }
  const project = (path: string, body: string): ServedSpecRoutes['rows'][number][] | null => {
    const digest = createHash('sha256').update(body).digest('hex')
    if (s.digests.has(digest)) return null
    const href = new URL(path, origin).href
    const rows = admitServedSpec(s, digest, servedSpecRoutesOf(body, href, s.target, s.wireOrigins))
    return rows.length > 0 ? rows : null
  }
  const walked = await walkMountedSpecPlan(plan, origin, fetchBody, project)
  switch (walked.kind) {
    case 'found':
      return { kind: 'found', rows: walked.hit }
    case 'absent':
      return sendFailed ? { kind: 'unsettled', reason: 'send_failed' } : { kind: 'absent' }
    case 'stopped':
      s.counter(`route_ledger.mount_spec_probe_stopped.${walked.reason}`)
      return { kind: 'unsettled', reason: walked.reason }
    default:
      return assertNever(walked)
  }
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
 * persists it on (`declaredReferenceOrigins`); a row on another origin than `origins[0]` keeps that origin on its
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
  for (const spec of storage.listProjectSpecsFull(run.projectId)) {
    if (spec.kind !== 'openapi') continue
    const doc = parseJsonOrYaml(spec.content)
    const targets = isOpenApiDocument(doc)
      ? declaredReferenceOrigins(spec.origin, doc, origins)
      : null
    if (targets === null) {
      parseFailures += 1
      continue
    }
    const ir = extractDeclaredRouteIR({
      source: {
        kind: 'files',
        files: [{ path: `project-spec/${spec.id}.json`, content: spec.content }],
      },
      signal: null,
    })
    truncated.push(...ir.truncated)
    parseFailures += ir.diagnostics.parseFailures
    for (const origin of targets) {
      const where = origin.toLowerCase() === primary.toLowerCase() ? '' : origin.toLowerCase()
      for (const r of ir.records) {
        const row = openapiRouteRow(r)
        const pathTemplate = `${where}${row.pathTemplate}`
        rows.push({ ...row, opKey: `http:${row.method} ${pathTemplate}`, pathTemplate })
      }
    }
  }
  if (truncated.length > 0 || parseFailures > 0)
    storage.event(
      run.id,
      'surface.project_spec_routes',
      'Project spec route seeding was partial.',
      {
        truncated,
        parseFailures,
      },
    )
  return rows
}
