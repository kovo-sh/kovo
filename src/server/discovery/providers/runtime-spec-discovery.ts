/**
 * Runtime declared-spec discovery (post-approval active discovery, Tier >= 1). Runs AFTER passive Phase-0 completes
 * (Phase-0 sends only one root liveness probe per origin) on every live origin whose static surface is empty (black-box
 * target, or a stack that builds its OpenAPI / Swagger document at runtime instead of shipping it in the repo). The gate
 * is per origin: static rows attached to another origin (a foreign IdP reference, a sibling target) never suppress it.
 * Fetch the conventional spec locations on each such origin, at the root and under every observed live mount prefix
 * (`buildMountedSpecProbePlan`) plus the root RFC 9727 `/.well-known/api-catalog`, through the broker, follow the
 * same-origin RFC 8288 `Link: rel="service-desc"` (RFC 8631) and RFC 9264 catalog linkset targets each response names
 * (`walkMountedSpecPlan`), and feed each body through the ONE declared-spec
 * codec (`extractDeclaredRouteIR` via `extractRuntimeSpecRoutesDelta`). Non-spec bodies (HTML shells, 404s, arbitrary
 * JSON) fail the structural document test and inject zero rows. The raw `static_coverage` fact (`none` when neither a
 * static nor a runtime declared surface exists) is emitted as `discovery.static_coverage` telemetry: advisory only.
 *
 * Limits are the registered ones: the shared pre-pass request ledger (continued from Phase-0's spend under the same
 * `resolvePrepassRequestCeiling`), the Phase-0 wire deadline, and the declared-spec per-document ceiling clamped by the
 * broker's hard body window (a clipped document is dropped whole and reported).
 */
import { createHash } from 'node:crypto'
import { BrokerCircuitOpen, BrokerDenied } from '../../boundary/transport/broker.ts'
import { hardMaxBodyBytes } from '../../boundary/transport/broker-types.ts'
import { readCompleteBrokerBody } from '../../boundary/transport/broker-response-custody.ts'
import {
  EXPLICIT_DENYLIST_PATH_RULE,
  type AdmissionReasonCode,
} from '../../boundary/transport/request-admission-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { headerCI } from '../../core/http/header-read.ts'
import {
  API_CATALOG_WELL_KNOWN_PATH,
  apiCatalogTargets,
  serviceDescTargets,
  swaggerConfigLocation,
  swaggerConfigTargets,
} from '../../core/http/link-relations.ts'
import { isOpenApiDocument } from '../../core/http/openapi-document.ts'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../core/budgets/run-safety-budgets-repo-topology.ts'
import {
  expandMountPrefixAncestors,
  inferSpecProbeMountPrefixes,
} from '../../core/url/mount-prefix.ts'
import { resolvePrepassRequestCeiling } from '../../run-safety-budgets.ts'
import { extractRuntimeSpecRoutesDelta } from './code-routes.ts'
import { persistRuntimeSpecSurface } from './index.ts'
import { mapOriginsWithConcurrency } from './phase0-concurrency.ts'
import { parseJsonOrYaml } from './phase0/surface-parsers.ts'
import { resolvePhase0RequestTimeoutMs } from './phase0-timeout.ts'
import type { SurfaceDelta } from '../spi.ts'
import type { Phase0ProbeLedger, Phase0ProbeStopReason } from './phase0/root-probe.ts'
import type {
  Phase0ActiveDiscoveryHandoff,
  Phase0ReconParams,
  Phase0TruncationRecord,
} from './phase0/types.ts'

/**
 * Conventional runtime locations of a served OpenAPI / Swagger document (framework-default spec endpoints, not app
 * routes). The first location per walk (one per observed mount prefix, else the root) that yields a spec, itself or
 * through the documents it links, wins.
 */
const RUNTIME_DECLARED_SPEC_PATH_TABLE: Readonly<Record<string, true>> = {
  '/openapi.json': true,
  '/openapi.yaml': true,
  '/swagger.json': true,
  '/v3/api-docs': true,
  '/v2/api-docs': true,
  '/api-docs': true,
  '/api-json': true,
  '/api/openapi.json': true,
  '/api/swagger.json': true,
  '/swagger/v1/swagger.json': true,
}

/** Probe order is the table's insertion order (string, non-index keys keep declaration order). */
const RUNTIME_DECLARED_SPEC_PATHS: readonly string[] = Object.keys(RUNTIME_DECLARED_SPEC_PATH_TABLE)

/** Self-named spec documents under a mount prefix (`/app-ctx/app-ctx.json`): URL-segment arithmetic, no app names. */
const SELF_NAMED_SPEC_EXTS: readonly string[] = ['.json', '.yaml']

/**
 * The per-origin probe plan: spec documents first, then RFC 9727 API catalogs (root-only per RFC 8615) whose RFC 9264
 * linkset bodies name further locations. Every fetched body's RFC 8288 `Link: rel="service-desc"` targets are followed.
 */
export interface MountedSpecProbePlan {
  readonly directPaths: readonly string[]
  readonly linksetPaths: readonly string[]
}

/** `prefix + path`, or `null` when the prefix's last segment repeats the path's first (`/x/api` + `/api/...`). */
function mountedPath(prefix: string, path: string): string | null {
  if (prefix === '') return path
  const last = prefix.slice(prefix.lastIndexOf('/') + 1)
  const first = path.split('/')[1]
  return first === last ? null : `${prefix}${path}`
}

/**
 * The spec probe plan for observed mount prefixes: every ancestor of each prefix (shallowest first), then the origin
 * root. Per prefix `P`: each conventional spec location under `P`, the self-named `P/<leaf>.json|yaml` (`<leaf>` = the
 * last segment of `P`). Deduplicated in plan order. The RFC 9727 well-known API catalog is a root location only.
 */
export function buildMountedSpecProbePlan(prefixes: readonly string[]): MountedSpecProbePlan {
  const direct = new Set<string>()
  for (const prefix of [...expandMountPrefixAncestors(prefixes), '']) {
    for (const path of RUNTIME_DECLARED_SPEC_PATHS) {
      const mounted = mountedPath(prefix, path)
      if (mounted !== null) direct.add(mounted)
    }
    if (prefix !== '') {
      const leaf = prefix.slice(prefix.lastIndexOf('/') + 1)
      for (const ext of SELF_NAMED_SPEC_EXTS) direct.add(`${prefix}/${leaf}${ext}`)
    }
  }
  return { directPaths: [...direct], linksetPaths: [API_CATALOG_WELL_KNOWN_PATH] }
}

/** The plan's locations under `prefixes` themselves: no ancestor the caller did not name, the root only as `''`. */
function mountedOnlySpecProbePlan(prefixes: readonly string[]): MountedSpecProbePlan {
  const full = buildMountedSpecProbePlan(prefixes)
  const mounted = (path: string): boolean => prefixes.some(p => path.startsWith(`${p}/`))
  return {
    directPaths: full.directPaths.filter(mounted),
    linksetPaths: full.linksetPaths.filter(mounted),
  }
}

/** Response bytes kept per spec fetch: the declared-spec document ceiling, clamped by the broker's hard body window. */
const RUNTIME_SPEC_MAX_BODY_BYTES = Math.min(DECLARED_SPEC_MAX_FILE_BYTES, hardMaxBodyBytes)

const SPEC_PATH_EXTS: readonly string[] = ['.json', '.yaml', '.yml']

type StaticCoverage = 'static' | 'runtime_spec' | 'none'

/** The run event whose `specs` rows name every served document (`RuntimeSpecHit`); the live seam reads it back. */
export const STATIC_COVERAGE_EVENT = 'discovery.static_coverage'

interface RuntimeSpecHit {
  readonly origin: string
  readonly path: string
  /** The recorded exchange whose stored body is the whole served document (`phase0ServedSpecsOf` re-reads it). */
  readonly exchangeId: string
  /** SHA-256 (hex) of the body as received: the route ledger's document identity, so its root walk never re-emits it. */
  readonly bodyDigest: string
  readonly endpoints: number
  readonly params: number
  /** Route-IR extraction ceilings the document hit (e.g. `maxRecords`), forwarded verbatim. */
  readonly truncations: SurfaceDelta['truncations']
}

interface RuntimeSpecOriginStop {
  readonly origin: string
  readonly reason: Phase0ProbeStopReason
}

type RuntimeSpecProjectionSummary = {
  readonly static_coverage: StaticCoverage
  /** Static rows summed over the target origins (`staticRowsByOrigin` keeps the per-origin split). */
  readonly staticRows: number
  readonly staticRowsByOrigin: Readonly<Record<string, number>>
  readonly originsProbed: number
  /** Observed live mount prefixes each probed origin's spec plan was built under (empty: root locations only). */
  readonly mountPrefixesByOrigin: Readonly<Record<string, readonly string[]>>
  readonly requestsUsed: number
  readonly specs: readonly RuntimeSpecHit[]
  /** Spec fetches that failed at the transport (counted, never silently dropped). */
  readonly transportErrors: number
  readonly stops: readonly RuntimeSpecOriginStop[]
  readonly truncations: readonly Phase0TruncationRecord[]
}

export interface RuntimeSpecDiscoveryParams extends Pick<
  Phase0ReconParams,
  | 'storage'
  | 'runId'
  | 'scopeRevision'
  | 'tier'
  | 'budgetRequests'
  | 'broker'
  | 'grant'
  | 'signal'
  | 'assignmentId'
  | 'onExchange'
  | 'requestTimeoutMs'
> {
  /** Passive Phase-0's hand-off (`Phase0ReconResult.activeDiscovery`). */
  readonly handoff: Phase0ActiveDiscoveryHandoff
}

interface RuntimeSpecProjectionInput {
  readonly params: RuntimeSpecDiscoveryParams
  readonly ledger: Phase0ProbeLedger
  readonly timeoutMs: number
  /** Observed live mount prefixes of `origin` (`inferSpecProbeMountPrefixes` over the hand-off evidence). */
  readonly prefixesByOrigin: (origin: string) => readonly string[]
}

/**
 * Route-IR source name of a fetched document: its URL's last segment (the walker admits declared specs by extension).
 * URL directories are no repo directories, so they never reach the walker's vendored / build / noise prune.
 */
function specSourceName(url: URL): string {
  const name = url.pathname.slice(url.pathname.lastIndexOf('/') + 1)
  return SPEC_PATH_EXTS.some(ext => name.endsWith(ext)) ? name : `${name}.json`
}

/** One origin's probe: every document its fetches projected (a redirect may name another origin's), and why the last walk stopped early (`null`: it did not). */
interface OriginOutcome {
  readonly specs: readonly RuntimeSpecHit[]
  readonly stop: Phase0ProbeStopReason | null
  readonly transportErrors: number
}

/** A complete 2xx body, the URL that served it (after redirects) and its raw RFC 8288 `Link` value (`''` when absent). */
export interface FetchedSpecBody {
  readonly url: URL
  readonly text: string
  readonly linkHeader: string
}

/**
 * One spec-location fetch: a body the walked origin served, a skipped location (non-2xx / clipped / transport error /
 * answered by another origin), or a stop.
 */
export type MountedSpecFetchOutcome<Stop> =
  | ({ readonly kind: 'body' } & FetchedSpecBody)
  | { readonly kind: 'skip' }
  | { readonly kind: 'stop'; readonly reason: Stop }

/** The walk's end, with every document projected until then: the plan was read, or the fetch adapter stopped it. */
export type MountedSpecWalkOutcome<Hit, Stop> =
  | { readonly kind: 'walked'; readonly hits: readonly Hit[] }
  | { readonly kind: 'stopped'; readonly hits: readonly Hit[]; readonly reason: Stop }

/**
 * Link depth followed from a plan location: the RFC 9727 chain is API catalog (depth 0) -> API `item` (depth 1) ->
 * its `Link: rel="service-desc"` description (depth 2), as is an empty OpenAPI stub (depth 0) -> its Swagger UI
 * `swagger-config` (depth 1) -> the `urls[].url` description (depth 2). Structural depth of those chains, not a count
 * over items; every hop is also metered by the caller's `fetch` adapter (request budget / deadline `stop`).
 */
const MAX_SPEC_DISCOVERY_HOP_DEPTH = 2

/**
 * How a fetched location's body names further locations: a spec location (its `Link` service descriptions, plus the
 * Swagger UI configuration an empty OpenAPI stub defers to), an RFC 9727 API catalog (its RFC 9264 linkset), or a
 * Swagger UI configuration (its JSON `url` / `urls[].url` / `configUrl`).
 */
type LinkedBodyKind = 'spec' | 'api_catalog' | 'swagger_config'

interface WalkLocation {
  readonly path: string
  readonly kind: LinkedBodyKind
}

/** A structural OpenAPI / Swagger document declaring zero `paths`: a stub whose operations live elsewhere. */
function isEmptyOpenApiStub(text: string): boolean {
  const doc = parseJsonOrYaml(text)
  return isOpenApiDocument(doc) && Object.keys(doc['paths'] as object).length === 0
}

/** Same-origin locations a fetched body links, first-seen per path, each tagged with how its own body is read. */
function linkedPaths(fetched: FetchedSpecBody, kind: LinkedBodyKind): WalkLocation[] {
  const base = fetched.url
  const out = new Map<string, LinkedBodyKind>()
  const add = (paths: readonly string[], as: LinkedBodyKind): void => {
    for (const path of paths) if (!out.has(path)) out.set(path, as)
  }
  add(serviceDescTargets(fetched.linkHeader, base), 'spec')
  switch (kind) {
    case 'spec':
      if (isEmptyOpenApiStub(fetched.text)) add([swaggerConfigLocation(base)], 'swagger_config')
      break
    case 'api_catalog':
      add(apiCatalogTargets(fetched.text, base), 'spec')
      break
    case 'swagger_config': {
      const config = swaggerConfigTargets(fetched.text, base)
      add(config.specs, 'spec')
      add(config.configs, 'swagger_config')
      break
    }
    default:
      return assertNever(kind)
  }
  return [...out].map(([path, as]) => ({ path, kind: as }))
}

/**
 * The ONE mounted spec-probe walk: each direct spec location in plan order, then each API catalog location, every body
 * projected first and, when it is no document itself, followed breadth-first through the same-origin locations it links
 * (`Link: rel="service-desc"`, a catalog's RFC 9264 linkset, an empty OpenAPI stub's `<pathname>/swagger-config` and that
 * configuration's JSON `url` / `urls[].url` / `configUrl`), down to `MAX_SPEC_DISCOVERY_HOP_DEPTH`. Every location is
 * fetched at most once (the `probed` visited set ends link cycles). The first plan location that yields a document ends
 * the walk, after every document its links name was read; the later plan locations are only guesses. A fetch `stop` ends
 * the walk at once and keeps the documents read so far. The caller's `fetch` adapter owns egress, ceilings and the
 * complete-body check (a clipped body is a `skip`, never projected or followed).
 */
export async function walkMountedSpecPlan<Hit, Stop>(
  plan: MountedSpecProbePlan,
  fetch: (path: string) => Promise<MountedSpecFetchOutcome<Stop>>,
  project: (path: string, body: FetchedSpecBody) => Hit | null,
): Promise<MountedSpecWalkOutcome<Hit, Stop>> {
  const probed = new Set<string>()
  const hits: Hit[] = []
  const seeds: WalkLocation[] = [
    ...plan.directPaths.map(path => ({ path, kind: 'spec' as const })),
    ...plan.linksetPaths.map(path => ({ path, kind: 'api_catalog' as const })),
  ]
  for (const seed of seeds) {
    let frontier = [seed]
    for (let depth = 0; depth <= MAX_SPEC_DISCOVERY_HOP_DEPTH && frontier.length > 0; depth += 1) {
      const next: WalkLocation[] = []
      for (const { path, kind } of frontier) {
        if (probed.has(path)) continue
        probed.add(path)
        const fetched = await fetch(path)
        if (fetched.kind === 'stop') return { kind: 'stopped', hits, reason: fetched.reason }
        if (fetched.kind === 'skip') continue
        const hit = project(path, fetched)
        if (hit !== null) hits.push(hit)
        else next.push(...linkedPaths(fetched, kind))
      }
      frontier = next
    }
    if (hits.length > 0) break
  }
  return { kind: 'walked', hits }
}

/**
 * A denial refuses only one location iff the origin had already answered it (the redirect it named was refused, e.g.
 * to an out-of-scope single sign-on host) or admission matched the path-prefix denylist
 * rule. `explicit_denylist` alone is ambiguous (an origin-wide denylist entry shares the reason code), so any other
 * pre-wire denial fails closed and ends the walk. An origin-wide revocation mid-exchange ends it at the next location.
 */
const EXPLICIT_DENYLIST: AdmissionReasonCode = 'explicit_denylist'
const isPathLevelDenial = (err: BrokerDenied): boolean =>
  err.answered ||
  (err.reasonCode === EXPLICIT_DENYLIST && err.matchedRule === EXPLICIT_DENYLIST_PATH_RULE)

/**
 * Probe one origin: one walk per observed mount prefix (its ancestors included), so a document under one mount never hides
 * another mount's, then the root locations when no mount served one. A location is fetched once across the walks. A
 * location another origin answered (a followed redirect) is no document of this one: it is projected onto the origin that
 * served it, its links are left to that origin's own walk, and this origin's walk goes on.
 */
async function probeOrigin(
  input: RuntimeSpecProjectionInput,
  origin: string,
): Promise<OriginOutcome> {
  const { params, ledger } = input
  let transportErrors = 0
  /** Every location sent on this origin -> its recorded exchange (`null`: no response was recorded). */
  const sent = new Map<string, string | null>()
  const fetchLocation = async (
    path: string,
  ): Promise<MountedSpecFetchOutcome<Phase0ProbeStopReason>> => {
    if (params.signal.aborted) return { kind: 'stop', reason: 'aborted' }
    if (sent.has(path)) return { kind: 'skip' }
    if (ledger.requestsUsed >= ledger.ceiling) {
      ledger.truncations.push({
        category: 'prepass_request_ceiling',
        cap: ledger.ceiling,
        observed: ledger.requestsUsed + 1,
        dropped: 1,
        origin,
      })
      return { kind: 'stop', reason: 'request_ceiling' }
    }
    ledger.requestsUsed += 1
    sent.set(path, null)
    try {
      const ex = await params.broker.executeHttp(
        {
          origin,
          method: 'GET',
          pathAndQuery: path,
          followRedirects: true,
          hopCustody: 'shared_explore',
          egress: { plane: 'script_http', roundId: null },
          disableAutoReauth: true,
          runId: params.runId,
          assignmentId: params.assignmentId,
          timeoutMs: input.timeoutMs,
          maxBodyBytes: RUNTIME_SPEC_MAX_BODY_BYTES,
        },
        params.grant,
        params.signal,
      )
      sent.set(path, params.onExchange(ex))
      if (ex.status < 200 || ex.status >= 300) return { kind: 'skip' }
      const captured = readCompleteBrokerBody(ex)
      if (captured.kind === 'truncated') {
        ledger.truncations.push({
          category: 'runtime_spec_body_bytes',
          cap: RUNTIME_SPEC_MAX_BODY_BYTES,
          observed: ex.bodyBytes,
          dropped: Math.max(0, ex.bodyBytes - RUNTIME_SPEC_MAX_BODY_BYTES),
          origin,
        })
        return { kind: 'skip' }
      }
      if (params.signal.aborted) return { kind: 'stop', reason: 'aborted' }
      // Concatenated, not resolved: a final path starting with `//` is a path, never another host.
      const url = new URL(`${ex.finalOrigin}${ex.finalPathAndQuery ?? ex.pathAndQuery}`)
      const linkHeader = headerCI(ex.respHeaders, 'link')
      return { kind: 'body', url, text: captured.text, linkHeader }
    } catch (err) {
      if (params.signal.aborted) return { kind: 'stop', reason: 'aborted' }
      if (err instanceof BrokerCircuitOpen) return { kind: 'stop', reason: 'circuit_open' }
      // A refused redirect or a path-prefix operator denylist refuses only this location: skip it and keep walking the
      // origin. Every other denial (origin denylist, scope, tier, egress) is origin-wide or unscoped and ends the walk.
      if (err instanceof BrokerDenied) {
        return isPathLevelDenial(err) ? { kind: 'skip' } : { kind: 'stop', reason: 'broker_denied' }
      }
      transportErrors += 1
      return { kind: 'skip' }
    }
  }
  const projectSpec = (sentPath: string, { url, text }: FetchedSpecBody): RuntimeSpecHit | null => {
    const { storage, runId, grant, scopeRevision, signal } = params
    // A followed redirect may end on an origin the run may visit but not test (an auth origin): never its surface.
    if (!grant.canRead(url.origin)) return null
    const document = { path: specSourceName(url), content: text }
    const delta = extractRuntimeSpecRoutesDelta(url.origin, document, signal)
    const exchangeId = sent.get(sentPath) ?? null
    if (delta.endpoints.length === 0 || exchangeId === null) return null
    const persisted = persistRuntimeSpecSurface({ storage, runId, grant, scopeRevision }, delta)
    const bodyDigest = createHash('sha256').update(text).digest('hex')
    const path = `${url.pathname}${url.search}`
    const { truncations } = delta
    return { origin: url.origin, path, exchangeId, bodyDigest, ...persisted, truncations }
  }
  const self = new URL(origin).origin
  const redirected: RuntimeSpecHit[] = []
  const fetchOwn: typeof fetchLocation = async path => {
    const fetched = await fetchLocation(path)
    if (fetched.kind !== 'body' || fetched.url.origin === self) return fetched
    const hit = projectSpec(path, fetched)
    if (hit !== null) redirected.push(hit)
    return { kind: 'skip' }
  }
  const specs: RuntimeSpecHit[] = []
  /** Walk one plan; returns the stop that must end the origin, else `null`. */
  const walk = async (plan: MountedSpecProbePlan): Promise<Phase0ProbeStopReason | null> => {
    const walked = await walkMountedSpecPlan(plan, fetchOwn, projectSpec)
    specs.push(...walked.hits)
    return walked.kind === 'stopped' ? walked.reason : null
  }
  let stop: Phase0ProbeStopReason | null = null
  for (const prefix of input.prefixesByOrigin(origin)) {
    stop = await walk(mountedOnlySpecProbePlan(expandMountPrefixAncestors([prefix])))
    if (stop !== null) break
  }
  if (stop === null && specs.length === 0) stop = await walk(buildMountedSpecProbePlan([]))
  return { specs: [...specs, ...redirected], stop, transportErrors }
}

/**
 * Post-approval entry point: project runtime-served declared specs on every live origin with zero static rows, then
 * emit `discovery.static_coverage`. Tier 0 (zero live requests) probes nothing; an origin with static rows is skipped.
 * Coverage is `runtime_spec` when a served document was projected, `static` when any target origin has static rows,
 * else `none`.
 */
export async function runRuntimeDeclaredSpecDiscovery(
  params: RuntimeSpecDiscoveryParams,
): Promise<void> {
  const { handoff } = params
  const ledger: Phase0ProbeLedger = {
    requestsUsed: handoff.prepassRequestsUsed,
    ceiling:
      resolvePrepassRequestCeiling({ runBudgetRequests: params.budgetRequests })?.ceiling ??
      Number.POSITIVE_INFINITY,
    truncations: [],
  }
  const input: RuntimeSpecProjectionInput = {
    params,
    ledger,
    timeoutMs: resolvePhase0RequestTimeoutMs(params.requestTimeoutMs),
    prefixesByOrigin: origin =>
      inferSpecProbeMountPrefixes(handoff.observedPathsByOrigin[origin] ?? []),
  }
  const staticRowsOn = (origin: string): number => handoff.staticRowsByOrigin[origin] ?? 0
  const origins = params.tier > 0 ? handoff.liveOrigins.filter(o => staticRowsOn(o) === 0) : []
  const outcomes = await mapOriginsWithConcurrency(origins, origin => probeOrigin(input, origin), {
    shouldStop: () => params.signal.aborted,
  })
  /** One row per served document: a redirect and its target's own walk may both have read it. */
  const served = new Map<string, RuntimeSpecHit>()
  const stops: RuntimeSpecOriginStop[] = []
  let transportErrors = 0
  outcomes.forEach((outcome, i) => {
    if (!outcome) return
    transportErrors += outcome.transportErrors
    for (const hit of outcome.specs) served.set(`${hit.origin}${hit.path} ${hit.bodyDigest}`, hit)
    if (outcome.stop !== null) stops.push({ origin: origins[i]!, reason: outcome.stop })
  })
  const specs = [...served.values()]
  const staticRows = Object.values(handoff.staticRowsByOrigin).reduce((sum, n) => sum + n, 0)
  const staticCoverage: StaticCoverage =
    specs.length > 0 ? 'runtime_spec' : staticRows > 0 ? 'static' : 'none'
  const summary: RuntimeSpecProjectionSummary = {
    static_coverage: staticCoverage,
    staticRows,
    staticRowsByOrigin: handoff.staticRowsByOrigin,
    originsProbed: origins.length,
    mountPrefixesByOrigin: Object.fromEntries(origins.map(o => [o, input.prefixesByOrigin(o)])),
    requestsUsed: ledger.requestsUsed - handoff.prepassRequestsUsed,
    specs,
    transportErrors,
    stops,
    truncations: ledger.truncations,
  }
  params.storage.event(
    params.runId,
    STATIC_COVERAGE_EVENT,
    `Active discovery static coverage: ${staticCoverage}.`,
    summary,
  )
}
