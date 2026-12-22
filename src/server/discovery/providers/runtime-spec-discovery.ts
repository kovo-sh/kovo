/**
 * Runtime declared-spec discovery (post-approval active discovery, Tier >= 1). Runs AFTER passive Phase-0 completes
 * (Phase-0 sends only one root liveness probe per origin) on every live origin whose static surface is empty (black-box
 * target, or a stack that builds its OpenAPI / Swagger document at runtime instead of shipping it in the repo). The gate
 * is per origin: static rows attached to another origin (a foreign IdP reference, a sibling target) never suppress it.
 * Fetch the conventional spec locations on each such origin, at the root and under every observed live mount prefix
 * (`buildMountedSpecProbePlan`), through the broker, follow Swagger-UI / API-doc landing pages one hop to the
 * same-origin spec they name (`extractSwaggerSpecLinks`), and feed each body through the ONE declared-spec
 * codec (`extractDeclaredRouteIR` via `extractRuntimeSpecRoutesDelta`). Non-spec bodies (HTML shells, 404s, arbitrary
 * JSON) fail the structural document test and inject zero rows. The raw `static_coverage` fact (`none` when neither a
 * static nor a runtime declared surface exists) is emitted as `discovery.static_coverage` telemetry: advisory only.
 *
 * Limits are the registered ones: the shared pre-pass request ledger (continued from Phase-0's spend under the same
 * `resolvePrepassRequestCeiling`), the Phase-0 wire deadline, and the declared-spec per-document ceiling clamped by the
 * broker's hard body window (a clipped document is dropped whole and reported).
 */
import { BrokerCircuitOpen, BrokerDenied } from '../../boundary/transport/broker.ts'
import { hardMaxBodyBytes } from '../../boundary/transport/broker-types.ts'
import { readCompleteBrokerBody } from '../../boundary/transport/broker-captured-body.ts'
import {
  EXPLICIT_DENYLIST_PATH_RULE,
  type AdmissionReasonCode,
} from '../../boundary/transport/request-admission-types.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../core/budgets/run-safety-budgets-repo-topology.ts'
import {
  expandMountPrefixAncestors,
  inferObservedLiveMountPrefixes,
} from '../../core/url/mount-prefix.ts'
import { resolvePrepassRequestCeiling } from '../../run-safety-budgets.ts'
import { extractRuntimeSpecRoutesDelta } from './code-routes.ts'
import { persistRuntimeSpecSurface } from './index.ts'
import { mapOriginsWithConcurrency } from './phase0-concurrency.ts'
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
 * routes). The first location per origin whose body is a structural spec document wins.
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

/**
 * Conventional Swagger-UI / API-doc landing locations (framework-default discovery resources, not app routes). Their
 * bodies name the served spec (`url`, `urls[].url`, `configUrl`, `spec-url`), followed up to
 * `MAX_SPEC_DISCOVERY_HOP_DEPTH` hops.
 */
const RUNTIME_SPEC_DISCOVERY_CONFIG_PATHS: readonly string[] = [
  '/v3/api-docs/swagger-config',
  '/api-docs/swagger-config',
  '/swagger-config',
  '/swagger-ui/swagger-initializer.js',
  '/swagger-ui/index.html',
  '/swagger-ui.html',
  '/swagger-ui/',
  '/docs',
]

/** Self-named spec documents under a mount prefix (`/app-ctx/app-ctx.json`): URL-segment arithmetic, no app names. */
const SELF_NAMED_SPEC_EXTS: readonly string[] = ['.json', '.yaml']

/** The per-origin probe plan: spec documents first, then discovery-config locations whose links are followed. */
export interface MountedSpecProbePlan {
  readonly directPaths: readonly string[]
  readonly discoveryConfigPaths: readonly string[]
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
 * last segment of `P`), and each discovery-config location under `P`. Deduplicated in plan order.
 */
export function buildMountedSpecProbePlan(prefixes: readonly string[]): MountedSpecProbePlan {
  const direct = new Set<string>()
  const config = new Set<string>()
  for (const prefix of [...expandMountPrefixAncestors(prefixes), '']) {
    for (const path of RUNTIME_DECLARED_SPEC_PATHS) {
      const mounted = mountedPath(prefix, path)
      if (mounted !== null) direct.add(mounted)
    }
    if (prefix !== '') {
      const leaf = prefix.slice(prefix.lastIndexOf('/') + 1)
      for (const ext of SELF_NAMED_SPEC_EXTS) direct.add(`${prefix}/${leaf}${ext}`)
    }
    for (const path of RUNTIME_SPEC_DISCOVERY_CONFIG_PATHS) {
      const mounted = mountedPath(prefix, path)
      if (mounted !== null) config.add(mounted)
    }
  }
  return { directPaths: [...direct], discoveryConfigPaths: [...config] }
}

/**
 * True when `pathTemplate` is exactly one of the conventional root spec locations (`RUNTIME_DECLARED_SPEC_PATH_TABLE`).
 * Exact match only: a suffix or self-named test over arbitrary literal prefixes would also drop never-probed
 * application routes (`/api/docs`, `/reports/reports.json`). Mounted and discovery-config probe exchanges that reach
 * the wire templates stay ordinary GETs; the floor's anonymous soft-404 body differential rejects them before the kernel.
 */
export function isRuntimeDeclaredSpecProbePath(pathTemplate: string): boolean {
  return Object.hasOwn(RUNTIME_DECLARED_SPEC_PATH_TABLE, pathTemplate)
}

/** Swagger-UI / API-doc keys whose string value names a spec or config document (JSON keys, JS props, HTML attrs). */
const SPEC_LINK_KEYS: readonly string[] = ['configUrl', 'url', 'spec-url', 'data-url']

/** ASCII letter / digit / `_` / `$` / `-`: a key preceded by one is part of a longer identifier. */
function isIdentifierChar(ch: string | undefined): boolean {
  if (ch === undefined) return false
  const c = ch.charCodeAt(0)
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    ch === '_' ||
    ch === '$' ||
    ch === '-'
  )
}

const isBlank = (ch: string | undefined): boolean =>
  ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r'

/** Every quoted string value assigned to `key` (`key: "v"`, `"key": "v"`, `key='v'`) in `body`, in order. */
function quotedValuesOf(body: string, key: string): string[] {
  const out: string[] = []
  for (let at = body.indexOf(key); at !== -1; at = body.indexOf(key, at + key.length)) {
    if (isIdentifierChar(body[at - 1])) continue
    let i = at + key.length
    if (isIdentifierChar(body[i])) continue
    if (body[i] === '"' || body[i] === "'") i += 1
    while (isBlank(body[i])) i += 1
    if (body[i] !== ':' && body[i] !== '=') continue
    i += 1
    while (isBlank(body[i])) i += 1
    const quote = body[i]
    if (quote !== '"' && quote !== "'" && quote !== '`') continue
    const end = body.indexOf(quote, i + 1)
    if (end === -1) continue
    out.push(body.slice(i + 1, end))
  }
  return out
}

/** `url`, `configUrl` and each `urls[].url` string of a parsed swagger-config JSON object. */
function swaggerConfigJsonLinks(body: string): string[] | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return null // not JSON: the caller falls back to the JS / HTML scan
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null
  const cfg = parsed as Record<string, unknown>
  const urls = Array.isArray(cfg['urls']) ? cfg['urls'] : []
  return [
    cfg['url'],
    cfg['configUrl'],
    ...urls.map(u => (typeof u === 'object' && u ? (u as Record<string, unknown>)['url'] : null)),
  ].filter((v): v is string => typeof v === 'string')
}

/**
 * Same-origin spec / config links a discovery-config body names, as `pathname + search` in first-seen order: a
 * swagger-config JSON object's `url` / `urls[].url` / `configUrl`, else JS / HTML `configUrl:` / `url:` /
 * `spec-url=` / `data-url=` string values. Each resolves against `origin + probePath`; a cross-origin value (an
 * external default like a public demo spec) or a non-HTTP scheme is dropped. Character-level scan, no regex.
 */
export function extractSwaggerSpecLinks(body: string, origin: string, probePath: string): string[] {
  const raw =
    swaggerConfigJsonLinks(body) ?? SPEC_LINK_KEYS.flatMap(key => quotedValuesOf(body, key))
  const base = new URL(probePath, origin)
  const out = new Set<string>()
  for (const value of raw) {
    if (value.trim() === '') continue
    if (!URL.canParse(value.trim(), base)) continue // an unparseable value names no location
    const resolved = new URL(value.trim(), base)
    if (resolved.origin !== origin) continue
    out.add(`${resolved.pathname}${resolved.search}`)
  }
  return [...out]
}

/** Response bytes kept per spec fetch: the declared-spec document ceiling, clamped by the broker's hard body window. */
const RUNTIME_SPEC_MAX_BODY_BYTES = Math.min(DECLARED_SPEC_MAX_FILE_BYTES, hardMaxBodyBytes)

const SPEC_PATH_EXTS: readonly string[] = ['.json', '.yaml', '.yml']

type StaticCoverage = 'static' | 'runtime_spec' | 'none'

interface RuntimeSpecHit {
  readonly origin: string
  readonly path: string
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
  /** Observed live mount prefixes of `origin` (`inferObservedLiveMountPrefixes` over the hand-off evidence). */
  readonly prefixesByOrigin: (origin: string) => readonly string[]
}

/** Route-IR source path for a fetched document: the walker admits declared specs by extension only. */
function specSourcePath(origin: string, path: string): string {
  const pathname = new URL(path, origin).pathname
  const rel = `runtime-spec/${new URL(origin).host.replace(/[^A-Za-z0-9.-]/g, '_')}${pathname}`
  return SPEC_PATH_EXTS.some(ext => rel.endsWith(ext)) ? rel : `${rel}.json`
}

type OriginOutcome =
  | { readonly kind: 'found'; readonly hit: RuntimeSpecHit; readonly transportErrors: number }
  | { readonly kind: 'absent'; readonly transportErrors: number }
  | {
      readonly kind: 'stopped'
      readonly reason: Phase0ProbeStopReason
      readonly transportErrors: number
    }

/** One spec-location fetch: a complete 2xx body, a skipped location (non-2xx / clipped / transport error), or a stop. */
export type MountedSpecFetchOutcome<Stop> =
  | { readonly kind: 'body'; readonly text: string }
  | { readonly kind: 'skip' }
  | { readonly kind: 'stop'; readonly reason: Stop }

/** The walk's end: the first projected document, no document on the plan, or the fetch adapter's stop. */
export type MountedSpecWalkOutcome<Hit, Stop> =
  | { readonly kind: 'found'; readonly hit: Hit }
  | { readonly kind: 'absent' }
  | { readonly kind: 'stopped'; readonly reason: Stop }

/**
 * Link depth followed from a discovery-config body: the Swagger-UI chain is initializer (depth 0) -> swagger-config
 * (depth 1) -> served spec (depth 2). Structural depth of that chain, not a count over items; every hop is also metered
 * by the caller's `fetch` adapter (request budget / deadline `stop`).
 */
const MAX_SPEC_DISCOVERY_HOP_DEPTH = 2

/**
 * The ONE mounted spec-probe walk (Phase-0 `probeOrigin` and the swarm's live-observed mount probe): each direct spec
 * location in plan order, then each discovery-config location (the body itself projected first) followed breadth-first
 * through every same-origin spec / config location it names (`extractSwaggerSpecLinks`), down to
 * `MAX_SPEC_DISCOVERY_HOP_DEPTH`. Every location is fetched at most once (the `probed` visited set ends link cycles).
 * The first non-null projection wins; a fetch `stop` ends the walk at once. The caller's `fetch` adapter owns egress,
 * ceilings and the complete-body check (a clipped body is a `skip`, never projected or followed).
 */
export async function walkMountedSpecPlan<Hit, Stop>(
  plan: MountedSpecProbePlan,
  origin: string,
  fetch: (path: string) => Promise<MountedSpecFetchOutcome<Stop>>,
  project: (path: string, body: string) => Hit | null,
): Promise<MountedSpecWalkOutcome<Hit, Stop>> {
  const probed = new Set<string>()
  const visit = async (path: string): Promise<MountedSpecFetchOutcome<Stop>> => {
    probed.add(path)
    return fetch(path)
  }
  for (const path of plan.directPaths) {
    const fetched = await visit(path)
    if (fetched.kind === 'stop') return { kind: 'stopped', reason: fetched.reason }
    if (fetched.kind === 'skip') continue
    const hit = project(path, fetched.text)
    if (hit !== null) return { kind: 'found', hit }
  }
  for (const configPath of plan.discoveryConfigPaths) {
    const fetched = await visit(configPath)
    if (fetched.kind === 'stop') return { kind: 'stopped', reason: fetched.reason }
    if (fetched.kind === 'skip') continue
    const self = project(configPath, fetched.text)
    if (self !== null) return { kind: 'found', hit: self }
    let frontier: { readonly path: string; readonly text: string }[] = [
      { path: configPath, text: fetched.text },
    ]
    for (let depth = 1; depth <= MAX_SPEC_DISCOVERY_HOP_DEPTH && frontier.length > 0; depth += 1) {
      const next: { readonly path: string; readonly text: string }[] = []
      for (const parent of frontier) {
        for (const link of extractSwaggerSpecLinks(parent.text, origin, parent.path)) {
          if (probed.has(link)) continue
          const hop = await visit(link)
          if (hop.kind === 'stop') return { kind: 'stopped', reason: hop.reason }
          if (hop.kind === 'skip') continue
          const found = project(link, hop.text)
          if (found !== null) return { kind: 'found', hit: found }
          next.push({ path: link, text: hop.text })
        }
      }
      frontier = next
    }
  }
  return { kind: 'absent' }
}

/**
 * A denial refuses only one path iff admission matched the path-prefix denylist rule. `explicit_denylist` alone is
 * ambiguous (an origin-wide denylist entry shares the reason code), so anything else fails closed and ends the walk.
 */
const EXPLICIT_DENYLIST: AdmissionReasonCode = 'explicit_denylist'
const isPathLevelDenial = (err: BrokerDenied): boolean =>
  err.reasonCode === EXPLICIT_DENYLIST && err.matchedRule === EXPLICIT_DENYLIST_PATH_RULE

async function probeOrigin(
  input: RuntimeSpecProjectionInput,
  origin: string,
): Promise<OriginOutcome> {
  const { params, ledger } = input
  let transportErrors = 0
  const fetchLocation = async (
    path: string,
  ): Promise<MountedSpecFetchOutcome<Phase0ProbeStopReason>> => {
    if (params.signal.aborted) return { kind: 'stop', reason: 'aborted' }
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
    try {
      const ex = await params.broker.executeHttp(
        {
          origin,
          method: 'GET',
          pathAndQuery: path,
          followRedirects: true,
          hopCustody: 'shared_explore',
          disableAutoReauth: true,
          runId: params.runId,
          assignmentId: params.assignmentId,
          timeoutMs: input.timeoutMs,
          maxBodyBytes: RUNTIME_SPEC_MAX_BODY_BYTES,
        },
        params.grant,
        params.signal,
      )
      params.onExchange(ex)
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
      return { kind: 'body', text: captured.text }
    } catch (err) {
      if (params.signal.aborted) return { kind: 'stop', reason: 'aborted' }
      if (err instanceof BrokerCircuitOpen) return { kind: 'stop', reason: 'circuit_open' }
      // A path-prefix operator denylist refuses only this location: skip it and keep walking the origin. Every other
      // denial (origin denylist, scope, tier, kill switch, egress) is origin-wide or unscoped and ends the walk.
      if (err instanceof BrokerDenied) {
        return isPathLevelDenial(err) ? { kind: 'skip' } : { kind: 'stop', reason: 'broker_denied' }
      }
      transportErrors += 1
      return { kind: 'skip' }
    }
  }
  const projectSpec = (path: string, body: string): RuntimeSpecHit | null => {
    const delta = extractRuntimeSpecRoutesDelta(
      origin,
      { path: specSourcePath(origin, path), content: body },
      params.signal,
    )
    if (delta.endpoints.length === 0) return null
    const { storage, runId, grant, scopeRevision } = params
    const persisted = persistRuntimeSpecSurface({ storage, runId, grant, scopeRevision }, delta)
    return { origin, path, ...persisted, truncations: delta.truncations }
  }
  const plan = buildMountedSpecProbePlan(input.prefixesByOrigin(origin))
  const walked = await walkMountedSpecPlan(plan, origin, fetchLocation, projectSpec)
  switch (walked.kind) {
    case 'found':
      return { kind: 'found', hit: walked.hit, transportErrors }
    case 'absent':
      return { kind: 'absent', transportErrors }
    case 'stopped':
      return { kind: 'stopped', reason: walked.reason, transportErrors }
    default:
      return assertNever(walked)
  }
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
      inferObservedLiveMountPrefixes(handoff.observedPathsByOrigin[origin] ?? []),
  }
  const staticRowsOn = (origin: string): number => handoff.staticRowsByOrigin[origin] ?? 0
  const origins = params.tier > 0 ? handoff.liveOrigins.filter(o => staticRowsOn(o) === 0) : []
  const outcomes = await mapOriginsWithConcurrency(origins, origin => probeOrigin(input, origin), {
    shouldStop: () => params.signal.aborted,
  })
  const specs: RuntimeSpecHit[] = []
  const stops: RuntimeSpecOriginStop[] = []
  let transportErrors = 0
  outcomes.forEach((outcome, i) => {
    transportErrors += outcome?.transportErrors ?? 0
    if (outcome?.kind === 'found') specs.push(outcome.hit)
    else if (outcome?.kind === 'stopped')
      stops.push({ origin: origins[i]!, reason: outcome.reason })
  })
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
    'discovery.static_coverage',
    `Active discovery static coverage: ${staticCoverage}.`,
    summary,
  )
}
