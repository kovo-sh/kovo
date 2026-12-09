/**
 * Declarative `DETECTORS` table (W2-B) — one `Detector` per differential probe class. The table is
 * exhaustive over `DifferentialProbeClass` (a new class fails typecheck until listed) and carries
 * each class's family, so detector ids never depend on loading the probe execution modules.
 *
 * Each detector is data (`DETECTOR_SPECS`, exhaustive over `DifferentialProbeClass`) plus three
 * pure functions:
 *   - `hypotheses(view, surface)` -> testable claims over the merged discovery surface. Name shapes
 *     and program-graph sink reachability are prior-confidence *scores*; only HTTP method, param
 *     location and a structural route requirement gate eligibility.
 *   - `plan(h)` -> a benign control-vs-variant `DifferentialProbePlan` (path parameters stay as
 *     `{{id}}` placeholders the engine concretizes from harvested ids before execution).
 *   - `triage(h, obs)` -> a `LeadEvidence` only for a `signal` verdict; leads go to verification
 *     and are never findings on their own.
 * No I/O: execution stays with the engine/broker.
 */
import type { ProgramSinkKind, RouteSinkPath } from '../graph/program-graph.ts'
import type { DifferentialProbeClass, SurfaceParamLocation } from '../../probes/context.ts'
import { defaultEnginePerProbeRequests, paramNameShape } from './deterministic-engine.ts'
import type { ParamValueShape } from './deterministic-engine.ts'
import type {
  Detector,
  DifferentialProbePlan,
  DiscoveredParamCandidate,
  EndpointObservation,
  EngineHypothesis,
  GraphView,
  LeadEvidence,
  Phase0TruncationRecord,
  ProbeObservation,
  SurfaceView,
} from '../spi.ts'

type NameShape = ParamValueShape | 'id'
type RouteRequirement = 'any' | 'object_id' | 'graphql' | 'webhook' | 'auth'
type DetectorFamily =
  | 'authz' | 'injection' | 'ssrf' | 'xxe' | 'workflow' | 'jwt' | 'cache' | 'csrf' | 'webhook' | 'xss' | 'graphql'
  | 'traversal' | 'mass_assignment' | 'open_redirect'

interface DetectorSpec {
  /** Probe family that owns the class (the detector id prefix: `<family>:<probeClass>`). */
  readonly family: DetectorFamily
  /** `param`: one hypothesis per surface parameter; `endpoint`: one per endpoint. */
  readonly target: 'param' | 'endpoint'
  /** Eligible HTTP methods (omitted = any). */
  readonly methods?: readonly string[]
  /** Eligible parameter locations (param target; omitted = any). */
  readonly locations?: readonly SurfaceParamLocation[]
  /** Structural route requirement (endpoint target; default `any`). */
  readonly route?: RouteRequirement
  /** Parameter name-shape families that raise prior confidence (scores, never gates). */
  readonly shapes?: readonly NameShape[]
  /** Program-graph sink kinds that raise prior confidence when the route reaches them. */
  readonly sinks?: readonly ProgramSinkKind[]
}

const STATE_CHANGING = ['POST', 'PUT', 'PATCH', 'DELETE'] as const
const BODY_METHODS = ['POST', 'PUT', 'PATCH'] as const

/** Exhaustive per-class applicability table (a new probe class fails typecheck until listed). */
const DETECTOR_SPECS: Readonly<Record<DifferentialProbeClass, DetectorSpec>> = {
  sqli_boolean: { family: 'injection', target: 'param', shapes: ['text', 'id', 'number'], sinks: ['db_query'] },
  sqli_time_diff: { family: 'injection', target: 'param', shapes: ['text', 'id', 'number'], sinks: ['db_query'] },
  nosqli_type: {
    family: 'injection', target: 'param', locations: ['json', 'query', 'form'], shapes: ['text', 'id'], sinks: ['db_query'],
  },
  ssti_math: { family: 'injection', target: 'param', shapes: ['text'], sinks: ['template'] },
  xss_context: { family: 'xss', target: 'param', shapes: ['text', 'url'], sinks: ['template'] },
  command_injection: { family: 'injection', target: 'param', shapes: ['text', 'path'], sinks: ['command'] },
  path_traversal_benign: { family: 'traversal', target: 'param', shapes: ['path'], sinks: ['file'] },
  ssrf_canary: { family: 'ssrf', target: 'param', shapes: ['url'], sinks: ['outbound_fetch'] },
  open_redirect_differential: {
    family: 'open_redirect', target: 'param', methods: ['GET'], locations: ['query'], shapes: ['url'], sinks: ['redirect'],
  },
  xxe_canary: { family: 'xxe', target: 'endpoint', methods: BODY_METHODS },
  authz_matrix: { family: 'authz', target: 'endpoint', route: 'object_id', sinks: ['db_query'] },
  workflow_invariant: { family: 'workflow', target: 'endpoint', methods: STATE_CHANGING, sinks: ['db_query'] },
  mass_assignment: { family: 'mass_assignment', target: 'endpoint', methods: BODY_METHODS, sinks: ['db_query'] },
  csrf_state_change: { family: 'csrf', target: 'endpoint', methods: STATE_CHANGING },
  cache_poison_deception: { family: 'cache', target: 'endpoint', methods: ['GET'] },
  auth_protocol_audit: { family: 'jwt', target: 'endpoint', route: 'auth' },
  webhook_signature_bypass: { family: 'webhook', target: 'endpoint', methods: ['POST'], route: 'webhook' },
  graphql_audit: { family: 'graphql', target: 'endpoint', route: 'graphql' },
}

const ROUTE_RE: Readonly<Record<Exclude<RouteRequirement, 'any' | 'object_id'>, RegExp>> = {
  graphql: /(?:^|\/)graphql(?:\/|$)/i,
  webhook: /(?:^|\/)(?:webhooks?|hooks?|callbacks?)(?:\/|$)/i,
  auth: /(?:^|\/)(?:oauth2?|openid|\.well-known|jwks(?:\.json)?|token|login|session|sso|auth)(?:\/|$)/i,
}

const PROBE_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
type ProbeMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/** Ceiling on hypotheses counted per detector by `countDetectorHypotheses` (overflow is reported). */
const DETECTOR_HYPOTHESES_PER_CLASS = 64
const LEAD_SUMMARY_CHARS = 240

function clamp01(x: number): number {
  return Math.min(1, Math.max(0, x))
}

function routeMatches(requirement: RouteRequirement, endpoint: EndpointObservation, surface: SurfaceView): boolean {
  if (requirement === 'any') return true
  if (requirement === 'object_id') return /\/:[^/]+/.test(endpoint.routeTemplate)
  if (requirement === 'graphql' && surface.schemas.some(s => s.kind === 'graphql' && s.origin === endpoint.origin && s.path === endpoint.path)) return true
  return ROUTE_RE[requirement].test(endpoint.routeTemplate)
}

function sinkPathsFor(view: GraphView, method: string, routeTemplate: string, cache: Map<string, readonly RouteSinkPath[]>): readonly RouteSinkPath[] {
  const key = `${method} ${routeTemplate}`
  let paths = cache.get(key)
  if (!paths) {
    paths = view.routeSinks(key)
    cache.set(key, paths)
  }
  return paths
}

function anchorOf(spec: DetectorSpec, paths: readonly RouteSinkPath[]): { code?: EngineHypothesis['code']; sinkHit: boolean } {
  const hit = paths.find(p => spec.sinks?.includes(p.sinkKind))
  const chosen = hit ?? paths[0]
  return {
    ...(chosen ? { code: { file: chosen.sinkFile, line: chosen.sinkLine, sinkKind: chosen.sinkKind } } : {}),
    sinkHit: hit !== undefined,
  }
}

function hypothesisId(probeClass: DifferentialProbeClass, origin: string, method: string, routeTemplate: string, param?: DiscoveredParamCandidate): string {
  return `${probeClass}|${origin}|${method}|${routeTemplate}${param ? `|${param.location}:${param.name}` : ''}`
}

function paramHypotheses(probeClass: DifferentialProbeClass, spec: DetectorSpec, view: GraphView, surface: SurfaceView): EngineHypothesis[] {
  const out: EngineHypothesis[] = []
  const cache = new Map<string, readonly RouteSinkPath[]>()
  for (const param of surface.params) {
    if (spec.methods && !spec.methods.includes(param.method)) continue
    if (spec.locations && !spec.locations.includes(param.location)) continue
    const shape = paramNameShape(param.name)
    const shapeHit = spec.shapes?.includes(shape) === true
    const { code, sinkHit } = anchorOf(spec, sinkPathsFor(view, param.method, param.routeTemplate, cache))
    out.push({
      id: hypothesisId(probeClass, param.origin, param.method, param.routeTemplate, param),
      probeClass,
      origin: param.origin,
      method: param.method,
      routeTemplate: param.routeTemplate,
      param,
      confidence: clamp01(clamp01(param.confidence) * (0.5 + (shapeHit ? 0.25 : 0) + (sinkHit ? 0.25 : 0))),
      rationale: `${param.location} parameter (${shape}-shaped${sinkHit ? `, reaches ${code?.sinkKind ?? 'sink'} sink` : ''}) from ${param.source}`,
      ...(code ? { code } : {}),
    })
  }
  return out
}

function endpointHypotheses(probeClass: DifferentialProbeClass, spec: DetectorSpec, view: GraphView, surface: SurfaceView): EngineHypothesis[] {
  const out: EngineHypothesis[] = []
  const cache = new Map<string, readonly RouteSinkPath[]>()
  const seen = new Set<string>()
  for (const endpoint of surface.endpoints) {
    if (endpoint.soft404) continue
    if (spec.methods && !spec.methods.includes(endpoint.method)) continue
    if (!routeMatches(spec.route ?? 'any', endpoint, surface)) continue
    const id = hypothesisId(probeClass, endpoint.origin, endpoint.method, endpoint.routeTemplate)
    if (seen.has(id)) continue
    seen.add(id)
    const { code, sinkHit } = anchorOf(spec, sinkPathsFor(view, endpoint.method, endpoint.routeTemplate, cache))
    out.push({
      id,
      probeClass,
      origin: endpoint.origin,
      method: endpoint.method,
      routeTemplate: endpoint.routeTemplate,
      confidence: sinkHit ? 0.6 : 0.4,
      rationale: `${endpoint.method} endpoint from ${endpoint.source}${sinkHit ? ` reaching a ${code?.sinkKind ?? 'sink'} sink` : ''}`,
      ...(code ? { code } : {}),
    })
  }
  return out
}

function planFor(probeClass: DifferentialProbeClass, h: EngineHypothesis): DifferentialProbePlan {
  const method = PROBE_METHODS.has(h.method) ? h.method as ProbeMethod : undefined
  return {
    hypothesisId: h.id,
    probeClass,
    request: {
      probeClass,
      origin: h.origin,
      pathAndQuery: h.routeTemplate.replace(/\/:[^/]+/g, '/{{id}}'),
      ...(method ? { method } : {}),
      ...(h.param ? { param: h.param.name, paramLocation: h.param.location } : {}),
    },
    maxRequests: defaultEnginePerProbeRequests,
  }
}

function anomalyKinds(anomalies: ReadonlyArray<Readonly<Record<string, unknown>>>): string[] {
  const kinds = new Set<string>()
  for (const anomaly of anomalies) {
    const kind = anomaly.kind ?? anomaly.type
    if (typeof kind === 'string' && /^[a-z][a-z0-9_]{0,63}$/i.test(kind)) kinds.add(kind)
  }
  return [...kinds].sort()
}

function triageFor(detectorId: string, probeClass: DifferentialProbeClass, h: EngineHypothesis, obs: ProbeObservation): LeadEvidence | null {
  if (obs.hypothesisId !== h.id || obs.result.probeClass !== probeClass || obs.result.verdict !== 'signal') return null
  return {
    hypothesisId: h.id,
    detectorId,
    probeClass,
    origin: h.origin,
    method: h.method,
    routeTemplate: h.routeTemplate,
    ...(h.param ? { param: h.param.name } : {}),
    confidence: clamp01(h.confidence + (1 - h.confidence) / 2),
    summary: obs.result.summary.slice(0, LEAD_SUMMARY_CHARS),
    anomalyKinds: anomalyKinds(obs.result.anomalies),
    exchangeIds: [...obs.result.exchangeIds],
    ...(h.code ? { code: { file: h.code.file, line: h.code.line } } : {}),
  }
}

function createProbeDetector(probeClass: DifferentialProbeClass): Detector {
  const spec = DETECTOR_SPECS[probeClass]
  const id = `${spec.family}:${probeClass}`
  return Object.freeze({
    id,
    probeClass,
    hypotheses: (view: GraphView, surface: SurfaceView) =>
      spec.target === 'param' ? paramHypotheses(probeClass, spec, view, surface) : endpointHypotheses(probeClass, spec, view, surface),
    plan: (h: EngineHypothesis) => planFor(probeClass, h),
    triage: (h: EngineHypothesis, obs: ProbeObservation) => triageFor(id, probeClass, h, obs),
  })
}

/** One detector per probe class, in stable class order. */
export const DETECTORS: readonly Detector[] = Object.freeze(
  (Object.keys(DETECTOR_SPECS) as DifferentialProbeClass[]).sort().map(createProbeDetector),
)

/** Counts-only Phase-0 detector summary: no hypothesis records are retained, ranked, or copied. */
export interface DetectorHypothesisCounts {
  /** Hypotheses kept across all detectors (each detector contributes at most `maxPerDetector`). */
  readonly total: number
  readonly byProbeClass: Readonly<Partial<Record<DifferentialProbeClass, number>>>
  readonly truncations: readonly Phase0TruncationRecord[]
}

/** Count every detector's `hypotheses` over the merged surface (bounded per detector, overflow reported). */
export function countDetectorHypotheses(
  view: GraphView,
  surface: SurfaceView,
  detectors: readonly Detector[] = DETECTORS,
  maxPerDetector = DETECTOR_HYPOTHESES_PER_CLASS,
): DetectorHypothesisCounts {
  let total = 0
  const byProbeClass: Partial<Record<DifferentialProbeClass, number>> = {}
  const truncations: Phase0TruncationRecord[] = []
  const limit = Math.max(0, Math.floor(maxPerDetector))
  for (const detector of detectors) {
    const produced = detector.hypotheses(view, surface).length
    const kept = Math.min(produced, limit)
    total += kept
    if (kept > 0) byProbeClass[detector.probeClass] = (byProbeClass[detector.probeClass] ?? 0) + kept
    if (produced > limit) {
      truncations.push({ providerId: detector.id, budget: 'maxHypothesesPerDetector', limit, dropped: produced - limit })
    }
  }
  return { total, byProbeClass, truncations }
}
