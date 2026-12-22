/**
 * Runtime declared-spec discovery (post-approval active discovery, Tier >= 1). Runs AFTER passive Phase-0 completes
 * (Phase-0 sends only one root liveness probe per origin) on every live origin whose static surface is empty (black-box
 * target, or a stack that builds its OpenAPI / Swagger document at runtime instead of shipping it in the repo). The gate
 * is per origin: static rows attached to another origin (a foreign IdP reference, a sibling target) never suppress it.
 * Fetch the conventional spec locations on each such origin through the broker and feed each body through the ONE declared-spec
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
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../core/budgets/run-safety-budgets-repo-topology.ts'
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
 * True when `pathTemplate` is one of the host's own spec-discovery probe locations. Every probe exchange is recorded
 * (and so replayed into the run's wire templates) whether or not its body was a structural spec document; a spec
 * location is a discovery resource, never an application operation, so consumers of wire templates drop it.
 */
export function isRuntimeDeclaredSpecProbePath(pathTemplate: string): boolean {
  return Object.hasOwn(RUNTIME_DECLARED_SPEC_PATH_TABLE, pathTemplate)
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
}

/** Route-IR source path for a fetched document: the walker admits declared specs by extension only. */
function specSourcePath(origin: string, path: string): string {
  const rel = `runtime-spec/${new URL(origin).host.replace(/[^A-Za-z0-9.-]/g, '_')}${path}`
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

async function probeOrigin(
  input: RuntimeSpecProjectionInput,
  origin: string,
): Promise<OriginOutcome> {
  const { params, ledger } = input
  let transportErrors = 0
  const stopped = (reason: Phase0ProbeStopReason): OriginOutcome => ({
    kind: 'stopped',
    reason,
    transportErrors,
  })
  for (const path of RUNTIME_DECLARED_SPEC_PATHS) {
    if (params.signal.aborted) return stopped('aborted')
    if (ledger.requestsUsed >= ledger.ceiling) {
      const record = {
        category: 'prepass_request_ceiling',
        cap: ledger.ceiling,
        observed: ledger.requestsUsed + 1,
        dropped: 1,
        origin,
      }
      ledger.truncations.push(record)
      return stopped('request_ceiling')
    }
    ledger.requestsUsed += 1
    let body: string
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
      if (ex.status < 200 || ex.status >= 300) continue
      const captured = readCompleteBrokerBody(ex)
      if (captured.kind === 'truncated') {
        const dropped = Math.max(0, ex.bodyBytes - RUNTIME_SPEC_MAX_BODY_BYTES)
        ledger.truncations.push({
          category: 'runtime_spec_body_bytes',
          cap: RUNTIME_SPEC_MAX_BODY_BYTES,
          observed: ex.bodyBytes,
          dropped,
          origin,
        })
        continue
      }
      body = captured.text
    } catch (err) {
      if (params.signal.aborted) return stopped('aborted')
      if (err instanceof BrokerCircuitOpen) return stopped('circuit_open')
      if (err instanceof BrokerDenied) return stopped('broker_denied')
      transportErrors += 1
      continue
    }
    if (params.signal.aborted) return stopped('aborted')
    const delta = extractRuntimeSpecRoutesDelta(
      origin,
      { path: specSourcePath(origin, path), content: body },
      params.signal,
    )
    if (delta.endpoints.length === 0) continue
    const { storage, runId, grant, scopeRevision } = params
    const persisted = persistRuntimeSpecSurface({ storage, runId, grant, scopeRevision }, delta)
    return {
      kind: 'found',
      hit: { origin, path, ...persisted, truncations: delta.truncations },
      transportErrors,
    }
  }
  return { kind: 'absent', transportErrors }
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
