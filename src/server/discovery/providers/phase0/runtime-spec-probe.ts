/**
 * Runtime declared-spec projection (Phase-0, Tier >= 1): when the static surface is empty (black-box target, or a stack
 * that builds its OpenAPI / Swagger document at runtime instead of shipping it in the repo), fetch the conventional
 * spec locations on every live origin through the broker and feed each body through the ONE declared-spec codec
 * (`extractDeclaredRouteIR` via `extractRuntimeSpecRoutesDelta`). Non-spec bodies (HTML shells, 404s, arbitrary JSON)
 * fail the structural document test and inject zero rows. The raw `static_coverage` fact (`none` when neither a static
 * nor a runtime declared surface exists) is emitted as `phase0.static_coverage` telemetry: advisory only, no gating.
 *
 * Limits are the registered ones: the shared pre-pass request ledger, the Phase-0 wire deadline, and the declared-spec
 * per-document ceiling clamped by the broker's hard body window (a clipped document is dropped whole and reported).
 */
import { BrokerCircuitOpen, BrokerDenied } from '../../../boundary/transport/broker.ts'
import { hardMaxBodyBytes } from '../../../boundary/transport/broker-types.ts'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../../core/budgets/run-safety-budgets-repo-topology.ts'
import { extractRuntimeSpecRoutesDelta } from '../code-routes.ts'
import { persistRuntimeSpecSurface, type Phase0SurfaceFinalizeInput } from '../index.ts'
import { mapOriginsWithConcurrency } from '../phase0-concurrency.ts'
import type { SurfaceDelta } from '../../spi.ts'
import type { Phase0ProbeLedger, Phase0ProbeStopReason } from './root-probe.ts'
import type { Phase0ReconParams, Phase0TruncationRecord } from './types.ts'

/**
 * Conventional runtime locations of a served OpenAPI / Swagger document (framework-default spec endpoints, not app
 * routes). The first location per origin whose body is a structural spec document wins.
 */
const RUNTIME_DECLARED_SPEC_PATHS: readonly string[] = Object.freeze([
  '/openapi.json',
  '/openapi.yaml',
  '/swagger.json',
  '/v3/api-docs',
  '/v2/api-docs',
  '/api-docs',
  '/api-json',
  '/api/openapi.json',
  '/api/swagger.json',
  '/swagger/v1/swagger.json',
])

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
  readonly staticRows: number
  readonly originsProbed: number
  readonly requestsUsed: number
  readonly specs: readonly RuntimeSpecHit[]
  /** Spec fetches that failed at the transport (counted, never silently dropped). */
  readonly transportErrors: number
  readonly stops: readonly RuntimeSpecOriginStop[]
  readonly truncations: readonly Phase0TruncationRecord[]
}

interface RuntimeSpecProjectionInput {
  readonly params: Pick<
    Phase0ReconParams,
    'broker' | 'grant' | 'signal' | 'runId' | 'assignmentId' | 'onExchange' | 'tier' | 'storage'
  >
  /** Origins whose liveness probe classified them `live` (dead / walled / stopped origins are never probed). */
  readonly liveOrigins: readonly string[]
  /** Rows the static surface produced (project specs + repo SDL + repo declared-spec RouteGuardIR). */
  readonly staticRows: number
  readonly ledger: Phase0ProbeLedger
  readonly timeoutMs: number
  readonly surface: Pick<
    Phase0SurfaceFinalizeInput,
    'runId' | 'grant' | 'storage' | 'scopeRevision' | 'mountedRepos'
  >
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
      if (ex.bodyTruncated) {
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
      body = ex.body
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
    const persisted = persistRuntimeSpecSurface(input.surface, delta)
    return {
      kind: 'found',
      hit: { origin, path, ...persisted, truncations: delta.truncations },
      transportErrors,
    }
  }
  return { kind: 'absent', transportErrors }
}

/**
 * Project runtime-served declared specs when the static surface is empty, then emit `phase0.static_coverage`.
 * Tier 0 (zero live requests) or a non-empty static surface probes nothing.
 */
export async function projectRuntimeDeclaredSpecs(
  input: RuntimeSpecProjectionInput,
): Promise<void> {
  const { params, ledger } = input
  const probe = input.staticRows === 0 && params.tier > 0
  const origins = probe ? input.liveOrigins : []
  const requestsBefore = ledger.requestsUsed
  const truncationsBefore = ledger.truncations.length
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
  const staticCoverage: StaticCoverage =
    input.staticRows > 0 ? 'static' : specs.length > 0 ? 'runtime_spec' : 'none'
  const summary: RuntimeSpecProjectionSummary = {
    static_coverage: staticCoverage,
    staticRows: input.staticRows,
    originsProbed: origins.length,
    requestsUsed: ledger.requestsUsed - requestsBefore,
    specs,
    transportErrors,
    stops,
    truncations: ledger.truncations.slice(truncationsBefore),
  }
  params.storage.event(
    params.runId,
    'phase0.static_coverage',
    `Phase-0 static coverage: ${staticCoverage}.`,
    summary,
  )
}
