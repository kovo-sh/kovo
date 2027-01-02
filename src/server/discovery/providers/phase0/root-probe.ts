/**
 * Phase-0 origin liveness probe: one raw anonymous `GET /` per origin through the broker (scope, auth custody and wire
 * codecs stay host-owned), plus GETs on fresh nonce calibration paths only when the root is not a 2xx served by the
 * origin itself. Every exchange goes to the caller's `onExchange`; the samples feed the vendor-neutral
 * `classifyOriginReachability`. Navigation, harvesting and parameter synthesis belong to the agent, not this probe.
 */
import { randomUUID } from 'node:crypto'
import type { BrokerExchangeResult } from '../../../boundary/transport/broker.ts'
import {
  classifyBrokerFailure,
  type BrokerFailure,
} from '../../../boundary/transport/broker-denial.ts'
import { resolveRunOriginBudgetBreaker } from '../../../boundary/transport/origin-budget-breaker.ts'
import { liveHostRuntime } from '../../../core/fx/host-runtime.ts'
import { headerCI } from '../../../core/http/header-read.ts'
import { serviceDescTargets } from '../../../core/http/link-relations.ts'
import { PHASE0_ROOT_PROBE_BUDGETS } from '../../../run-safety-budgets.ts'
import { assertNever } from '../../../run-status.ts'
import {
  classifyOriginReachability,
  isSelfServedSuccess,
  type Phase0LivenessSample,
  type Phase0OriginReachability,
} from './edge-wall.ts'
import type { Phase0ReconParams, Phase0TruncationRecord } from './types.ts'

/** Run-level request accounting shared by every origin lane (operator pre-pass share of `budgetRequests`). */
export interface Phase0ProbeLedger {
  requestsUsed: number
  /** Finite pre-pass request ceiling, or `Infinity` when the operator budget is unlimited. */
  readonly ceiling: number
  readonly truncations: Phase0TruncationRecord[]
}

export type Phase0ProbeStopReason =
  | 'aborted'
  | 'circuit_open'
  | 'throttled'
  | 'broker_denied'
  | 'request_ceiling'

/** Value-free timing of one probe request; `status` is null when the exchange ended without a final response. */
interface Phase0ProbeRequest {
  readonly method: string
  readonly path: string
  readonly status: number | null
  readonly durationMs: number
}

/** `stopped` = the sample set was cut short: never a liveness verdict, and the root evidence already seen is kept. */
export type Phase0OriginProbeOutcome = {
  readonly requestsUsed: number
  /** Requests sent to the origin, in order; one the broker refused before sending is not listed. */
  readonly requests: readonly Phase0ProbeRequest[]
  /** Same-origin redirect / landing paths of the root `GET /` (empty: none, or the root was never answered). */
  readonly rootRedirectPaths: readonly string[]
  /** Same-origin RFC 8288 `Link: rel="service-desc"` targets of a self-served 2xx root `GET /` (empty: none named). */
  readonly rootServiceDescPaths: readonly string[]
} & (
  | { readonly kind: 'probed'; readonly reachability: Phase0OriginReachability }
  | { readonly kind: 'stopped'; readonly reason: Phase0ProbeStopReason }
)

type ProbeParams = Pick<
  Phase0ReconParams,
  'broker' | 'grant' | 'signal' | 'runId' | 'assignmentId' | 'onExchange'
>

/** Distinct nonce calibration paths (`/<uuid>`, `/<uuid>/<uuid>`, ...): never a route any application declares. */
function calibrationPaths(count: number): string[] {
  return Array.from(
    { length: count },
    (_, i) => `/${Array.from({ length: i + 1 }, () => randomUUID()).join('/')}`,
  )
}

/**
 * The same-origin paths a redirected exchange passed through: every intermediate hop when no hop left the origin, plus
 * the final path when the final hop is on the origin. An unredirected exchange names none.
 */
function sameOriginRedirectPaths(origin: string, ex: BrokerExchangeResult): string[] {
  const finalPath = ex.finalPathAndQuery ?? ex.pathAndQuery
  if ((ex.redirectPaths ?? []).length === 0 && finalPath === ex.pathAndQuery) return []
  const hops = ex.redirectOrigins.every(o => o === origin) ? (ex.redirectPaths ?? []) : []
  return [...new Set([...hops, ...(ex.finalOrigin === origin ? [finalPath] : [])])]
}

/** Whether the failed exchange had sent the origin a request: a later hop can be refused after the origin answered. */
function reachedOrigin(failure: BrokerFailure): boolean {
  switch (failure.kind) {
    case 'denied':
      return failure.denial.answered
    case 'circuit_open':
      return failure.circuit.wire === 'sent'
    case 'throttled':
      return failure.throttle.wire === 'sent'
    case 'other':
      return true
    default:
      return assertNever(failure, 'BrokerFailure')
  }
}

/**
 * Whether this refusal means the run gave up on `origin` itself: its first hop was not sent, because `origin` timed out
 * too often and never answered. A pause met after a hop was sent is no such proof: it may be the redirect target's, or
 * follow an answer of `origin`. A failed sample is no proof alone either: the redirect target may have been the silent one.
 */
function gaveUpSilentOrigin(
  { broker, runId }: ProbeParams,
  origin: string,
  { circuit }: Extract<BrokerFailure, { readonly kind: 'circuit_open' }>,
): boolean {
  return (
    circuit.wire === 'unsent' &&
    circuit.origin === origin &&
    resolveRunOriginBudgetBreaker(runId)?.isQuarantined(origin) === true &&
    !broker.hasOriginAnswered(origin)
  )
}

/** Probe `origin` (root first, calibration paths only when needed) and classify its liveness. */
export async function probeOriginLiveness(
  params: ProbeParams,
  origin: string,
  ledger: Phase0ProbeLedger,
  timeoutMs: number,
): Promise<Phase0OriginProbeOutcome> {
  const { samplePaths, maxBodyBytes } = PHASE0_ROOT_PROBE_BUDGETS
  const samples: Phase0LivenessSample[] = []
  const rootRedirectPaths: string[] = []
  const rootServiceDescPaths: string[] = []
  const requests: Phase0ProbeRequest[] = []
  let requestsUsed = 0
  const stopped = (reason: Phase0ProbeStopReason): Phase0OriginProbeOutcome => ({
    kind: 'stopped',
    reason,
    requestsUsed,
    requests,
    rootRedirectPaths,
    rootServiceDescPaths,
  })
  const probed = (fullSet: number): Phase0OriginProbeOutcome => ({
    kind: 'probed',
    reachability: classifyOriginReachability(samples, fullSet),
    requestsUsed,
    requests,
    rootRedirectPaths,
    rootServiceDescPaths,
  })
  for (const path of ['/', ...calibrationPaths(samplePaths - 1)]) {
    if (params.signal.aborted) return stopped('aborted')
    if (samples.length === 1 && isSelfServedSuccess(origin, samples[0]!)) break
    if (ledger.requestsUsed >= ledger.ceiling) {
      ledger.truncations.push({
        category: 'prepass_request_ceiling',
        cap: ledger.ceiling,
        observed: ledger.requestsUsed + 1,
        dropped: 1,
        origin,
      })
      return stopped('request_ceiling')
    }
    ledger.requestsUsed += 1
    requestsUsed += 1
    const sentAt = liveHostRuntime.monotonicNow()
    let status: number | null = null
    const noteRequest = (): void => {
      const durationMs = Math.max(0, liveHostRuntime.monotonicNow() - sentAt)
      requests.push({ method: 'GET', path, status, durationMs })
    }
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
          timeoutMs,
          maxBodyBytes,
        },
        params.grant,
        params.signal,
      )
      status = ex.status
      noteRequest()
      params.onExchange(ex)
      if (path === '/') rootRedirectPaths.push(...sameOriginRedirectPaths(origin, ex))
      if (ex.bodyTruncated) {
        ledger.truncations.push({
          category: 'root_probe_body_bytes',
          cap: maxBodyBytes,
          observed: ex.bodyBytes,
          dropped: Math.max(0, ex.bodyBytes - maxBodyBytes),
          origin,
        })
      }
      const sample: Phase0LivenessSample = {
        kind: 'response',
        path,
        status: ex.status,
        finalOrigin: ex.finalOrigin,
        bodySha256: ex.bodySha256,
      }
      samples.push(sample)
      if (path === '/' && isSelfServedSuccess(origin, sample)) {
        // Concatenated, not resolved: a final path starting with `//` is a path, never another host.
        const base = new URL(`${ex.finalOrigin}${ex.finalPathAndQuery ?? ex.pathAndQuery}`)
        rootServiceDescPaths.push(...serviceDescTargets(headerCI(ex.respHeaders, 'link'), base))
      }
    } catch (err) {
      const failure = classifyBrokerFailure(err)
      if (status === null && reachedOrigin(failure)) noteRequest()
      if (params.signal.aborted) return stopped('aborted')
      switch (failure.kind) {
        case 'circuit_open':
          // The run's own limit of timeouts was lower than the sample set: the samples taken are all there will be.
          if (
            samples.length > 0 &&
            samples.every(s => s.kind === 'transport_error') &&
            gaveUpSilentOrigin(params, origin, failure)
          )
            return probed(samples.length)
          return stopped('circuit_open')
        case 'throttled':
          return stopped('throttled')
        case 'denied':
          return stopped('broker_denied')
        case 'other':
          samples.push({
            kind: 'transport_error',
            path,
            errorName: err instanceof Error ? err.name : typeof err,
          })
          break
        default:
          assertNever(failure, 'BrokerFailure')
      }
    }
  }
  return probed(samplePaths)
}
