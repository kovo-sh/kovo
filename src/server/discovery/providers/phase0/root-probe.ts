/**
 * Phase-0 origin liveness probe: one raw anonymous `GET /` per origin through the broker (scope, auth custody and wire
 * codecs stay host-owned), plus GETs on fresh nonce calibration paths only when the root is not a 2xx served by the
 * origin itself. Every exchange goes to the caller's `onExchange`; the samples feed the vendor-neutral
 * `classifyOriginReachability`. Navigation, harvesting and parameter synthesis belong to the agent, not this probe.
 */
import { randomUUID } from 'node:crypto'
import type { BrokerExchangeResult } from '../../../boundary/transport/broker.ts'
import { classifyBrokerFailure } from '../../../boundary/transport/broker-denial.ts'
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

export type Phase0ProbeStopReason = 'aborted' | 'circuit_open' | 'broker_denied' | 'request_ceiling'

/** `stopped` = the sample set was cut short: never a liveness verdict, and the root evidence already seen is kept. */
export type Phase0OriginProbeOutcome = {
  readonly requestsUsed: number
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
  let requestsUsed = 0
  const stopped = (reason: Phase0ProbeStopReason): Phase0OriginProbeOutcome => ({
    kind: 'stopped',
    reason,
    requestsUsed,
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
      if (params.signal.aborted) return stopped('aborted')
      const failure = classifyBrokerFailure(err)
      switch (failure.kind) {
        case 'circuit_open':
          return stopped('circuit_open')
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
  return {
    kind: 'probed',
    reachability: classifyOriginReachability(samples, samplePaths),
    requestsUsed,
    rootRedirectPaths,
    rootServiceDescPaths,
  }
}
