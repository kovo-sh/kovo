/**
 * Vendor-neutral Phase-0 origin classification over the liveness samples (root + nonce calibration paths).
 *
 * The host-acted fact is the 2-variant `Phase0OriginReachability`: an origin is `transport_dead` ONLY when every
 * distinct sampled path failed at the transport (TCP refusal, DNS, TLS, wire timeout: no HTTP response at all). Any
 * HTTP answer, whatever its status (401 / 403 / 407 roots, 52x origin-down, foreign redirects), is `reachable` and
 * carries its raw wire samples: the host never guesses an edge wall or a dead origin from a status code; the agent
 * reasons over the raw facts.
 *
 * There is no second edge-wall / origin-down verdict: `classifyOriginReachability` is the only classifier. No vendor
 * headers, cookies, body markers, status-code tables or host names.
 */

/** One liveness sample: a broker response (wire facts only) or a transport failure (error class name only). */
export type Phase0LivenessSample =
  | {
      readonly kind: 'response'
      readonly path: string
      readonly status: number
      readonly finalOrigin: string
      readonly bodySha256: string
    }
  | { readonly kind: 'transport_error'; readonly path: string; readonly errorName: string }

type Phase0ResponseSample = Extract<Phase0LivenessSample, { readonly kind: 'response' }>
type Phase0TransportErrorSample = Extract<
  Phase0LivenessSample,
  { readonly kind: 'transport_error' }
>

const TRANSPORT_DEAD_REASON_PREFIX = 'transport_error:'

/** Minted transport-dead verdict code: `transport_error:<error class name>` of the last failed sample. */
export type Phase0TransportDeadReason = `${typeof TRANSPORT_DEAD_REASON_PREFIX}${string}`

/**
 * The ONE Phase-0 reachability fact the host acts on. `reachable` means "not proven transport-dead" and carries every
 * raw HTTP response sample (none when the sample set was cut short); `transport_dead` carries the failed samples.
 */
export type Phase0OriginReachability =
  | { readonly kind: 'reachable'; readonly samples: readonly Phase0ResponseSample[] }
  | {
      readonly kind: 'transport_dead'
      readonly reason: Phase0TransportDeadReason
      readonly samples: readonly Phase0TransportErrorSample[]
    }

/** The minted transport-dead code when `reason` is one (`transport_error:<name>`), else `null`. */
export function phase0TransportDeadReason(reason: string): Phase0TransportDeadReason | null {
  return reason.startsWith(TRANSPORT_DEAD_REASON_PREFIX) &&
    reason.length > TRANSPORT_DEAD_REASON_PREFIX.length
    ? (reason as Phase0TransportDeadReason)
    : null
}

/**
 * Classify reachability from `samples` taken on `samplePaths` DISTINCT paths. `transport_dead` needs a full sample set
 * in which no path produced an HTTP response; fewer samples never yield a dead verdict.
 */
export function classifyOriginReachability(
  samples: readonly Phase0LivenessSample[],
  samplePaths: number,
): Phase0OriginReachability {
  const responses = samples.flatMap(s => (s.kind === 'response' ? [s] : []))
  const failures = samples.flatMap(s => (s.kind === 'transport_error' ? [s] : []))
  const fullSampleSet = new Set(samples.map(s => s.path)).size >= samplePaths
  const last = failures[failures.length - 1]
  if (!fullSampleSet || responses.length > 0 || !last)
    return { kind: 'reachable', samples: responses }
  return {
    kind: 'transport_dead',
    reason: `${TRANSPORT_DEAD_REASON_PREFIX}${last.errorName}`,
    samples: failures,
  }
}

/** True when the root alone already proves a live, unwalled origin (2xx served by the origin itself). */
export function isSelfServedSuccess(origin: string, sample: Phase0LivenessSample): boolean {
  return (
    sample.kind === 'response' &&
    sample.status >= 200 &&
    sample.status < 300 &&
    sample.finalOrigin === origin
  )
}
