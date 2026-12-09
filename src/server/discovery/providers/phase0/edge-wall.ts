/**
 * Vendor-neutral origin liveness classification over the Phase-0 liveness samples (root + nonce calibration paths).
 *
 * No vendor headers, cookies, body markers or host names: an origin is a uniform edge wall only when every distinct
 * sampled path answered with the identical status AND either the identical body digest (RFC 9110 access-denial
 * status) or the identical foreign final origin. It is dead only when every sample failed at the transport or with an
 * origin-down status of the one authoritative target-load taxonomy (`classifyTargetLoadStatus`). Anything else is
 * live. The downstream quarantine (`detectQuarantinedOrigins`) still releases the fact on any live non-401 response
 * or an authenticated persona.
 */
import { classifyTargetLoadStatus } from '../../../target-load-policy.ts'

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

export type Phase0OriginLiveness =
  | { readonly kind: 'live' }
  | { readonly kind: 'dead'; readonly reason: string }
  | { readonly kind: 'edge_wall'; readonly reason: string; readonly status: number }

/** RFC 9110 access-denial statuses (401 Unauthorized, 403 Forbidden, 407 Proxy Authentication Required). */
const ACCESS_DENIAL_STATUSES: ReadonlySet<number> = new Set([401, 403, 407])

/** True when the root alone already proves a live, unwalled origin (2xx served by the origin itself). */
export function isSelfServedSuccess(origin: string, sample: Phase0LivenessSample): boolean {
  return (
    sample.kind === 'response' &&
    sample.status >= 200 &&
    sample.status < 300 &&
    sample.finalOrigin === origin
  )
}

/** Classify `origin` from `samples` taken on `samplePaths` DISTINCT paths; fewer samples never yield a fact. */
export function classifyOriginLiveness(
  origin: string,
  samples: readonly Phase0LivenessSample[],
  samplePaths: number,
): Phase0OriginLiveness {
  if (new Set(samples.map(s => s.path)).size < samplePaths) return { kind: 'live' }
  const dead = samples.every(
    s => s.kind === 'transport_error' || classifyTargetLoadStatus(s.status) === 'origin_down',
  )
  if (dead) {
    const last = samples[samples.length - 1]!
    return {
      kind: 'dead',
      reason:
        last.kind === 'transport_error'
          ? `transport_error:${last.errorName}`
          : `origin_down_http_${last.status}`,
    }
  }
  const responses = samples.flatMap(s => (s.kind === 'response' ? [s] : []))
  if (responses.length !== samples.length) return { kind: 'live' }
  const first = responses[0]!
  if (!responses.every(r => r.status === first.status)) return { kind: 'live' }
  const foreignFinal =
    first.finalOrigin !== origin && responses.every(r => r.finalOrigin === first.finalOrigin)
  if (foreignFinal) {
    return {
      kind: 'edge_wall',
      reason: `edge_wall_foreign_final_origin_http_${first.status}`,
      status: first.status,
    }
  }
  if (
    ACCESS_DENIAL_STATUSES.has(first.status) &&
    responses.every(r => r.bodySha256 === first.bodySha256)
  ) {
    return {
      kind: 'edge_wall',
      reason: `edge_wall_identical_body_http_${first.status}`,
      status: first.status,
    }
  }
  return { kind: 'live' }
}
