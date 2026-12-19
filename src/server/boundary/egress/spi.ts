/**
 * `EgressBoundary` SPI (Wave 1 W1-A, `boundary/egress`).
 *
 * The injectable seam over the canonical egress gateway (`./gateway.ts`). Boundary modules that
 * legitimately need target-facing transport (persona auth, browser-session auth, their adapters)
 * take an `EgressBoundary` (defaulting to `defaultEgressBoundary`) instead of reaching into the
 * `EgressGateway` namespace object, so tests and future transports inject one value rather than
 * monkey-patching module exports.
 *
 * Zero behavioral drift: every member of `defaultEgressBoundary` IS the gateway function itself
 * (DNS pinning, SSRF classification, loopback proxy, null-prototype HTTP/1 rawHeaders handling and
 * redirect re-validation all stay in `./gateway.ts`). This module adds no transport logic.
 *
 * Confinement: the WS-20 lint (`tests/boundaries.test.ts`) confines direct `EgressGateway.egress*`
 * use; `tests/arch-w1a-boundary-auth.test.ts` confines value imports of this SPI's runtime
 * exports to `src/server/boundary/{egress,auth}/**` so the seam cannot become a side door.
 */
import { createLoopbackProxy, egressFetch, egressHttp2 } from './gateway.ts'

export interface EgressBoundary {
  /** Buffered, DNS-pinned, SSRF-checked HTTP(S) fetch with manual per-hop redirect validation. */
  readonly fetch: typeof egressFetch
  /** DNS-pinned HTTP/2 request. */
  readonly http2: typeof egressHttp2
  /** Authenticated host-loopback proxy for Playwright Chromium contexts. */
  readonly createLoopbackProxy: typeof createLoopbackProxy
}

/** Build a frozen `EgressBoundary`; overrides replace individual members (hermetic tests). */
export function createEgressBoundary(overrides: Partial<EgressBoundary> = {}): EgressBoundary {
  return Object.freeze({
    fetch: overrides.fetch ?? egressFetch,
    http2: overrides.http2 ?? egressHttp2,
    createLoopbackProxy: overrides.createLoopbackProxy ?? createLoopbackProxy,
  })
}

/** Process-wide default boundary: every member is the canonical `./gateway.ts` function. */
export const defaultEgressBoundary: EgressBoundary = createEgressBoundary()
