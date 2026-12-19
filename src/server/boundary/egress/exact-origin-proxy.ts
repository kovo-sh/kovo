/**
 * Exact-origin Chromium loopback proxy (`boundary/egress`): the egress layer's single-target browser proxy policy. It
 * admits plain HTTP and loopback / local-lab dials ONLY for `target`'s exact origin and a CONNECT tunnel ONLY to its
 * host:port; every other origin (including sibling ports and names rebinding to loopback) is refused by the gateway's
 * own SSRF / DNS-pinning checks. Used by one-shot probes that must let Chromium's real network stack (not a routed,
 * fulfilled response) carry exactly one target exchange. The cross-site variant additionally reaches the host-owned
 * virtual upstreams it is given (a cross-site canary document server), each dialed only at its registered loopback port.
 */
import type { EgressLoopbackProxy } from './gateway-types.ts'
import type { LoopbackProxyPolicy } from './gateway.ts'
import type { VirtualUpstreamMap } from './gateway-virtual-upstream.ts'
import { defaultEgressBoundary } from './spi.ts'

function exactOriginPolicy(target: URL): LoopbackProxyPolicy {
  const origin = target.origin
  const port = Number(target.port || (target.protocol === 'https:' ? 443 : 80))
  return {
    allowLocalLab: true,
    allowLoopbackOrigin: o => o === origin,
    allowLocalLabOrigin: o => o === origin,
    allowOrigin: o => o === origin || { allowed: false, reason: `proxy admits only ${origin}` },
    allowConnectPort: (p, host) => p === port && host === target.hostname,
  }
}

export function createExactOriginLoopbackProxy(target: URL): Promise<EgressLoopbackProxy> {
  return defaultEgressBoundary.createLoopbackProxy(exactOriginPolicy(target))
}

/** The exact-origin proxy plus host-owned virtual upstreams (decided before the target's own scope checks). */
export function createCrossSiteLoopbackProxy(
  target: URL,
  virtualUpstreams: VirtualUpstreamMap,
): Promise<EgressLoopbackProxy> {
  return defaultEgressBoundary.createLoopbackProxy({
    ...exactOriginPolicy(target),
    virtualUpstreams,
  })
}
