/**
 * Exact-origin Chromium loopback proxy (`boundary/egress`): the egress layer's single-target browser proxy policy. It
 * admits plain HTTP and loopback / local-lab dials ONLY for `target`'s exact origin and a CONNECT tunnel ONLY to its
 * host:port; every other origin (including sibling ports and names rebinding to loopback) is refused by the gateway's
 * own SSRF / DNS-pinning checks. Used by one-shot probes that must let Chromium's real network stack (not a routed,
 * fulfilled response) carry exactly one target exchange.
 */
import type { EgressLoopbackProxy } from './gateway-types.ts'
import { defaultEgressBoundary } from './spi.ts'

export function createExactOriginLoopbackProxy(target: URL): Promise<EgressLoopbackProxy> {
  const origin = target.origin
  const port = Number(target.port || (target.protocol === 'https:' ? 443 : 80))
  return defaultEgressBoundary.createLoopbackProxy({
    allowLocalLab: true,
    allowLoopbackOrigin: o => o === origin,
    allowLocalLabOrigin: o => o === origin,
    allowOrigin: o => o === origin || { allowed: false, reason: `proxy admits only ${origin}` },
    allowConnectPort: (p, host) => p === port && host === target.hostname,
  })
}
