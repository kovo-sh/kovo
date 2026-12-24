/**
 * Exact-origin Chromium loopback proxy (`boundary/egress`): the egress layer's single-target browser proxy policy. It
 * admits plain HTTP and loopback / local-lab dials ONLY for `target`'s exact origin and a CONNECT tunnel ONLY to its
 * host:port; every other origin (including sibling ports and names rebinding to loopback) is refused by the gateway's
 * own SSRF / DNS-pinning checks. Used by one-shot probes that must let Chromium's real network stack (not a routed,
 * fulfilled response) carry exactly one target exchange. The cross-site variant additionally reaches the host-owned
 * virtual upstreams it is given (a cross-site canary document server), each dialed only at its registered loopback port,
 * and passively observes the target's own plaintext WebSocket upgrades (`ws-handshake-wire-observer.ts`).
 */
import type {
  CrossSiteLoopbackProxy,
  EgressLoopbackProxy,
  LoopbackForwardHop,
} from './gateway-types.ts'
import type { LoopbackProxyPolicy } from './gateway.ts'
import type { VirtualUpstreamMap } from './gateway-virtual-upstream.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isProvenReadOnlyClientMessage } from '../../protocol/ws-client-message-proof.ts'
import { defaultEgressBoundary } from './spi.ts'
import { createWsHandshakeWireObserver } from './ws-handshake-wire-observer.ts'

const dialPort = (target: URL): number =>
  Number(target.port || (target.protocol === 'https:' ? 443 : 80))

type ForwardAdmission = LoopbackProxyPolicy['admitForward']

function exactOriginPolicy(target: URL, admitForward: ForwardAdmission): LoopbackProxyPolicy {
  const origin = target.origin
  const port = dialPort(target)
  return {
    allowLocalLab: true,
    allowLoopbackOrigin: o => o === origin,
    allowLocalLabOrigin: o => o === origin,
    allowOrigin: o => o === origin || { allowed: false, reason: `proxy admits only ${origin}` },
    allowConnectPort: (p, host) => p === port && host === target.hostname,
    admitForward,
  }
}

/** The exact-origin proxy; `admitForward` is its caller's own judgement of every hop to `target`. */
export function createExactOriginLoopbackProxy(
  target: URL,
  admitForward: ForwardAdmission,
): Promise<EgressLoopbackProxy> {
  return defaultEgressBoundary.createLoopbackProxy(exactOriginPolicy(target, admitForward))
}

/**
 * Whether the session records WebSocket handshake cookies: `sealed` HMACs each value under the session's own key as it
 * is observed; `unobserved` (a session with no cookie recording) taps nothing, so every lookup is `null`.
 */
export type WsHandshakeCookieCustody =
  | { readonly kind: 'sealed'; readonly hmac: (value: string) => string }
  | { readonly kind: 'unobserved' }

/**
 * Who judges a cross-site session's hops to the target before they leave. `guarded`: `admit` rejects a hop the host
 * refuses. `read_only`: the host's own fixed read script is the only traffic, so any other method is refused.
 */
export type CrossSiteTargetCustody =
  | { readonly kind: 'guarded'; readonly admit: (hop: LoopbackForwardHop) => Promise<void> }
  | { readonly kind: 'read_only' }

/** The proxy hook of `custody`: `guarded` judges every hop, a plaintext socket's upgrade and client messages included. */
function targetAdmissionOf(custody: CrossSiteTargetCustody): ForwardAdmission {
  switch (custody.kind) {
    case 'read_only':
      return async hop => {
        // An `https:` target's tunnel carries the same fixed script's reads.
        if (hop.kind === 'request' && !isReplaySafeReadMethod(hop.method))
          throw new Error(`read-only session refused a ${hop.method} request`)
        if (hop.kind === 'ws_c2s_frame' && !isProvenReadOnlyClientMessage(hop))
          throw new Error('read-only session refused a WebSocket message')
      }
    case 'guarded':
      return custody.admit
    default:
      return assertNever(custody, 'CrossSiteTargetCustody')
  }
}

/** The exact-origin proxy plus host-owned virtual upstreams (decided before the target's own scope checks). */
export async function createCrossSiteLoopbackProxy(
  target: URL,
  virtualUpstreams: VirtualUpstreamMap,
  wsCookies: WsHandshakeCookieCustody,
  custody: CrossSiteTargetCustody,
): Promise<CrossSiteLoopbackProxy> {
  const policy = {
    ...exactOriginPolicy(target, targetAdmissionOf(custody)),
    virtualUpstreams,
  }
  if (wsCookies.kind === 'unobserved') {
    const proxy = await defaultEgressBoundary.createLoopbackProxy(policy)
    return { ...proxy, lookupWsHandshake: () => null }
  }
  const observer = createWsHandshakeWireObserver(wsCookies.hmac)
  const targetAuthority = `${target.hostname}:${dialPort(target)}`
  const proxy = await defaultEgressBoundary.createLoopbackProxy({
    ...policy,
    // Only the target's own tunnels (the gateway never offers a virtual upstream's).
    tapConnectTunnel: authority => (authority === targetAuthority ? observer.openTunnel() : null),
  })
  return { ...proxy, lookupWsHandshake: observer.lookupByKey }
}
