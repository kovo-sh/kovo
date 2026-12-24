/**
 * Credential egress of a persona login inside ONE lab fork (`LoginUniverse` `fork`): the login keeps the canonical
 * target URL and `Host` bytes, and only the socket dials the fork's host loopback forwarder (as the broker's
 * `preserve_logical` fork remap does for the hop itself). Fail closed: any other origin, the live target's sibling
 * ports and third-party sign-in hosts included, is refused before a byte is sent, since no fork serves it.
 */
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { EgressPolicy, LoopbackProxyPolicy } from '../egress/gateway.ts'
import { virtualUpstreamKey, type VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import { createEgressBoundary, type EgressBoundary } from '../egress/spi.ts'
import { PersonaAuthError } from './persona-auth-types.ts'

/** The one loopback address a host fork forwarder listens on. */
const FORWARDER_HOST = '127.0.0.1'

const notServed = (origin: string): string =>
  `${origin} is not served by the lab fork this login runs in; no request was sent.`

/** The forwarder's dialable origin (`http://127.0.0.1:<port>`); anything else is no fork forwarder. */
function forwarderOf(dial: RuntimeForkDial): URL {
  const url = new URL(dial.loopbackOrigin)
  if (url.protocol !== 'http:' || url.hostname !== FORWARDER_HOST || url.port === '')
    throw new PersonaAuthError('ORIGIN_REFUSED', 'The lab fork has no loopback forwarder to dial.')
  return url
}

/** `base` confined to the lab fork `dial` (module doc). */
export function forkLoginEgress(base: EgressBoundary, dial: RuntimeForkDial): EgressBoundary {
  const forwarder = forwarderOf(dial)
  const canonical = new URL(dial.canonicalOrigin)
  return createEgressBoundary({
    fetch: async (urlInput, init = {}, policy = {}) => {
      const url = new URL(urlInput)
      if (url.origin !== canonical.origin)
        throw new PersonaAuthError('ORIGIN_REFUSED', notServed(url.origin))
      const physical = new URL(url.href)
      physical.protocol = forwarder.protocol
      physical.host = forwarder.host
      const headers = new Headers(init.headers)
      headers.set('host', url.host)
      const sent = { ...init, headers, redirect: 'manual' } as const
      return base.fetch(physical.href, sent, forwarderPolicy(policy))
    },
    createLoopbackProxy: policy =>
      base.createLoopbackProxy(forkProxyPolicy(policy, canonical, forwarder)),
  })
}

/** The login's own limits and audit hooks on the ONE forwarder address (its scope was judged on the canonical URL). */
function forwarderPolicy(policy: EgressPolicy): EgressPolicy {
  const { timeoutMs, maxResponseBytes, tenantId, killSwitch, onDenied, onAllow } = policy
  return {
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
    ...(tenantId !== undefined ? { tenantId } : {}),
    ...(killSwitch !== undefined ? { killSwitch } : {}),
    ...(onDenied !== undefined ? { onDenied } : {}),
    ...(onAllow !== undefined ? { onAllow } : {}),
    pinnedAddresses: [FORWARDER_HOST],
    allowedLoopbackOnlyHosts: [FORWARDER_HOST],
    allowHttp: true,
    followRedirects: false,
  }
}

/** The sign-in browser's proxy: the canonical origin is a virtual upstream on the forwarder, all else is refused. */
function forkProxyPolicy(
  policy: LoopbackProxyPolicy,
  canonical: URL,
  forwarder: URL,
): LoopbackProxyPolicy {
  const port = Number(canonical.port || 80)
  const virtualUpstreams: VirtualUpstreamMap = new Map([
    [
      virtualUpstreamKey('http:', canonical.hostname, port),
      { host: FORWARDER_HOST, port: Number(forwarder.port), allowConnect: false },
    ],
  ])
  return {
    ...policy,
    virtualUpstreams,
    allowConnectPort: () => false,
    allowOrigin: (origin, method, url) =>
      origin === canonical.origin
        ? (policy.allowOrigin?.(origin, method, url) ?? true)
        : { allowed: false, reason: notServed(origin) },
    // Never asked for the virtual upstream, so every flow reaching it leaves the fork.
    admitForward: () =>
      Promise.reject(new PersonaAuthError('ORIGIN_REFUSED', notServed('That destination'))),
  }
}
