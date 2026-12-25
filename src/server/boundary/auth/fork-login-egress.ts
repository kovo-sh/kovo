/**
 * Credential egress of a persona login inside ONE lab fork (`LoginUniverse` `fork`): the login keeps the canonical
 * target URL and `Host` bytes, and only the socket dials the fork's host loopback forwarder (as the broker's
 * `preserve_logical` fork remap does for the hop itself). Fail closed: any other origin, the live target's sibling
 * ports and third-party sign-in hosts included, is refused before a byte is sent, since no fork serves it.
 */
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { EgressPolicy } from '../egress/gateway.ts'
import { createEgressBoundary, type EgressBoundary } from '../egress/spi.ts'
import { forkDialContextOf, forkVirtualUpstreamsOf } from '../egress/wire-target.ts'
import { PersonaAuthError } from './persona-auth-types.ts'

const notServed = (origin: string): string =>
  `${origin} is not served by the lab fork this login runs in; no request was sent.`

/** `base` confined to the lab fork `dial` (module doc). */
export function forkLoginEgress(base: EgressBoundary, dial: RuntimeForkDial): EgressBoundary {
  const fork = forkDialContextOf(dial)
  if (fork === null)
    throw new PersonaAuthError('ORIGIN_REFUSED', 'The lab fork has no loopback forwarder to dial.')
  return createEgressBoundary({
    fetch: async (urlInput, init = {}, policy = {}) => {
      const url = new URL(urlInput)
      if (url.origin !== fork.canonical.origin)
        throw new PersonaAuthError('ORIGIN_REFUSED', notServed(url.origin))
      const physical = new URL(url.href)
      physical.protocol = 'http:'
      physical.host = `${fork.physicalHost}:${fork.physicalPort}`
      const headers = new Headers(init.headers)
      headers.set('host', url.host)
      const sent = { ...init, headers, redirect: 'manual' } as const
      return base.fetch(physical.href, sent, forwarderPolicy(policy, fork.physicalHost))
    },
    // The sign-in browser's proxy: the gateway serves the fork's canonical origin and refuses all else.
    createLoopbackProxy: policy =>
      base.createLoopbackProxy({ ...policy, virtualUpstreams: forkVirtualUpstreamsOf(fork) }),
  })
}

/** The login's own limits and audit hooks on the ONE forwarder address (its scope was judged on the canonical URL). */
function forwarderPolicy(policy: EgressPolicy, forwarderHost: string): EgressPolicy {
  const { timeoutMs, maxResponseBytes, tenantId, killSwitch, onDenied, onAllow } = policy
  return {
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
    ...(tenantId !== undefined ? { tenantId } : {}),
    ...(killSwitch !== undefined ? { killSwitch } : {}),
    ...(onDenied !== undefined ? { onDenied } : {}),
    ...(onAllow !== undefined ? { onAllow } : {}),
    pinnedAddresses: [forwarderHost],
    allowedLoopbackOnlyHosts: [forwarderHost],
    allowHttp: true,
    followRedirects: false,
  }
}
