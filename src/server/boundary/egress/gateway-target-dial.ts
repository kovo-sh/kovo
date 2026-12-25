/**
 * The loopback proxy's `targetDial` (`boundary/egress`, pure): which requests are the target's, and which socket serves
 * them. A fork's proxy serves its canonical origin and the host's own virtual upstreams; every other destination, the
 * fork's forwarder by its own address included, is refused before any normal-path check could admit it.
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  ForkTargetDial,
  LoopbackBind,
  LoopbackTargetDial,
} from '../../core/ports/universe-dial.ts'
import {
  decideVirtualConnectUpstream,
  decideVirtualHttpUpstream,
  type VirtualUpstreamDecision,
} from './gateway-virtual-upstream.ts'
import type { LoopbackProxyOpenPolicy, LoopbackProxyPolicy } from './gateway.ts'
import type { ConnectTarget } from './wire-target.ts'

type LoopbackRouting = Pick<LoopbackProxyPolicy, 'targetDial' | 'virtualUpstreams'>

/** `target`: checked as the live target is, then dialed where `targetDial` says. The rest is the virtual table's. */
export type LoopbackRoute =
  | { readonly kind: 'target' }
  | Exclude<VirtualUpstreamDecision, { kind: 'not_virtual' }>

const TARGET: LoopbackRoute = { kind: 'target' }

function routeOf(
  { targetDial }: LoopbackRouting,
  origin: string,
  authority: string,
  decideVirtual: () => VirtualUpstreamDecision,
): LoopbackRoute {
  switch (targetDial.kind) {
    case 'canonical': {
      const virtual = decideVirtual()
      return virtual.kind === 'not_virtual' ? TARGET : virtual
    }
    case 'fork_forwarder': {
      // Before the virtual table: no entry may shadow the origin the fork serves, or name its forwarder.
      if (origin === targetDial.canonicalOrigin) return TARGET
      if (authority === new URL(targetDial.forwarderOrigin).host)
        return notServed(targetDial, authority, 'fork_physical_origin_forbidden')
      const virtual = decideVirtual()
      return virtual.kind === 'not_virtual'
        ? notServed(targetDial, authority, 'fork_off_target_origin')
        : virtual
    }
    default:
      return assertNever(targetDial, 'LoopbackTargetDial')
  }
}

const notServed = (fork: ForkTargetDial, authority: string, code: string): LoopbackRoute => ({
  kind: 'refused',
  status: 403,
  code,
  reason: `${authority} is not served by lab fork ${fork.forkId}; no request was sent.`,
})

/** The route of one absolute-form plain-HTTP request. */
export const routeHttpRequest = (
  routing: LoopbackRouting,
  url: URL,
  hostHeader: string | undefined,
): LoopbackRoute => {
  const { targetDial } = routing
  // This plane dials in cleartext: a TLS fork is reached through CONNECT alone.
  if (
    targetDial.kind === 'fork_forwarder' &&
    url.protocol === 'https:' &&
    url.origin === targetDial.canonicalOrigin
  )
    return notServed(targetDial, url.host, 'fork_tls_needs_connect')
  return routeOf(routing, url.origin, url.host, () =>
    decideVirtualHttpUpstream(routing.virtualUpstreams, url, hostHeader),
  )
}

/** The origin a `CONNECT` asks `dial` for: a plaintext fork's tunnel carries `ws:`, so it reads as `http:`. */
const connectOriginOf = (dial: LoopbackTargetDial, target: ConnectTarget): string =>
  dial.kind === 'fork_forwarder' && dial.scheme === 'https'
    ? target.secureOrigin
    : target.plaintextOrigin

/** The route of one `CONNECT`. */
export const routeConnect = (
  routing: LoopbackRouting,
  target: ConnectTarget,
  hostHeader: string | undefined,
): LoopbackRoute =>
  routeOf(routing, connectOriginOf(routing.targetDial, target), target.hostHeader, () =>
    decideVirtualConnectUpstream(routing.virtualUpstreams, target, hostHeader),
  )

interface ForkSocket {
  readonly host: LoopbackBind
  readonly port: number
  readonly scheme: ForkTargetDial['scheme']
}

/** The fixed socket of the target's hops; `null`: each hop's own validated pinned address (the live target). */
export function targetSocketOf(dial: LoopbackTargetDial): ForkSocket | null {
  switch (dial.kind) {
    case 'canonical':
      return null
    case 'fork_forwarder':
      return { host: dial.physicalHost, port: dial.physicalPort, scheme: dial.scheme }
    default:
      return assertNever(dial, 'LoopbackTargetDial')
  }
}

/** The policy a proxy is opened with, its routes spread onto it when they were handed over as one value. */
export function openedPolicyOf(policy: LoopbackProxyOpenPolicy): LoopbackProxyPolicy {
  return 'targetDial' in policy ? { ...policy } : { ...policy, ...policy.virtualUpstreams }
}

/** `policy` for one context of a proxy that dials `held`: a fork's proxy serves no context of another universe. */
export function contextPolicyOf(
  held: LoopbackTargetDial,
  policy: LoopbackProxyPolicy,
): LoopbackProxyPolicy {
  if (held.kind === 'fork_forwarder' && !isDeepStrictEqual(policy.targetDial, held))
    throw new Error(`Loopback proxy is confined to lab fork ${held.forkId}; its dial is fixed.`)
  return { ...policy }
}
