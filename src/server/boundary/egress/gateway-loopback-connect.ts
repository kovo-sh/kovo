/**
 * `EgressGateway` loopback proxy `CONNECT` path: authentication, kill switch, port and `ScopePolicy` checks,
 * `resolveAndValidateHost`, then a tunnel to ONLY the validated pinned IP (or a virtual upstream's fixed loopback port).
 */
import type { IncomingMessage } from 'node:http'
import { connect as netConnect } from 'node:net'
import type { Socket as NetSocket } from 'node:net'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import {
  relayConnectedTunnel,
  tunnelCargoOf,
  type TunnelCargoKind,
} from './connect-tunnel-cargo.ts'
import {
  isLoopbackOriginGranted,
  matchesOriginList,
  resolveAndValidateHost,
} from './gateway-address.ts'
import { parseRawHeadersNullProto } from './gateway-headers.ts'
import { announcePinnedDial, resolveEgressDialFloors } from './gateway-http1.ts'
import {
  fixedDialTarget,
  forwardAdmitted,
  type LoopbackProxyRuntime,
  type ValidatedDial,
} from './gateway-loopback-admission.ts'
import { writeConnectError } from './gateway-loopback-answers.ts'
import {
  armLoopbackFlowGuards,
  bindLoopbackFlowKillSwitch,
  killSwitchScopeLabel,
} from './gateway-loopback-flow-guards.ts'
import { routeConnect, targetSocketOf, type LoopbackRoute } from './gateway-target-dial.ts'
import { EgressDeniedError, type EgressDenyCode, type PinnedAddress } from './gateway-types.ts'
import type { EgressPolicy, LoopbackProxyPolicy } from './gateway.ts'
import { parseConnectAuthority, plaintextTwinOrigin } from './wire-target.ts'
import type { ConnectTunnelTap } from './ws-handshake-wire-observer.ts'

/** Authenticated HTTPS `CONNECT` tunnel to the validated pinned IP. */
export async function handleLoopbackConnect(
  runtime: LoopbackProxyRuntime,
  req: IncomingMessage,
  clientSocket: NetSocket,
  head: Buffer,
): Promise<void> {
  runtime.trackSocket(clientSocket)
  clientSocket.on('error', () => {
    /* handled via close cleanup */
  })

  const state = runtime.authenticate(req)
  if (!state) {
    runtime.defaultState.onDenied?.({
      url: req.url ?? '',
      origin: '',
      code: 'proxy_auth_required',
      reason: 'Loopback proxy rejected unauthenticated CONNECT request.',
    })
    writeConnectError(clientSocket, 407, 'Proxy Authentication Required', 'proxy_auth_required', {
      'Proxy-Authenticate': 'Basic realm="Kovo-Egress-Proxy"',
    })
    return
  }
  runtime.trackSocket(clientSocket, state)

  const parsed = parseConnectAuthority(req.url ?? '')
  if (!parsed) {
    writeConnectError(clientSocket, 400, 'Bad Request', 'invalid_url')
    return
  }

  const { egress: policy, scopePolicy } = runtime.host.resolveDynamicLoopbackPolicy(state)
  const allowLocalLab = Boolean(policy.allowLocalLab)

  const { secureOrigin: candidateOrigin, plaintextOrigin: httpAltOrigin } = parsed

  // Chromium tunnels `ws://` to a granted plaintext loopback origin through CONNECT: the exact `http:` origin grant
  // (scheme + host + port; never a sibling port or a DNS name) covers its own tunnel without local-lab.
  const plaintextLoopbackGranted =
    !isLoopbackOriginGranted(policy, candidateOrigin) &&
    isLoopbackOriginGranted(policy, httpAltOrigin)

  const deny = (code: EgressDenyCode, reason: string): void => {
    policy.onDenied?.({ url: candidateOrigin, origin: candidateOrigin, code, reason })
    writeConnectError(clientSocket, 403, 'Forbidden', code)
  }

  const { ks, tenantId } = runtime.host.resolveEgressKillSwitch(policy)
  if (ks.isActive(tenantId))
    return deny(
      'kill_switch_active',
      `Kill switch active for ${killSwitchScopeLabel(tenantId)} scope.`,
    )

  // Host-owned virtual upstreams: decided after auth + kill switch; the tunnel never carries `Proxy-Authorization`.
  const { host: hostHeader } = parseRawHeadersNullProto(req.rawHeaders)
  const virtual = routeConnect(state, parsed, hostHeader)
  const tunnel: ConnectTunnelContext = { runtime, state, ks, tenantId, policy, clientSocket, head }
  if (virtual.kind !== 'target') return openVirtualConnectTunnel(tunnel, virtual, parsed)

  if (state.allowConnectPort) {
    if (!state.allowConnectPort(parsed.port, parsed.hostname))
      return deny('proxy_connect_denied', `CONNECT port ${parsed.port} is not permitted.`)
  } else if (!allowLocalLab && !plaintextLoopbackGranted) {
    const defaultPorts = runtime.host.collectAllowedPortsFromPolicy(policy, scopePolicy)
    if (!defaultPorts.has(parsed.port))
      return deny(
        'proxy_connect_denied',
        `CONNECT port ${parsed.port} is not permitted outside local-lab.`,
      )
  }

  if (scopePolicy) {
    const checkScope = (o: string): boolean =>
      defaultScopeEvaluator.evaluateBrowserRequest(scopePolicy, {
        origin: o,
        method: 'GET',
        pathAndQuery: '/',
        redirectHop: true,
      }).allowed
    const httpsOk = checkScope(candidateOrigin)
    const httpAltOk = (allowLocalLab || plaintextLoopbackGranted) && checkScope(httpAltOrigin)
    if (!httpsOk && !httpAltOk)
      return deny('scope_denied', `CONNECT origin "${candidateOrigin}" is denied by ScopePolicy.`)
  }

  // In local-lab mode, Chromium may tunnel `ws://` via CONNECT to a port allowlisted as `http://`.
  // `allowedOrigins` is folded into the intersecting `allowOrigin` below, so the derived policy drops it.
  const { allowedOrigins: _intersectedOrigins, ...policySansOrigins } = policy
  const effectivePolicy: EgressPolicy =
    allowLocalLab && (policy.allowOrigin || policy.allowedOrigins)
      ? {
          ...policySansOrigins,
          // B5 rebind guard: the dropped `allowedOrigins` (and its `http:` twin) still grant local-lab DNS names.
          allowLocalLabOrigin: origin =>
            [origin, plaintextTwinOrigin(new URL(origin))].some(
              o =>
                matchesOriginList(o, policy.allowedOrigins) ||
                policy.allowLocalLabOrigin?.(o) === true,
            ),
          labTargetOrigin: origin =>
            [origin, plaintextTwinOrigin(new URL(origin))].some(
              o => policy.labTargetOrigin?.(o) === true,
            ),
          allowOrigin: (origin, method, url) => {
            const checkOne = (o: CanonicalOrigin): boolean => {
              // H10-egress: intersect allowedOrigins AND allowOrigin when both are set.
              if (
                policy.allowedOrigins !== undefined &&
                !matchesOriginList(o, policy.allowedOrigins)
              ) {
                return false
              }
              if (policy.allowOrigin) {
                const v = policy.allowOrigin(o, method, url)
                return typeof v === 'boolean' ? v : v.allowed
              }
              return true
            }
            if (checkOne(origin)) return true
            return checkOne(plaintextTwinOrigin(new URL(origin)))
          },
        }
      : policy

  let validated: { url: URL; hostname: string; addresses: PinnedAddress[] }
  try {
    validated = await resolveAndValidateHost(
      plaintextLoopbackGranted ? httpAltOrigin : candidateOrigin,
      effectivePolicy,
      'CONNECT',
    )
  } catch (err) {
    const code = err instanceof EgressDeniedError ? err.code : 'proxy_connect_denied'
    writeConnectError(clientSocket, 403, 'Forbidden', code)
    return
  }

  // Where a plaintext origin is granted, the tunnel may carry a `ws://` socket the gate must read.
  const cargo = tunnelCargoOf(policy, new URL(candidateOrigin))
  // A plaintext fork speaks no TLS: its tunnel is the gate's to read, and one with no plaintext grant is refused.
  const fork = targetSocketOf(state.targetDial)
  const plaintextFork = fork !== null && fork.scheme === 'http'
  if (plaintextFork && cargo === 'opaque')
    return deny('scope_denied', `No plaintext socket is granted at ${parsed.hostHeader}.`)
  const kind = plaintextFork ? 'plaintext_ws' : cargo
  const hop = { kind: 'tunnel', url: validated.url } as const
  if (kind === 'opaque' && !(await forwardAdmitted(state, hop, validated, clientSocket))) return
  const tap = state.tapConnectTunnel?.(parsed.hostHeader) ?? null
  const dial = fork === null ? validated : fixedDialTarget(validated.url, fork)
  openLoopbackConnectTunnel(tunnel, dial, fork?.port ?? parsed.port, {
    kind,
    authority: parsed.hostHeader,
    tap,
  })
}

/** The authenticated CONNECT flow a tunnel is spliced for (client leg, policy, kill-switch scope). */
interface ConnectTunnelContext {
  readonly runtime: LoopbackProxyRuntime
  readonly state: LoopbackProxyPolicy
  readonly ks: GlobalKillSwitch
  readonly tenantId: string | null
  readonly policy: EgressPolicy
  readonly clientSocket: NetSocket
  readonly head: Buffer
}

interface TunnelCargo {
  readonly kind: TunnelCargoKind
  readonly authority: string
  readonly tap: ConnectTunnelTap | null
}

/** Dial the validated pinned address (or a registered virtual upstream's loopback port) and splice the tunnel. */
function openLoopbackConnectTunnel(
  flow: ConnectTunnelContext,
  validated: ValidatedDial,
  port: number,
  { kind, authority, tap }: TunnelCargo,
): void {
  const { runtime, state, ks, tenantId, policy, clientSocket, head } = flow
  const pinned = validated.addresses[0]!
  announcePinnedDial(policy, validated.url, pinned)

  const flowTarget = { url: validated.url.href, origin: validated.url.origin }
  const ksBound = bindLoopbackFlowKillSwitch(ks, tenantId, policy, validated.url)
  if (!ksBound) {
    writeConnectError(clientSocket, 403, 'Forbidden', 'kill_switch_active')
    return
  }

  const { timeoutMs } = resolveEgressDialFloors(policy)
  const upstream = netConnect({
    host: pinned.address,
    port,
    family: pinned.family,
  })
  runtime.trackSocket(upstream, state)
  upstream.setTimeout(timeoutMs, () => upstream.destroy())
  armLoopbackFlowGuards({
    bound: ksBound,
    tenantId,
    policy,
    target: flowTarget,
    legs: [upstream, clientSocket],
    teardown: () => {
      upstream.destroy()
      clientSocket.destroy()
    },
  })

  let established = false
  upstream.once('connect', () => {
    established = true
    // `timeoutMs` bounds the dial. An idle open tunnel (a quiet `wss://`) lives to the tunnel lifetime ceiling.
    upstream.setTimeout(0)
    if (clientSocket.destroyed) {
      upstream.destroy()
      return
    }
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    const onRefused = (reason: string): void => {
      upstream.destroy()
      clientSocket.destroy()
      state.onDenied?.({ ...flowTarget, code: 'scope_denied', reason })
    }
    const legs = { client: clientSocket, target: upstream, head, authority, tap }
    const judged = { url: validated.url, admit: state.admitForward, onRefused }
    relayConnectedTunnel(kind, { ...legs, ...judged })
  })
  upstream.on('error', () => {
    if (!established) writeConnectError(clientSocket, 502, 'Bad Gateway', 'upstream_error')
    else clientSocket.destroy()
  })
  clientSocket.on('close', () => upstream.destroy())
  upstream.on('close', () => clientSocket.destroy())
}

/** A CONNECT decided by the virtual-upstream table: refused fail-closed, or tunnelled to its fixed loopback port. */
function openVirtualConnectTunnel(
  flow: ConnectTunnelContext,
  virtual: Exclude<LoopbackRoute, { kind: 'target' }>,
  parsed: { hostHeader: string },
): void {
  const url = new URL(`https://${parsed.hostHeader}`)
  if (virtual.kind === 'refused') {
    const reason = virtual.reason
    flow.policy.onDenied?.({
      url: url.href,
      origin: url.origin,
      code: 'proxy_connect_denied',
      reason,
    })
    const statusText = virtual.status === 421 ? 'Misdirected Request' : 'Forbidden'
    writeConnectError(flow.clientSocket, virtual.status, statusText, virtual.code)
    return
  }
  const { upstream } = virtual
  openLoopbackConnectTunnel(flow, fixedDialTarget(url, upstream), upstream.port, {
    kind: 'opaque',
    authority: parsed.hostHeader,
    tap: null,
  })
}
