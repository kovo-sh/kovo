/**
 * `EgressGateway` loopback proxy request handlers: authenticated plain-HTTP forwarding and HTTPS
 * `CONNECT` tunnelling. Every request re-resolves the live (default or per-context) policy and
 * passes the kill switch, `ScopePolicy`, and `resolveAndValidateHost` before dialing ONLY the
 * validated pinned IP.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http'
import { connect as netConnect } from 'node:net'
import type { Socket as NetSocket } from 'node:net'
import type { Duplex } from 'node:stream'
import { DEFAULT_MAX_TUNNEL_LIFETIME_MS } from '../../core/budgets/run-safety-budgets-bounds.ts'
import { CONNECTION_SPECIFIC, connectionNominated } from '../../core/http/hop-by-hop.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { RESERVED_PROTO_KEYS } from '../../core/js/proto-keys.ts'
import type { LoopbackBind } from '../../core/ports/universe-dial.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import {
  isLoopbackOriginGranted,
  matchesOriginList,
  resolveAndValidateHost,
} from './gateway-address.ts'
import {
  relayConnectedTunnel,
  tunnelCargoOf,
  type TunnelCargoKind,
} from './connect-tunnel-cargo.ts'
import {
  bindEgressKillSwitchSignal,
  connectionFailureReason,
  OWN_ANSWER_HEADER,
  parseRawHeadersNullProto,
  type OwnAnswerReason,
} from './gateway-headers.ts'
import { announcePinnedDial, requestPinnedHttp1, resolveEgressDialFloors } from './gateway-http1.ts'
import { EgressDeniedError, type EgressDenyCode } from './gateway-types.ts'
import {
  routeConnect,
  routeHttpRequest,
  targetSocketOf,
  type LoopbackRoute,
} from './gateway-target-dial.ts'
import type { EgressGatewayHost, LoopbackForwardHop, PinnedAddress } from './gateway-types.ts'
import type { EgressPolicy, LoopbackProxyPolicy } from './gateway.ts'
import { parseConnectAuthority, plaintextTwinOrigin } from './wire-target.ts'
import type { ConnectTunnelTap } from './ws-handshake-wire-observer.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'

export function writeProxyErrorResponse(
  res: ServerResponse,
  status: number,
  code: string,
  message: string,
  extraHeaders?: HeaderBag,
): void {
  if (res.headersSent) {
    res.destroy()
    return
  }
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'x-kovo-egress-denied': code,
    connection: 'close',
    ...(extraHeaders ?? {}),
  })
  res.end(message)
}

export function writeConnectError(
  socket: Duplex,
  status: number,
  statusText: string,
  code: string,
  extraHeaders?: HeaderBag,
): void {
  if (socket.destroyed || !socket.writable) return
  try {
    const extra = Object.entries(extraHeaders ?? {})
      .map(([k, v]) => `${k}: ${v}\r\n`)
      .join('')
    socket.end(
      `HTTP/1.1 ${status} ${statusText}\r\n` +
        `X-Kovo-Egress-Denied: ${code}\r\n` +
        extra +
        'Connection: close\r\n\r\n',
    )
  } catch {
    socket.destroy()
  }
}

/** The proxy's own `502` for a request it let out that got no whole answer, marked as its own with the reason. */
function writeOwnAnswer(res: ServerResponse, why: OwnAnswerReason, message: string): void {
  writeProxyErrorResponse(res, 502, 'upstream_error', message, { [OWN_ANSWER_HEADER]: why })
}

/** Per-proxy state shared by the request handlers (owned by `startLoopbackProxy`). */
export interface LoopbackProxyRuntime {
  readonly host: EgressGatewayHost
  readonly defaultState: LoopbackProxyPolicy
  authenticate(req: IncomingMessage): LoopbackProxyPolicy | null
  /**
   * Track a live socket for proxy `close()`; when `binding` (the authenticated policy state) is
   * given, also for that binding's `severAll()` / `unregister()`.
   */
  trackSocket(socket: Duplex, binding?: LoopbackProxyPolicy): void
}

function killSwitchScopeLabel(tenantId: string | null): string {
  return tenantId ? `tenant "${tenantId}"` : 'global'
}

/**
 * Binds the live kill switch to one proxied flow right before dialing (closing the window between
 * the early `isActive` check and the dial). On failure it records `kill_switch_active` and returns
 * `null`; callers fail closed with 403.
 */
function bindLoopbackFlowKillSwitch(
  ks: GlobalKillSwitch,
  tenantId: string | null,
  policy: EgressPolicy,
  target: { url: string; origin: string },
): { signal: AbortSignal; release: () => void } | null {
  try {
    return bindEgressKillSwitchSignal(ks, undefined, tenantId)
  } catch {
    policy.onDenied?.({
      ...target,
      code: 'kill_switch_active',
      reason: `Kill switch active for ${killSwitchScopeLabel(tenantId)} scope.`,
    })
    return null
  }
}

/**
 * Arms one bound flow: a kill-switch trip records `kill_switch_active` and tears both legs down
 * immediately; hitting the `DEFAULT_MAX_TUNNEL_LIFETIME_MS` ceiling records `tunnel_lifetime_exceeded`
 * and tears them down the same way. The binding (signal listener,
 * timer, kill-switch registration) is released on the first `close` of any leg.
 */
function armLoopbackFlowGuards(flow: {
  bound: { signal: AbortSignal; release: () => void }
  tenantId: string | null
  policy: EgressPolicy
  target: { url: string; origin: string }
  legs: readonly { once(event: 'close', listener: () => void): unknown }[]
  teardown: () => void
}): void {
  const { bound, policy, target } = flow
  let done = false
  const finish = (): boolean => {
    if (done) return false
    done = true
    bound.signal.removeEventListener('abort', onAbort)
    clearTimeout(lifetimeTimer)
    bound.release()
    return true
  }
  const onAbort = () => {
    if (!finish()) return
    try {
      policy.onDenied?.({
        ...target,
        code: 'kill_switch_active',
        reason: `Kill switch tripped for ${killSwitchScopeLabel(flow.tenantId)} scope; open tunnel severed.`,
      })
    } finally {
      flow.teardown()
    }
  }
  const lifetimeTimer = setTimeout(() => {
    if (!finish()) return
    try {
      policy.onDenied?.({
        ...target,
        code: 'tunnel_lifetime_exceeded',
        reason: `Proxied flow exceeded the ${DEFAULT_MAX_TUNNEL_LIFETIME_MS} ms lifetime ceiling; tunnel severed.`,
      })
    } finally {
      flow.teardown()
    }
  }, DEFAULT_MAX_TUNNEL_LIFETIME_MS)
  lifetimeTimer.unref?.()
  for (const leg of flow.legs) leg.once('close', () => void finish())
  if (bound.signal.aborted) onAbort()
  else bound.signal.addEventListener('abort', onAbort, { once: true })
}

type ValidatedDial = { url: URL; hostname: string; addresses: PinnedAddress[] }

/**
 * Request headers forwarded upstream: connection-specific fields (incl. `Proxy-Authorization` and whatever `Connection`
 * nominates, RFC 9110 §7.6.1) never leave the proxy.
 */
function strippedForwardHeaders(rawHeaders: readonly string[]): Record<string, string> {
  const out = Object.create(null) as Record<string, string>
  const headers = parseRawHeadersNullProto(rawHeaders as string[])
  const nominated = connectionNominated(headers)
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue
    const lower = k.toLowerCase()
    if (CONNECTION_SPECIFIC.has(lower) || nominated.has(lower)) continue
    if (RESERVED_PROTO_KEYS.has(lower)) continue
    out[lower] = Array.isArray(v) ? v.join(', ') : v
  }
  return out
}

/** The fixed loopback dial of a virtual upstream or a fork's forwarder (no DNS, no caller-chosen port). */
function fixedDialTarget(url: URL, { host }: { readonly host: LoopbackBind }): ValidatedDial {
  const family = host === '::1' ? 6 : 4
  return { url, hostname: url.hostname, addresses: [{ address: host, family }] }
}

/**
 * Whether `hop` may dial now: the policy admitted it and its client is still there. A refused tunnel is answered `403`,
 * as every other denied CONNECT is; a refused request severs the client, so no status reads as the target's.
 */
async function forwardAdmitted(
  state: LoopbackProxyPolicy,
  hop: LoopbackForwardHop,
  dial: ValidatedDial,
  client: Duplex,
): Promise<boolean> {
  try {
    await state.admitForward(hop)
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err)
    const { href: url, origin } = dial.url
    if (hop.kind === 'tunnel') writeConnectError(client, 403, 'Forbidden', 'scope_denied')
    else client.destroy()
    state.onDenied?.({ url, origin, code: 'scope_denied', reason })
    return false
  }
  return !client.destroyed
}

/** ScopePolicy + SSRF / DNS-pinning validation of a non-virtual target; `null` once a denial was written. */
async function validateLoopbackHttpTarget(
  res: ServerResponse,
  targetUrl: URL,
  method: string,
  policy: EgressPolicy,
  scopePolicy: ScopePolicy | undefined,
): Promise<ValidatedDial | null> {
  if (scopePolicy) {
    const decision = defaultScopeEvaluator.evaluateBrowserRequest(scopePolicy, {
      origin: targetUrl.origin,
      method,
      pathAndQuery: `${targetUrl.pathname}${targetUrl.search}`,
      redirectHop: true,
    })
    if (!decision.allowed) {
      policy.onDenied?.({
        url: targetUrl.href,
        origin: targetUrl.origin,
        code: 'scope_denied',
        reason: decision.reason,
      })
      writeProxyErrorResponse(res, 403, 'scope_denied', decision.reason)
      return null
    }
  }
  try {
    return await resolveAndValidateHost(targetUrl, policy, method)
  } catch (err) {
    if (err instanceof EgressDeniedError) {
      writeProxyErrorResponse(res, 403, err.code, err.message)
      return null
    }
    writeProxyErrorResponse(res, 403, 'scope_denied', 'Egress denied.')
    return null
  }
}

/**
 * The one URL the proxy answers itself (`204`, to an authenticated client only), never a target: a browser that has yet
 * to answer the proxy's credential challenge does so on it. RFC 6761 reserves `.invalid`, so no host has the name.
 */
export const LOOPBACK_PROXY_HANDSHAKE_URL = 'http://kovo-egress-proxy.invalid/'

/** Authenticated plain-HTTP proxy request (absolute-form `http(s)://` request target). */
export async function handleLoopbackHttpRequest(
  runtime: LoopbackProxyRuntime,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  if (req.socket) runtime.trackSocket(req.socket)

  const state = runtime.authenticate(req)
  if (!state) {
    runtime.defaultState.onDenied?.({
      url: req.url ?? '',
      origin: '',
      code: 'proxy_auth_required',
      reason: 'Loopback proxy rejected unauthenticated request.',
    })
    writeProxyErrorResponse(res, 407, 'proxy_auth_required', 'Proxy authentication required.', {
      'proxy-authenticate': 'Basic realm="Kovo-Egress-Proxy"',
    })
    return
  }
  if (req.socket) runtime.trackSocket(req.socket, state)

  const rawUrl = req.url ?? ''
  let targetUrl: URL
  try {
    if (/^https?:\/\//i.test(rawUrl)) {
      targetUrl = new URL(rawUrl)
    } else {
      writeProxyErrorResponse(res, 400, 'invalid_url', 'Proxy requires an absolute http/https URL.')
      return
    }
  } catch {
    writeProxyErrorResponse(res, 400, 'invalid_url', 'Malformed proxy target URL.')
    return
  }

  if (targetUrl.href === LOOPBACK_PROXY_HANDSHAKE_URL) {
    res.writeHead(204, { connection: 'close' }).end()
    return
  }

  const method = (req.method ?? 'GET').toUpperCase()
  const { egress: policy, scopePolicy } = runtime.host.resolveDynamicLoopbackPolicy(state)

  const { ks, tenantId } = runtime.host.resolveEgressKillSwitch(policy)
  if (ks.isActive(tenantId)) {
    const ksReason = `Kill switch active for ${killSwitchScopeLabel(tenantId)} scope.`
    policy.onDenied?.({
      url: targetUrl.href,
      origin: targetUrl.origin,
      code: 'kill_switch_active',
      reason: ksReason,
    })
    writeProxyErrorResponse(res, 403, 'kill_switch_active', ksReason)
    return
  }

  // `Proxy-Authorization` (and every connection-specific field) is stripped before any upstream decision.
  const forwardHeaders = strippedForwardHeaders(req.rawHeaders)
  const virtual = routeHttpRequest(state, targetUrl, forwardHeaders.host)
  if (virtual.kind === 'refused') {
    policy.onDenied?.({
      url: targetUrl.href,
      origin: targetUrl.origin,
      code: 'scope_denied',
      reason: virtual.reason,
    })
    writeProxyErrorResponse(res, virtual.status, virtual.code, virtual.reason)
    return
  }
  const hostServed = virtual.kind === 'dial'
  const socket = hostServed ? virtual.upstream : targetSocketOf(state.targetDial)
  const checked = hostServed
    ? fixedDialTarget(targetUrl, virtual.upstream)
    : await validateLoopbackHttpTarget(res, targetUrl, method, policy, scopePolicy)
  if (checked === null) return
  const validated = socket ? fixedDialTarget(checked.url, socket) : checked
  const hop = { kind: 'request', method, url: targetUrl } as const
  if (!hostServed && !(await forwardAdmitted(state, hop, validated, req.socket))) return

  const pinned = validated.addresses[0]!
  announcePinnedDial(policy, validated.url, pinned)
  forwardHeaders.host = validated.url.host

  const flowTarget = { url: validated.url.href, origin: validated.url.origin }
  const ksBound = bindLoopbackFlowKillSwitch(ks, tenantId, policy, flowTarget)
  if (!ksBound) {
    writeProxyErrorResponse(res, 403, 'kill_switch_active', 'Kill switch active.')
    return
  }

  const { timeoutMs, rejectUnauthorized } = resolveEgressDialFloors(policy)
  // Node reports the torn-down response of a timed-out request as a reset, so the limit itself is remembered.
  let timedOut = false
  const failureReason = (error: unknown): OwnAnswerReason =>
    timedOut ? 'time_limit' : connectionFailureReason(error)
  const onResponse = (upRes: IncomingMessage) =>
    relayLoopbackUpstreamResponse({
      failureReason,
      upRes,
      upstream,
      res,
      validated,
      state,
    })
  // A virtual upstream or a fork dials ONLY its fixed loopback port; the live target dials its validated pinned IP.
  const upstream: ClientRequest =
    socket !== null
      ? runtime.host.httpRequest(
          {
            host: socket.host,
            port: socket.port,
            path: `${validated.url.pathname}${validated.url.search}`,
            method,
            headers: forwardHeaders,
            setHost: false,
            agent: false,
            timeout: timeoutMs,
          },
          onResponse,
        )
      : requestPinnedHttp1(
          runtime.host,
          {
            ...validated,
            method,
            headers: forwardHeaders,
            body: undefined,
            timeoutMs,
            rejectUnauthorized,
          },
          onResponse,
        )

  upstream.setTimeout(timeoutMs, () => {
    timedOut = true
    upstream.destroy(new Error('Upstream proxy request timed out.'))
  })
  upstream.on('error', error => {
    if (!res.headersSent) {
      writeOwnAnswer(res, failureReason(error), 'Upstream connection failed.')
    } else {
      res.destroy()
    }
  })
  armLoopbackFlowGuards({
    bound: ksBound,
    tenantId,
    policy,
    target: flowTarget,
    legs: [upstream, res],
    teardown: () => {
      upstream.destroy()
      res.destroy()
      req.socket?.destroy()
    },
  })
  req.on('aborted', () => upstream.destroy())
  // A closed client leg (lease sever, proxy close, client abort) never leaves the upstream dangling.
  res.once('close', () => upstream.destroy())
  req.pipe(upstream)
}

/**
 * Streams one validated upstream response back to Chromium, whole: the relay holds only the chunk in flight (paused on
 * backpressure), so it needs no size limit. Endless flows end at the tunnel lifetime ceiling (`armLoopbackFlowGuards`).
 */
function relayLoopbackUpstreamResponse(flow: {
  upRes: IncomingMessage
  upstream: ClientRequest
  res: ServerResponse
  validated: { url: URL; hostname: string; addresses: PinnedAddress[] }
  state: LoopbackProxyPolicy
  failureReason: (error: unknown) => OwnAnswerReason
}): void {
  const { upRes, upstream, res, validated, state, failureReason } = flow
  let failed = false
  const failUpstream = (error: unknown) => {
    failed = true
    try {
      upRes.destroy()
    } catch {
      /* ignore */
    }
    try {
      upstream.destroy()
    } catch {
      /* ignore */
    }
    if (!res.headersSent) {
      writeOwnAnswer(res, failureReason(error), 'Upstream response failed.')
    } else if (!res.destroyed) {
      res.destroy()
    }
  }
  try {
    let respHeaders: IncomingHttpHeaders = parseRawHeadersNullProto(upRes.rawHeaders)
    for (const h of [
      ...CONNECTION_SPECIFIC,
      ...connectionNominated(respHeaders),
      OWN_ANSWER_HEADER,
    ])
      delete respHeaders[h]
    if (state.transformResponseHeaders) {
      respHeaders = state.transformResponseHeaders(validated.url, respHeaders)
    }

    let headersFlushed = false

    const flushHeaders = () => {
      if (headersFlushed || res.headersSent) return
      headersFlushed = true
      res.writeHead(upRes.statusCode ?? 502, upRes.statusMessage, respHeaders)
    }

    upRes.on('data', (chunk: Buffer) => {
      try {
        if (failed) return
        flushHeaders()
        if (!res.destroyed) {
          const ok = res.write(chunk)
          if (!ok) {
            upRes.pause()
            res.once('drain', () => {
              if (!failed && !upRes.destroyed) upRes.resume()
            })
          }
        }
      } catch (error) {
        failUpstream(error)
      }
    })
    upRes.once('end', () => {
      try {
        if (failed) return
        flushHeaders()
        if (!res.destroyed) res.end()
      } catch (error) {
        failUpstream(error)
      }
    })
    upRes.once('error', error => {
      if (failed) return
      if (!res.headersSent) {
        writeOwnAnswer(res, failureReason(error), 'Upstream response failed.')
      } else {
        res.destroy()
      }
    })
  } catch (error) {
    failUpstream(error)
  }
}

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
  const ksBound = bindLoopbackFlowKillSwitch(ks, tenantId, policy, flowTarget)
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
