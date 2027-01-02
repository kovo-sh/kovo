/**
 * `EgressGateway` loopback proxy plain-HTTP path: authenticated request forwarding (`CONNECT` tunnels are in
 * `gateway-loopback-connect.ts`). Every request re-resolves the live (default or per-context) policy and
 * passes the kill switch, `ScopePolicy`, and `resolveAndValidateHost` before dialing ONLY the
 * validated pinned IP.
 */
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http'
import { CONNECTION_SPECIFIC, connectionNominated } from '../../core/http/hop-by-hop.ts'
import { RESERVED_PROTO_KEYS } from '../../core/js/proto-keys.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import { resolveAndValidateHost } from './gateway-address.ts'
import {
  connectionFailureReason,
  OWN_ANSWER_HEADER,
  parseRawHeadersNullProto,
  type OwnAnswerReason,
} from './gateway-headers.ts'
import { announcePinnedDial, requestPinnedHttp1, resolveEgressDialFloors } from './gateway-http1.ts'
import {
  fixedDialTarget,
  forwardAdmitted,
  type LoopbackProxyRuntime,
  type ValidatedDial,
} from './gateway-loopback-admission.ts'
import { writeOwnAnswer, writeProxyErrorResponse } from './gateway-loopback-answers.ts'
import {
  armLoopbackFlowGuards,
  bindLoopbackFlowKillSwitch,
  killSwitchScopeLabel,
} from './gateway-loopback-flow-guards.ts'
import { routeHttpRequest, targetSocketOf } from './gateway-target-dial.ts'
import { EgressDeniedError, type PinnedAddress } from './gateway-types.ts'
import type { EgressPolicy, LoopbackProxyPolicy } from './gateway.ts'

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
  const ksBound = bindLoopbackFlowKillSwitch(ks, tenantId, policy, validated.url)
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
