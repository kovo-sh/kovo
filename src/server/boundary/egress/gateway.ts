/**
 * Canonical outbound network egress gateway (`EgressGateway`).
 *
 * Single choke point for target-facing HTTP/1.1 (`egressFetch`)
 * and Playwright Chromium host-loopback proxying (`createLoopbackProxy`).
 *
 * Security invariants enforced uniformly across both paths:
 *  1. Scheme & userinfo validation (`http:`/`https:` only; userinfo always refused).
 *  2. Scope & denylist validation before DNS resolution.
 *  3. Single-resolution pinned DNS (`createPinnedLookup` / pinned-IP socket dial) so a
 *     hostname cannot rebind between check time and connect time; empty DNS always fails closed.
 *  4. IPv4 + IPv6 SSRF classification via `ipaddr.js` (including IPv4-mapped IPv6 unmapping):
 *     - Cloud metadata & link-local (`169.254.0.0/16`, `169.254.169.254`, `169.254.170.2`,
 *       `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`) are ALWAYS refused, even in local-lab.
 *     - Private/ULA/CGNAT/loopback/unspecified/multicast/reserved ranges are refused unless
 *       explicitly permitted by `allowLocalLab`, `allowedPrivateHosts`, or `allowedLoopbackOnlyHosts`.
 *  5. Manual redirect hopping (`redirect: 'manual'`) with per-hop re-validation and bounded
 *     hop count; sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) are
 *     stripped on cross-origin hops.
 *  6. Original `Host` header and TLS SNI (`servername`) preserved when dialing pinned IPs.
 *
 * Layout: this facade owns the public API, the policy/option input types, and every primitive
 * pinned to it (raw node dialers, env-proxy warning, kill-switch and loopback-policy resolvers,
 * redirect caps), handing them to the transports through `EgressGatewayHost`:
 * `gateway-address.ts` (classification, pinned DNS, pre-dial validation), `gateway-headers.ts`
 * (wire helpers), `gateway-http1.ts` (HTTP/1.1 exchanges), `wire-body-reader.ts` (response bodies),
 * `wire-stream.ts` (pre-dial floor, proxy tunnels, TLS / mTLS sockets),
 * `gateway-loopback-proxy.ts` + `gateway-loopback-handlers.ts` (plain HTTP) + `gateway-loopback-connect.ts` (`CONNECT`)
 * (Chromium loopback proxy).
 */
import { request as httpRequest } from 'node:http'
import type { IncomingHttpHeaders } from 'node:http'
import { request as httpsRequest } from 'node:https'
import type { TLSSocket } from 'node:tls'
import { globalKillSwitch } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { untilAborted } from '../../core/async/until-aborted.ts'
import { unwrapOrThrow } from '../../core/fx/result.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isLoopbackLiteral, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { defaultScopeEvaluator } from '../../core/scope/spi.ts'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import {
  classifyAddress,
  classifyDetailedAddress,
  createPinnedLookup,
  defaultResolveHost,
  denyWithAudit,
  isMetadataOrLinkLocalAddress,
  isPublicIpAddress,
  resolveAndValidateHost,
} from './gateway-address.ts'
import {
  bindEgressKillSwitchSignal,
  headersToRecord,
  killSwitchAwareEgressError,
  normalizeRequestBody,
} from './gateway-headers.ts'
import {
  announcePinnedDial,
  dialPinnedFetchStream,
  dialPinnedRawHttp1,
  dialSinglePinnedHttp1,
  resolveEgressDialFloors,
  startConnectWait,
  urlDialPort,
} from './gateway-http1.ts'
import type { ConnectWait } from './gateway-http1.ts'
import { startLoopbackProxy } from './gateway-loopback-proxy.ts'
import { openedPolicyOf } from './gateway-target-dial.ts'
import { egressDeniedError } from './gateway-types.ts'
import { nextRedirectHop } from './redirect-transition.ts'
import type { LoopbackTargetDial } from '../../core/ports/universe-dial.ts'
import type { VirtualUpstreamMap } from './gateway-virtual-upstream.ts'
import type { LoopbackRoutes } from './wire-target.ts'
import type { ConnectTunnelTap } from './ws-handshake-wire-observer.ts'
import type {
  EgressDenyCode,
  EgressGatewayHost,
  EgressLoopbackProxy,
  EgressRawHttp1Response,
  LoopbackForwardHop,
} from './gateway-types.ts'

export {
  classifyAddress,
  classifyDetailedAddress,
  createPinnedLookup,
  defaultResolveHost,
  isLoopbackLiteral,
  isMetadataOrLinkLocalAddress,
  isPublicIpAddress,
  resolveAndValidateHost,
}
export {
  cloneNullProtoHeaders,
  isReservedProtoHeaderKey,
  parseRawHeadersNullProto,
  responseHeadersFromRawHeaders,
} from './gateway-headers.ts'
export { EgressDeniedError, socketEgressIp } from './gateway-types.ts'
export type {
  AddressClass,
  DetailedAddressClass,
  EgressDenyCode,
  EgressLoopbackProxy,
  EgressRawHttp1Response,
  LoopbackProxyContextBinding,
  LoopbackProxyCredentials,
  PinnedAddress,
} from './gateway-types.ts'

// ---------------------------------------------------------------------------
// Policy & Option Input Types
// ---------------------------------------------------------------------------

export interface EgressPolicy {
  /** Permit loopback and non-metadata private/ULA addresses plus plaintext HTTP for local labs. */
  allowLocalLab?: boolean
  /** Explicit plaintext HTTP override. When omitted, HTTP is allowed only for local-lab or allowlisted loopback. */
  allowHttp?: boolean
  /** Optional origin allowlist (`https://host[:port]`). */
  allowedOrigins?: readonly string[]
  /** Optional dynamic scope gate evaluated for every hop/request before DNS resolution. */
  allowOrigin?: (
    origin: CanonicalOrigin,
    method: string,
    url: URL,
  ) => boolean | { allowed: boolean; reason?: string }
  /** Hostnames or origins permitted to resolve to loopback/private IPs (metadata/link-local still blocked). */
  allowedPrivateHosts?: readonly string[]
  /** Hostnames or origins permitted to resolve ONLY to loopback (RFC1918/ULA still blocked). */
  allowedLoopbackOnlyHosts?: readonly string[]
  /**
   * Exact-origin grant for a loopback-literal host (`127.0.0.1` / `localhost` / `[::1]`): `true` admits plaintext
   * HTTP and a loopback-only dial for THAT origin (port-exact). Sibling ports, DNS names resolving to loopback,
   * RFC1918/ULA, metadata, and Docker control endpoints stay refused.
   */
  allowLoopbackOrigin?: (origin: CanonicalOrigin) => boolean
  /**
   * B5 rebind guard: under `allowLocalLab`, a DNS NAME resolving to loopback/private is admitted only when this returns
   * `true` for the exact origin (or `allowedOrigins` lists it). Absent = deny: arbitrary third-party hostnames must
   * resolve to public addresses, so a rebinding name can never reach localhost/LAN ports. IP literals are unaffected.
   */
  allowLocalLabOrigin?: (origin: CanonicalOrigin) => boolean
  /**
   * `true` for a scan target of a local lab: one public address among its answers refuses the dial. Every caller that
   * dials such a target sets it; the LLM provider, repository clones, a real sign-in provider and page parts are none.
   */
  labTargetOrigin?: (origin: CanonicalOrigin) => boolean
  /** Explicit denylist of hostnames or wildcard suffixes (`*.internal.example`). */
  deniedHosts?: readonly string[]
  /** Manual redirect following (default `false` — fail closed / return 3xx directly). */
  followRedirects?: boolean
  /** Bounded redirect hop limit when `followRedirects` is `true` (default 5, max 10). */
  maxRedirects?: number
  /** Per-request timeout in milliseconds (default 15_000). */
  timeoutMs?: number
  /** Limit in milliseconds for one hop's lookup, TCP connection and TLS handshake together (default: none of its own). */
  connectTimeoutMs?: number
  /** Maximum buffered response body size in bytes (default `DEFAULT_MAX_RESPONSE_BYTES`). */
  maxResponseBytes?: number
  /** TLS certificate verification (default `true`). */
  rejectUnauthorized?: boolean
  /** Injectable DNS resolver for deterministic testing. */
  resolveHost?: (hostname: string) => Promise<string[]>
  /**
   * Optional pre-resolved addresses for the initial hop (still re-validated against SSRF rules).
   * Redirect hops ALWAYS perform fresh resolution and never reuse this list.
   */
  pinnedAddresses?: readonly string[]
  /** Optional audit callback invoked on every denial. */
  onDenied?: (event: { url: string; origin: string; code: EgressDenyCode; reason: string }) => void
  /** Optional audit callback invoked before dialing a validated pinned address. */
  onAllow?: (event: { url: string; origin: string; pinnedAddress: string }) => void
  /** H-2: Tenant namespace for per-tenant kill-switch checks (`null`/`undefined` checks global switch). */
  tenantId?: string | null
  /** H-2: Optional kill-switch instance (defaults to process-wide `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
}

export interface EgressRawHttp1Options<TTls = unknown> {
  method?: string
  headers?: NonNullable<HeaderBag>
  body?: string | Buffer
  maxBodyBytes?: number
  /** Also deliver a body past `maxBodyBytes` whole (`wholeBytes`), up to this many bytes; absent = the prefix only. */
  wholeBodyMaxBytes?: number
  readBody?: boolean
  rejectUnauthorized?: boolean
  signal?: AbortSignal
  /** H-2: Tenant namespace for per-tenant kill-switch checks (`null`/`undefined` checks global switch). */
  tenantId?: string | null
  /** H-2: Optional kill-switch instance (defaults to process-wide `globalKillSwitch`). */
  killSwitch?: GlobalKillSwitch
  /** Optional hook to extract TLS metadata from the underlying `TLSSocket` before the stream ends. */
  extractTls?: (socket: TLSSocket, hostname: string) => TTls
  /** Host-local IPC: dial this absolute Unix socket instead of the pinned IP (plain `http:` only). */
  socketPath?: string
  /** The admission-approved verbatim request-target of this one hop (`originFormOf`); absent = the URL's own path. */
  rawPath?: string
}

/**
 * A loopback proxy has no response-size limit: it streams every body to Chromium with backpressure and keeps none of
 * it. What Kovo records of a response is bounded where it is recorded, never by failing the page's load.
 */
export interface LoopbackProxyPolicy
  extends Omit<
    EgressPolicy,
    'allowLocalLab' | 'allowOrigin' | 'allowedOrigins' | 'labTargetOrigin' | 'maxResponseBytes' | 'connectTimeoutMs'
  > {
  /** {@link EgressPolicy.labTargetOrigin}, required: a proxy that dials no lab target says so with `() => false`. */
  readonly labTargetOrigin: (origin: CanonicalOrigin) => boolean
  /**
   * Which copy of the target the proxy's sockets reach (`gateway-target-dial.ts`), fixed for its life. Every check reads
   * the canonical URL first; a fork's dial refuses each destination but its canonical origin and `virtualUpstreams`.
   */
  readonly targetDial: LoopbackTargetDial
  /** Static or dynamically evaluated local-lab flag (supports pooled browser contexts). */
  allowLocalLab?: boolean | (() => boolean)
  /** Static or dynamically evaluated origin allowlist. */
  allowedOrigins?: readonly string[] | (() => readonly string[] | undefined)
  /** Optional ScopePolicy enforced on both proxied HTTP requests and CONNECT tunnels. */
  scopePolicy?: ScopePolicy | (() => ScopePolicy | undefined)
  /** Dynamic scope predicate (evaluated per HTTP request and per CONNECT tunnel). */
  allowOrigin?: (
    origin: CanonicalOrigin,
    method: string,
    url: URL,
  ) => boolean | { allowed: boolean; reason?: string }
  /** Optional CONNECT port predicate (defaults to 443, allowlisted origin ports, or any valid port in local-lab). */
  allowConnectPort?: (port: number, hostname: string) => boolean
  /** Optional hook to inspect or strip headers on proxied plain-HTTP responses before returning to Chromium. */
  transformResponseHeaders?: (url: URL, headers: IncomingHttpHeaders) => IncomingHttpHeaders
  /** Keep the server unref'd so an idle pooled proxy cannot block process exit (default `true`). */
  unref?: boolean
  /**
   * Host-owned virtual upstreams keyed by exact canonical `scheme://host:port`: evaluated after proxy auth, the kill
   * switch and `Proxy-Authorization` stripping; dials only the registered `127.0.0.1:<port>` (`gateway-virtual-upstream.ts`).
   */
  virtualUpstreams?: VirtualUpstreamMap
  /**
   * Read-only tap on an established `CONNECT host:port` tunnel: receives a copy of each chunk of either
   * direction, in order and before it is forwarded, or `null` to leave that tunnel unobserved. It never alters, delays
   * or refuses the tunnel. Never asked for a virtual upstream.
   */
  tapConnectTunnel?: (authority: string) => ConnectTunnelTap | null
  /**
   * Host admission of one already validated hop, awaited before any of its bytes leave (never asked for a host-owned
   * virtual upstream; asked for a lab fork's copy of the target). A rejection answers a CONNECT `403` and severs every
   * other hop unanswered: no status a page or a wire recorder could read as the target's.
   */
  admitForward: (hop: LoopbackForwardHop) => Promise<void>
}

/** A live policy's changes: what it dials is not one of them. */
export type LoopbackProxyPatch = Partial<Omit<LoopbackProxyPolicy, 'targetDial'>>

/**
 * What a proxy is opened with. The second form hands `browserRoutesIn`'s dial and upstreams over as one value under
 * `virtualUpstreams`: only `scoped-browser.ts` still does, until it spreads them itself.
 */
export type LoopbackProxyOpenPolicy =
  | LoopbackProxyPolicy
  | (Omit<LoopbackProxyPolicy, 'targetDial' | 'virtualUpstreams'> & {
      readonly virtualUpstreams: LoopbackRoutes
    })

// ---------------------------------------------------------------------------
// Facade-Pinned Primitives (redirect caps, env proxy, kill switch, loopback policy)
// ---------------------------------------------------------------------------

const DEFAULT_MAX_REDIRECTS = 5
const HARD_MAX_REDIRECTS = 10

let warnedEnvProxy = false
export function warnIfEnvProxyEnabled(): void {
  if (warnedEnvProxy) return
  const setting = process.env.NODE_USE_ENV_PROXY
  if (!setting || setting === '0' || setting.toLowerCase() === 'false') return
  warnedEnvProxy = true
  console.warn(
    'WARNING: NODE_USE_ENV_PROXY is set. Outbound pinned-IP flows are unsupported behind an environment proxy: ' +
    'the proxy re-resolves on Kovo\'s behalf, so pinned addresses cannot be guaranteed.',
  )
}

function resolveEgressKillSwitch(
  policy?: { killSwitch?: GlobalKillSwitch; tenantId?: string | null },
): { ks: GlobalKillSwitch; tenantId: string | null } {
  return {
    ks: policy?.killSwitch ?? globalKillSwitch,
    tenantId: policy?.tenantId ?? null,
  }
}

function collectAllowedPortsFromPolicy(policy: EgressPolicy, scopePolicy?: ScopePolicy): Set<number> {
  const ports = new Set<number>([443])
  const addOrigins = (origins: readonly string[] | undefined) => {
    for (const raw of origins ?? []) {
      try {
        const parsed = new URL(raw)
        const port = urlDialPort(parsed)
        if (Number.isInteger(port) && port >= 1 && port <= 65_535) ports.add(port)
      } catch {
        // Ignore malformed entries.
      }
    }
  }
  addOrigins(policy.allowedOrigins)
  if (scopePolicy) {
    addOrigins(scopePolicy.targetOrigins)
    addOrigins(scopePolicy.authOrigins)
    addOrigins(scopePolicy.assetOrigins)
  }
  return ports
}

/** B5: a loopback proxy's local-lab grant = the caller's explicit grant OR a ScopePolicy `target`/`auth` origin. */
function isLoopbackPolicyLocalLabGrant(
  explicit: EgressPolicy['allowLocalLabOrigin'],
  scopePolicy: ScopePolicy | undefined,
  origin: CanonicalOrigin,
): boolean {
  if (explicit?.(origin) === true) return true
  const role = scopePolicy ? defaultScopeEvaluator.originRole(scopePolicy, origin) : null
  return role === 'target' || role === 'auth'
}

function resolveDynamicLoopbackPolicy(state: LoopbackProxyPolicy): {
  egress: EgressPolicy
  scopePolicy?: ScopePolicy
} {
  const allowLocalLab = typeof state.allowLocalLab === 'function' ? state.allowLocalLab() : Boolean(state.allowLocalLab)
  const allowedOrigins = typeof state.allowedOrigins === 'function' ? state.allowedOrigins() : state.allowedOrigins
  const scopePolicy = typeof state.scopePolicy === 'function' ? state.scopePolicy() : state.scopePolicy
  return {
    egress: {
      allowLocalLab,
      ...(state.allowHttp !== undefined ? { allowHttp: state.allowHttp } : {}),
      ...(allowedOrigins !== undefined ? { allowedOrigins } : {}),
      ...(state.allowOrigin ? { allowOrigin: state.allowOrigin } : {}),
      ...(state.allowedPrivateHosts ? { allowedPrivateHosts: state.allowedPrivateHosts } : {}),
      ...(state.allowedLoopbackOnlyHosts ? { allowedLoopbackOnlyHosts: state.allowedLoopbackOnlyHosts } : {}),
      ...(state.allowLoopbackOrigin ? { allowLoopbackOrigin: state.allowLoopbackOrigin } : {}),
      allowLocalLabOrigin: origin => isLoopbackPolicyLocalLabGrant(state.allowLocalLabOrigin, scopePolicy, origin),
      labTargetOrigin: state.labTargetOrigin,
      ...(state.deniedHosts ? { deniedHosts: state.deniedHosts } : {}),
      ...(state.timeoutMs !== undefined ? { timeoutMs: state.timeoutMs } : {}),
      ...(state.rejectUnauthorized !== undefined ? { rejectUnauthorized: state.rejectUnauthorized } : {}),
      ...(state.resolveHost ? { resolveHost: state.resolveHost } : {}),
      ...(state.onDenied ? { onDenied: state.onDenied } : {}),
      ...(state.onAllow ? { onAllow: state.onAllow } : {}),
      ...(state.tenantId !== undefined ? { tenantId: state.tenantId } : {}),
      ...(state.killSwitch ? { killSwitch: state.killSwitch } : {}),
    },
    ...(scopePolicy ? { scopePolicy } : {}),
  }
}

/**
 * The facade's `EgressGatewayHost`: the transports reach the raw dialers and the facade-pinned
 * resolvers only through this object.
 */
const GATEWAY_HOST: EgressGatewayHost = Object.freeze({
  httpRequest,
  httpsRequest,
  warnIfEnvProxyEnabled,
  constantTimeStringEqual,
  resolveEgressKillSwitch,
  collectAllowedPortsFromPolicy,
  resolveDynamicLoopbackPolicy: (state: LoopbackProxyPolicy) => {
    const { egress, scopePolicy } = resolveDynamicLoopbackPolicy(state)
    return { egress, scopePolicy }
  },
})

// ---------------------------------------------------------------------------
// 1. Canonical HTTP/1.1 Outbound Dialer (`egressFetch`)
// ---------------------------------------------------------------------------

/**
 * Canonical outbound HTTP/1.1 fetch with single-resolution DNS pinning, IPv4+IPv6 SSRF
 * enforcement, preserved Host + TLS SNI, and manual per-hop redirect re-validation.
 */
export async function egressFetch(
  urlInput: string | URL,
  init: RequestInit = {},
  policy: EgressPolicy = {},
): Promise<Response> {
  warnIfEnvProxyEnabled()
  const { ks, tenantId } = resolveEgressKillSwitch(policy)
  ks.assertAllowed(tenantId)

  const floors = resolveEgressDialFloors(policy)
  const followRedirects = Boolean(policy.followRedirects && init.redirect !== 'manual')
  const maxRedirects = Math.max(0, Math.min(policy.maxRedirects ?? DEFAULT_MAX_REDIRECTS, HARD_MAX_REDIRECTS))

  let currentUrl = urlInput instanceof URL ? urlInput.toString() : urlInput
  let method = (init.method ?? 'GET').toUpperCase()
  let headers = headersToRecord(init.headers)
  let body = await normalizeRequestBody(init.body)
  const ksBound = bindEgressKillSwitchSignal(ks, init.signal, tenantId)
  let connect: ConnectWait | null = null

  try {
    for (let hop = 0; ; hop += 1) {
      ks.assertAllowed(tenantId)
      // Only the initial hop may use caller-supplied `pinnedAddresses`; redirect hops MUST resolve fresh.
      const { pinnedAddresses: _initialHopPins, ...freshHopPolicy } = policy
      const hopPolicy: EgressPolicy = hop === 0 ? policy : freshHopPolicy
      connect = startConnectWait(policy, ksBound.signal)
      const validated = unwrapOrThrow(
        await untilAborted(resolveAndValidateHost(currentUrl, hopPolicy, method), connect.signal),
        egressDeniedError,
      )
      ks.assertAllowed(tenantId)
      announcePinnedDial(policy, validated.url, validated.addresses[0]!)
      const response = await dialSinglePinnedHttp1(GATEWAY_HOST, {
        ...validated,
        ...floors,
        method,
        headers,
        body,
        signal: connect.signal,
        onConnected: connect.over,
      })

      if (!followRedirects) return response
      const next = nextRedirectHop({
        url: validated.url,
        method,
        headers: new Headers(headers),
        status: response.status,
        location: response.headers.get('location'),
      })
      if (next.kind === 'final') return response

      if (hop >= maxRedirects) {
        const reason = `Egress request exceeded maximum redirect hops (${maxRedirects}).`
        throw egressDeniedError(denyWithAudit(policy, validated.url, 'redirect_limit', reason).error)
      }
      if (next.kind === 'malformed_location') {
        const reason = 'Egress redirect contained a malformed Location header.'
        throw egressDeniedError(denyWithAudit(policy, validated.url, 'redirect_blocked', reason).error)
      }

      method = next.method
      headers = headersToRecord(next.headers)
      if (next.body === 'drop') body = undefined
      currentUrl = next.url.href
    }
  } catch (err) {
    throw killSwitchAwareEgressError(ks, tenantId, ksBound.signal, err)
  } finally {
    connect?.over()
    ksBound.release()
  }
}

/**
 * Streaming pinned-IP HTTP/1.1 fetch for SSE / long-lived responses (e.g., LLM providers in `provider.ts`).
 * Resolves DNS once, validates all IPs against SSRF/metadata/scope rules, dials ONLY the pinned IP
 * with preserved `Host` + TLS SNI, refuses redirects when `init.redirect === 'error'`, transparently
 * decodes every supported `Content-Encoding`, and streams response chunks while enforcing `maxResponseBytes`.
 */
export function egressFetchStream(
  urlInput: string | URL,
  init: RequestInit = {},
  policy: EgressPolicy = {},
): Promise<Response> {
  return dialPinnedFetchStream(GATEWAY_HOST, urlInput, init, policy)
}

/**
 * Canonical pinned-IP HTTP/1.1 raw transport hook for `RequestBroker` (`defaultTransport`).
 *
 * Preserves exact caller header ordering, optional body skipping (`readBody: false` / `HEAD`),
 * transparent gzip/deflate/br decompression via `stream.pipeline` (R2-H-19: truncated compressed
 * bodies always settle cleanly), bounded truncation at `maxBodyBytes`, TLS socket metadata
 * inspection, global/tenant kill-switch enforcement (H-2), and cloud-metadata/link-local refusal.
 */
export function egressRawHttp1<TTls = unknown>(
  url: URL,
  address: { address: string; family?: number },
  options: EgressRawHttp1Options<TTls> = {},
): Promise<EgressRawHttp1Response<TTls>> {
  return dialPinnedRawHttp1(GATEWAY_HOST, url, address, options)
}

// ---------------------------------------------------------------------------
// 2. Host Loopback HTTP + HTTPS CONNECT Proxy for Chromium (`createLoopbackProxy`)
// ---------------------------------------------------------------------------

/**
 * Lightweight host-loopback (`127.0.0.1:0`) HTTP + HTTPS `CONNECT` proxy for Chromium contexts.
 * Requires per-instance (or per-context) random `Proxy-Authorization` credentials, rejecting
 * unauthenticated local connections with `407 Proxy Authentication Required`.
 * Every plain HTTP request and every CONNECT tunnel passes through `resolveAndValidateHost`,
 * `allowConnectPort`, `scopePolicy`, and dials ONLY the validated pinned IP (or its `targetDial`'s fork forwarder).
 */
export function createLoopbackProxy(initialPolicy: LoopbackProxyOpenPolicy): Promise<EgressLoopbackProxy> {
  return startLoopbackProxy(GATEWAY_HOST, openedPolicyOf(initialPolicy))
}

// ---------------------------------------------------------------------------
// Unified Namespace Export
// ---------------------------------------------------------------------------

export const EgressGateway = {
  egressFetch,
  egressFetchStream,
  egressRawHttp1,
  createLoopbackProxy,
  resolveAndValidateHost,
  createPinnedLookup,
  defaultResolveHost,
  classifyAddress,
  classifyDetailedAddress,
  isPublicIpAddress,
  isLoopbackLiteral,
  isMetadataOrLinkLocalAddress,
  warnIfEnvProxyEnabled,
} as const
