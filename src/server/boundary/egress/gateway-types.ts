/**
 * Shared result/shape types, the typed `EgressDeniedError`, and the facade host port for the
 * `EgressGateway` sub-modules. Policy/option input types stay declared in `gateway.ts`.
 */
import type { IncomingHttpHeaders, request as httpRequest } from 'node:http'
import type { request as httpsRequest } from 'node:https'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type { SseCaptureSummary } from './gateway-sse.ts'
import type { ObservedWsHandshake } from './ws-handshake-wire-observer.ts'
import type { EgressPolicy, EgressRawHttp1Options, LoopbackProxyPolicy } from './gateway.ts'
import type { WsSocketMessage } from '../../protocol/ws-client-message-proof.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

// ---------------------------------------------------------------------------
// Error & Classification Types
// ---------------------------------------------------------------------------

export type EgressDenyCode =
  | 'invalid_url'
  | 'scheme_blocked'
  | 'userinfo_blocked'
  | 'host_denied'
  | 'scope_denied'
  | 'dns_empty'
  | 'metadata_blocked'
  | 'private_ip_blocked'
  | 'loopback_blocked'
  | 'redirect_blocked'
  | 'redirect_limit'
  | 'response_too_large'
  | 'proxy_connect_denied'
  | 'proxy_auth_required'
  | 'kill_switch_active'
  | 'tunnel_lifetime_exceeded'

/**
 * One hop the loopback proxy is about to forward: a plain-HTTP request; a CONNECT tunnel whose bytes it cannot read (its
 * `url` names only the dialed host and port); or, inside a tunnel to a plaintext origin, the WebSocket upgrade and then
 * each whole client message (`plaintext-ws-tunnel-gate.ts`). `url` / `upgradeUrl` of a socket are `http(s):` URLs.
 */
export type LoopbackForwardHop =
  | { readonly kind: 'request'; readonly method: string; readonly url: URL }
  | { readonly kind: 'tunnel'; readonly url: URL }
  | { readonly kind: 'ws_upgrade'; readonly url: URL }
  | ({ readonly kind: 'ws_c2s_frame' } & WsSocketMessage)

export class EgressDeniedError extends Error {
  static {
    brandAcrossModuleCopies(this, 'EgressDeniedError')
  }

  readonly code: EgressDenyCode

  constructor(code: EgressDenyCode, message: string) {
    super(message)
    this.name = 'EgressDeniedError'
    this.code = code
  }
}

/** Coarse address class (compatible with legacy `persona-auth.ts` consumers). */
export type AddressClass = 'public' | 'loopback' | 'blocked'

/** Fine-grained IPv4/IPv6 classification used by `EgressGateway` policy decisions. */
export type DetailedAddressClass =
  | 'public'
  | 'loopback'
  | 'private'
  | 'metadata_or_link_local'
  | 'blocked'

export interface PinnedAddress {
  address: string
  family: 4 | 6
}

// ---------------------------------------------------------------------------
// Transport Result Types
// ---------------------------------------------------------------------------

/** Response-header value ceiling (chars): the broker's `normalizeHeaders` keeps at most this much of one joined value. */
export const HEADER_VALUE_CEILING_CHARS = 2048

/** Raw response-header custody, observed before any parser dedupe or downstream slicing. */
export interface ResponseHeaderCustody {
  /** Raw `Location` header lines on the wire (case-insensitive), counted before parser dedupe/overwrite. */
  locationCount: number
  /** True when any header value exceeds {@link HEADER_VALUE_CEILING_CHARS} (downstream sees it clipped). */
  headerTruncated: boolean
  /**
   * DJ-RCP S2 (CE-21): one raw `Set-Cookie` line alone exceeds {@link HEADER_VALUE_CEILING_CHARS} (per wire line, never
   * the joined multi-line value: many short rotations joined past the ceiling still read every line whole).
   */
  setCookieLineTruncated: boolean
}

/** Lossless wire custody every Layer-1 reader settles beside the decoded body (read by `RequestBroker`). */
export interface ResponseWireCustody extends ResponseHeaderCustody {
  /** Exact capped post-decompression body bytes (never round-tripped through UTF-8). */
  rawBytes: Buffer
  /** The whole decoded body of a capture cut at its cap, when the caller asked for it (`wholeBodyMaxBytes`). */
  wholeBytes?: Buffer
}

/** Broker-attested egress IP: the real local address of the target-facing socket (IPv4-mapped prefix stripped); never a fallback. */
export const socketEgressIp = (sock: unknown): string | undefined => {
  const a = (sock as { localAddress?: unknown } | null | undefined)?.localAddress
  return typeof a === 'string' && a ? a.replace(/^::ffff:/i, '') : undefined
}
export interface EgressRawHttp1Response<TTls = unknown> extends ResponseWireCustody {
  status: number
  headers: IncomingHttpHeaders
  body: string
  bodyBytes: number
  bodyTruncated: boolean
  /** Trailer fields of a read body (`CappedResponseBody.trailers`); absent on a bodyless (HEAD / no-read) settle. */
  trailers?: IncomingHttpHeaders
  /** Bounded `text/event-stream` capture outcome (`gateway-sse.ts`); set only on event-stream bodies. */
  sseCapture?: SseCaptureSummary
  tls?: TTls
  egressIp?: string | null
}

// ---------------------------------------------------------------------------
// Loopback Proxy Types
// ---------------------------------------------------------------------------

export interface LoopbackProxyCredentials {
  readonly username: string
  readonly password: string
}

export interface LoopbackProxyContextBinding {
  readonly credentials: LoopbackProxyCredentials
  readonly authorizationHeader: string
  readonly proxyConfig: { server: string; username: string; password: string }
  updatePolicy(patch: Partial<LoopbackProxyPolicy>): void
  /** Destroys every open client/upstream socket (incl. `CONNECT` tunnels) of this binding. */
  severAll(): void
  /** Revokes the binding's credentials and severs its open sockets. */
  unregister(): void
}

/** Proxy credentials for ONE request the host itself sends: one `CONNECT`, to one `host:port`, once. */
export interface LoopbackConnectTicket {
  readonly proxyConfig: { server: string; username: string; password: string }
  /** The request is over: a ticket it never redeemed opens nothing any more. */
  revoke(): void
}

export interface EgressLoopbackProxy {
  readonly url: string
  readonly host: '127.0.0.1'
  readonly port: number
  readonly credentials: LoopbackProxyCredentials
  readonly authorizationHeader: string
  readonly proxyConfig: { server: string; username: string; password: string }
  registerContextPolicy(policy: LoopbackProxyPolicy): LoopbackProxyContextBinding
  /**
   * A ticket to the host and port of `target`, judged by this proxy's own policy and DNS pins. Its tunnel is relayed
   * unread, plaintext included: what it carries is the host's own request, which no page can write into.
   */
  mintConnectTicket(target: URL): LoopbackConnectTicket
  updatePolicy(patch: Partial<LoopbackProxyPolicy>): void
  close(): Promise<void>
}

/** A cross-site session's proxy: also attests each plaintext WebSocket upgrade (cookies sent, status answered). */
export interface CrossSiteLoopbackProxy extends EgressLoopbackProxy {
  /** The target upgrade that carried exactly this `Sec-WebSocket-Key` (`null`: none observed). */
  lookupWsHandshake(secWebSocketKey: string): ObservedWsHandshake | null
}

// ---------------------------------------------------------------------------
// Facade Host Port
// ---------------------------------------------------------------------------

/**
 * Capabilities the `gateway.ts` facade hands to the transport sub-modules on every call.
 * The facade stays the only `src/server` module importing the raw node dialers (the
 * contract-egress-gateway single-dialer rule) and the only home of the kill-switch, env-proxy,
 * and loopback-policy resolvers, so the sub-modules receive them explicitly instead of
 * importing them.
 */
export interface EgressGatewayHost {
  readonly httpRequest: typeof httpRequest
  readonly httpsRequest: typeof httpsRequest
  readonly warnIfEnvProxyEnabled: () => void
  /** Timing-safe `Proxy-Authorization` credential compare (`safety-primitives.ts` single source). */
  readonly constantTimeStringEqual: (a: string, b: string) => boolean
  readonly resolveEgressKillSwitch: (policy: EgressPolicy | EgressRawHttp1Options) => {
    ks: GlobalKillSwitch
    tenantId: string | null
  }
  readonly collectAllowedPortsFromPolicy: (
    policy: EgressPolicy,
    scopePolicy: ScopePolicy | undefined,
  ) => Set<number>
  readonly resolveDynamicLoopbackPolicy: (state: LoopbackProxyPolicy) => {
    egress: EgressPolicy
    scopePolicy: ScopePolicy | undefined
  }
}
