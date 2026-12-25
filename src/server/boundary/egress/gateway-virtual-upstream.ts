/**
 * Loopback-proxy virtual upstreams (`boundary/egress`): host-owned origins (a cross-site canary document server, a lab
 * mock alias) that Chromium reaches by NAME through the authenticated loopback proxy while the proxy dials ONLY the
 * fixed `127.0.0.1:<port>` the host registered. Keys are exact canonical `scheme://host:port` strings; a request whose
 * hostname names a virtual upstream under any other scheme or port (e.g. a redirect to `kovo-xs-*.invalid:6379`), a
 * mismatched `Host` header (421), or a CONNECT to a plain-HTTP upstream fails closed. Pure decision logic, zero I/O.
 */
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import { urlDialPort } from './gateway-http1.ts'

/** One host-owned virtual upstream: the proxy dials exactly `host:port`, never a caller-chosen address. */
export interface VirtualUpstream {
  readonly host: '127.0.0.1'
  readonly port: number
  /** HTTPS upstreams are reached through a CONNECT tunnel; a plain-HTTP upstream never is. */
  readonly allowConnect: boolean
}

/** Virtual upstreams keyed by exact canonical `scheme://host:port` (always with an explicit port). */
export type VirtualUpstreamMap = ReadonlyMap<string, VirtualUpstream>

/**
 * The routes of a proxy bound to ONE lab fork: a destination outside `upstreams` and `hostOwned` is refused, never dialed
 * by the normal path, so a fork's browser reaches neither the live target nor another fork.
 */
export interface ForkConfinedUpstreams {
  readonly kind: 'fork_confined'
  readonly forkId: string
  /** The fork's copy of the target: its hops are admitted as the live target's are (`admitForward`). */
  readonly upstreams: VirtualUpstreamMap
  /** The host's own servers beside it (a cross-site document server). */
  readonly hostOwned: VirtualUpstreamMap
}

/** What a proxy policy routes by name: a plain table beside the normal path, or a fork's table and nothing else. */
export type VirtualUpstreamRoutes = VirtualUpstreamMap | ForkConfinedUpstreams

/** The fork confinement of `routes`, or `null` when they leave the normal path open. */
export function forkConfinementOf(
  routes: VirtualUpstreamRoutes | undefined,
): ForkConfinedUpstreams | null {
  return routes !== undefined && 'kind' in routes ? routes : null
}

export type VirtualUpstreamDecision =
  | { readonly kind: 'not_virtual' }
  | {
      readonly kind: 'dial'
      readonly key: string
      readonly upstream: VirtualUpstream
      /** A `fork_target` hop reaches a copy of the target, so the policy still judges it; a `host` one never leaves us. */
      readonly serves: 'host' | 'fork_target'
    }
  | {
      readonly kind: 'refused'
      readonly status: 403 | 421
      readonly code: string
      readonly reason: string
    }

/** The names of the host's own cross-site documents: `.invalid` (RFC 6761) never resolves, so only a proxy's map serves one. */
export const CROSS_SITE_VIRTUAL_HOST = { prefix: 'kovo-xs-', suffix: '.invalid' } as const

/** Whether `hostname` (normalized) is such a name: the host answers it itself, on a loopback port that is no target. */
export const isCrossSiteVirtualHost = (hostname: string): boolean =>
  hostname.startsWith(CROSS_SITE_VIRTUAL_HOST.prefix) &&
  hostname.endsWith(CROSS_SITE_VIRTUAL_HOST.suffix)

function bracketed(hostname: string): string {
  const bare = stripBracketsAndZone(hostname)
  return bare.includes(':') ? `[${bare}]` : bare
}

/** Canonical virtual-upstream key: lowercased `scheme://host:port` with the port always explicit. */
export function virtualUpstreamKey(
  protocol: 'http:' | 'https:',
  hostname: string,
  port: number,
): string {
  return `${protocol}//${bracketed(hostname.toLowerCase())}:${port}`
}

function refused(status: 403 | 421, code: string, reason: string): VirtualUpstreamDecision {
  return { kind: 'refused', status, code, reason }
}

/** A registered entry is dialable only as a loopback literal on a valid port; plain HTTP never tunnels. */
function invalidEntry(key: string, upstream: VirtualUpstream): string | null {
  if (upstream.host !== '127.0.0.1') return `virtual upstream ${key} must dial 127.0.0.1`
  if (!Number.isInteger(upstream.port) || upstream.port < 1 || upstream.port > 65_535)
    return `virtual upstream ${key} has an invalid port`
  if (key.startsWith('http:') && upstream.allowConnect)
    return `plain-HTTP virtual upstream ${key} may not allow CONNECT`
  return null
}

function hostnameOfKey(key: string): string | null {
  return URL.canParse(key) ? new URL(key).hostname.toLowerCase() : null
}

/** Any registered key naming `hostname` (under any scheme / port): such a name is never dialed by the normal path. */
function namesVirtualHost(map: VirtualUpstreamMap, hostname: string): boolean {
  const host = bracketed(hostname.toLowerCase())
  for (const key of map.keys()) if (hostnameOfKey(key) === host) return true
  return false
}

function hostHeaderMatches(hostHeader: string | undefined, authority: string): boolean {
  return hostHeader !== undefined && hostHeader.trim().toLowerCase() === authority.toLowerCase()
}

function decide(
  map: VirtualUpstreamMap,
  key: string,
  hostname: string,
  authorityMatches: boolean,
  tunnel: boolean,
): VirtualUpstreamDecision {
  const upstream = map.get(key)
  if (upstream === undefined) {
    return namesVirtualHost(map, hostname)
      ? refused(
          403,
          'virtual_upstream_port_mismatch',
          `${key} is not a registered virtual upstream.`,
        )
      : { kind: 'not_virtual' }
  }
  const invalid = invalidEntry(key, upstream)
  if (invalid !== null) return refused(403, 'virtual_upstream_invalid', invalid)
  if (!authorityMatches)
    return refused(421, 'virtual_upstream_misdirected', `Host header does not name ${key}.`)
  if (tunnel !== upstream.allowConnect)
    return refused(403, 'virtual_upstream_connect_denied', `${key} does not admit this transport.`)
  return { kind: 'dial', key, upstream, serves: 'host' }
}

/** `decideIn` over the table of `routes`; under a fork confinement, what its tables do not name is refused. */
function decideRoutes(
  routes: VirtualUpstreamRoutes | undefined,
  destination: string,
  decideIn: (map: VirtualUpstreamMap) => VirtualUpstreamDecision,
): VirtualUpstreamDecision {
  if (routes === undefined) return { kind: 'not_virtual' }
  if (!('kind' in routes)) return decideIn(routes)
  const fork = routes
  const target = decideIn(fork.upstreams)
  if (target.kind === 'dial') return { ...target, serves: 'fork_target' }
  const decision = target.kind === 'not_virtual' ? decideIn(fork.hostOwned) : target
  if (decision.kind !== 'not_virtual') return decision
  const reason = `${destination} is not served by lab fork ${fork.forkId}; no request was sent.`
  return refused(403, 'fork_origin_not_served', reason)
}

/** Absolute-form plain-HTTP proxy request: a virtual upstream is reached only as `http:` with a matching `Host`. */
export function decideVirtualHttpUpstream(
  routes: VirtualUpstreamRoutes | undefined,
  url: URL,
  hostHeader: string | undefined,
): VirtualUpstreamDecision {
  return decideRoutes(routes, url.origin, map => decideHttp(map, url, hostHeader))
}

function decideHttp(
  map: VirtualUpstreamMap,
  url: URL,
  hostHeader: string | undefined,
): VirtualUpstreamDecision {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return { kind: 'not_virtual' }
  const key = virtualUpstreamKey(url.protocol, url.hostname, urlDialPort(url))
  if (url.protocol === 'https:' && map.has(key))
    return refused(
      403,
      'virtual_upstream_connect_denied',
      `${key} is reached only through CONNECT.`,
    )
  return decide(map, key, url.hostname, hostHeaderMatches(hostHeader, url.host), false)
}

interface ConnectAuthority {
  readonly hostname: string
  readonly port: number
  readonly hostHeader: string
}

/** `CONNECT host:port`: only an `https:` virtual upstream admitting CONNECT tunnels, with a matching `Host` header. */
export function decideVirtualConnectUpstream(
  routes: VirtualUpstreamRoutes | undefined,
  authority: ConnectAuthority,
  hostHeader: string | undefined,
): VirtualUpstreamDecision {
  return decideRoutes(routes, authority.hostHeader, map =>
    decideConnect(map, authority, hostHeader),
  )
}

function decideConnect(
  map: VirtualUpstreamMap,
  authority: ConnectAuthority,
  hostHeader: string | undefined,
): VirtualUpstreamDecision {
  const key = virtualUpstreamKey('https:', authority.hostname, authority.port)
  if (!map.has(key) && map.has(virtualUpstreamKey('http:', authority.hostname, authority.port)))
    return refused(
      403,
      'virtual_upstream_connect_denied',
      `plain-HTTP ${authority.hostHeader} never tunnels.`,
    )
  // Chromium always sends `Host` on CONNECT: an absent or different one is misdirected (fail closed).
  return decide(
    map,
    key,
    authority.hostname,
    hostHeaderMatches(hostHeader, authority.hostHeader),
    true,
  )
}
