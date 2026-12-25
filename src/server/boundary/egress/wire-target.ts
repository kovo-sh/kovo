/**
 * Where the loopback proxy's requests go (`boundary/egress`): the authority a CONNECT names, the one lab fork a
 * fork-bound proxy serves, and the policy of a proxy that serves one exact origin. Pure, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { urlDialPort } from './gateway-http1.ts'
import type { LoopbackProxyPolicy } from './gateway.ts'
import {
  virtualUpstreamKey,
  type ForkConfinedUpstreams,
  type VirtualUpstreamMap,
  type VirtualUpstreamRoutes,
} from './gateway-virtual-upstream.ts'

/** The one loopback address a host fork forwarder listens on. */
const FORWARDER_HOST = '127.0.0.1'

/** One lab fork as a dial target: requests keep `canonical`'s URL and `Host`; only the socket goes to the forwarder. */
export interface ForkDialContext {
  readonly kind: 'fork_loopback'
  readonly forkId: string
  readonly canonical: { readonly protocol: 'http:' | 'https:'; readonly origin: string }
  readonly physicalHost: typeof FORWARDER_HOST
  readonly physicalPort: number
}

/** `dial` as a validated target; `null` when it names no fork, no `http://127.0.0.1:<port>` forwarder or no HTTP(S) origin. */
export function forkDialContextOf(dial: RuntimeForkDial): ForkDialContext | null {
  if (dial.forkId.trim() === '') return null
  if (!URL.canParse(dial.loopbackOrigin) || !URL.canParse(dial.canonicalOrigin)) return null
  const forwarder = new URL(dial.loopbackOrigin)
  const { protocol, origin } = new URL(dial.canonicalOrigin)
  if (forwarder.protocol !== 'http:' || forwarder.hostname !== FORWARDER_HOST) return null
  if (forwarder.port === '' || (protocol !== 'http:' && protocol !== 'https:')) return null
  return {
    kind: 'fork_loopback',
    forkId: dial.forkId,
    canonical: { protocol, origin },
    physicalHost: FORWARDER_HOST,
    physicalPort: Number(forwarder.port),
  }
}

/**
 * The proxy routes of `fork`: its canonical origin dials the forwarder, and every other destination is refused by the
 * gateway itself, but for the host's own servers (`hostOwned`). The forwarder speaks plain HTTP, so no CONNECT tunnel
 * reaches it (an `https:` canonical and a page's `ws://` socket are refused).
 */
export function forkVirtualUpstreamsOf(
  fork: ForkDialContext,
  hostOwned: VirtualUpstreamMap = new Map(),
): ForkConfinedUpstreams {
  const { protocol, origin } = fork.canonical
  const canonical = new URL(origin)
  const key = virtualUpstreamKey(protocol, canonical.hostname, urlDialPort(canonical))
  const upstream = { host: fork.physicalHost, port: fork.physicalPort, allowConnect: false }
  const upstreams = new Map([[key, upstream]])
  return { kind: 'fork_confined', forkId: fork.forkId, upstreams, hostOwned }
}

/**
 * The proxy routes of a browser on `universe`: `hostOwned` beside the live target's normal path, or beside one lab fork
 * and nothing else. A fork dial that names no forwarder throws: it never falls back to the live target.
 */
export function browserRoutesIn(
  universe: LoginUniverse,
  hostOwned: VirtualUpstreamMap,
): VirtualUpstreamRoutes {
  switch (universe.kind) {
    case 'canonical':
      return hostOwned
    case 'fork': {
      const fork = forkDialContextOf(universe.dial)
      if (fork === null)
        throw new Error(`fork_dial_invalid: lab fork ${universe.dial.forkId} has no forwarder.`)
      return forkVirtualUpstreamsOf(fork, hostOwned)
    }
    default:
      return assertNever(universe, 'LoginUniverse')
  }
}

/**
 * The policy of a proxy that serves exactly `target`'s origin: plain HTTP and loopback / local-lab dials for it alone,
 * CONNECT only to its host:port. The gateway's own SSRF / DNS-pinning checks refuse every other origin (sibling ports
 * and names rebinding to loopback included). `admitForward` is its caller's own judgement of every hop to `target`.
 */
export function exactOriginProxyPolicy(
  target: URL,
  admitForward: LoopbackProxyPolicy['admitForward'],
): LoopbackProxyPolicy {
  const { origin } = target
  const port = urlDialPort(target)
  return {
    allowLocalLab: true,
    allowLoopbackOrigin: o => o === origin,
    allowLocalLabOrigin: o => o === origin,
    allowOrigin: o => o === origin || { allowed: false, reason: `proxy admits only ${origin}` },
    allowConnectPort: (p, host) => p === port && host === target.hostname,
    admitForward,
  }
}

/** The authority of one `CONNECT`, with the origin it stands for under each scheme. */
export interface ConnectTarget {
  readonly hostname: string
  readonly port: number
  readonly hostHeader: string
  readonly secureOrigin: string
  /** The `http:` origin at the SAME port, which `ws://` tunnels are granted by. */
  readonly plaintextOrigin: string
}

/**
 * The `http:` origin at the port `secure` dials. Swapping only the scheme would turn an unsaid 443 into 80, so a grant
 * for port 80 would admit a tunnel to 443.
 */
export function plaintextTwinOrigin(secure: URL): string {
  const url = new URL(secure.href)
  const port = urlDialPort(secure)
  url.protocol = 'http:'
  url.port = String(port)
  return url.origin
}

function connectTarget(hostname: string, host: string, rawPort: string): ConnectTarget | null {
  const port = Number(rawPort)
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return null
  const hostHeader = `${host}:${port}`
  if (!URL.canParse(`https://${hostHeader}`)) return null
  const secure = new URL(`https://${hostHeader}`)
  const plaintextOrigin = plaintextTwinOrigin(secure)
  return { hostname, port, hostHeader, secureOrigin: secure.origin, plaintextOrigin }
}

/** Parse a CONNECT request target (RFC 9110 §9.3.6 `host:port`); `null` when it is none. */
export function parseConnectAuthority(rawAuthority: string): ConnectTarget | null {
  const trimmed = rawAuthority.trim()
  if (!trimmed || /[\s/@\\]/.test(trimmed)) return null
  if (trimmed.startsWith('[')) {
    const closeBracket = trimmed.indexOf(']')
    if (closeBracket <= 1 || trimmed[closeBracket + 1] !== ':') return null
    const host = trimmed.slice(0, closeBracket + 1)
    return connectTarget(host.slice(1, -1), host, trimmed.slice(closeBracket + 2))
  }
  const colonIdx = trimmed.lastIndexOf(':')
  if (colonIdx <= 0) return null
  const hostname = trimmed.slice(0, colonIdx)
  return connectTarget(hostname, hostname, trimmed.slice(colonIdx + 1))
}
