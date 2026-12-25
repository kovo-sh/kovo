/**
 * Where the loopback proxy's requests go (`boundary/egress`): the authority a CONNECT names, and the one lab fork a
 * fork-bound proxy serves. Pure, zero I/O.
 */
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { urlDialPort } from './gateway-http1.ts'
import { virtualUpstreamKey, type ForkConfinedUpstreams } from './gateway-virtual-upstream.ts'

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

/** `dial` as a validated target; `null` when it names no `http://127.0.0.1:<port>` forwarder or no HTTP(S) origin. */
export function forkDialContextOf(dial: RuntimeForkDial): ForkDialContext | null {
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
 * gateway itself. The forwarder speaks plain HTTP, so no CONNECT tunnel reaches it (an `https:` canonical is refused).
 */
export function forkVirtualUpstreamsOf(fork: ForkDialContext): ForkConfinedUpstreams {
  const { protocol, origin } = fork.canonical
  const canonical = new URL(origin)
  const key = virtualUpstreamKey(protocol, canonical.hostname, urlDialPort(canonical))
  const upstream = { host: fork.physicalHost, port: fork.physicalPort, allowConnect: false }
  return { kind: 'fork_confined', forkId: fork.forkId, upstreams: new Map([[key, upstream]]) }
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
