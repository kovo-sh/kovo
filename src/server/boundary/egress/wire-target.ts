/**
 * Where the loopback proxy's requests go (`boundary/egress`): the authority a CONNECT names, the routes of a
 * browser on the live target or in one lab fork, and the policy of a proxy that serves one exact origin. Pure, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import {
  stripBracketsAndZone,
  requireCanonicalOrigin,
  type CanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import { CANONICAL_TARGET_DIAL, createLoopbackTargetDial } from '../../core/ports/universe-dial.ts'
import { urlDialPort } from './gateway-http1.ts'
import type { VirtualUpstreamMap } from './gateway-virtual-upstream.ts'
import type { LoopbackProxyPolicy } from './gateway.ts'

/** What a browser's proxy reaches: the copy of the target it dials, and the host's own servers beside it. */
export type LoopbackRoutes = Required<Pick<LoopbackProxyPolicy, 'targetDial' | 'virtualUpstreams'>>

/**
 * The proxy routes of a browser on `universe`: `hostOwned` beside the live target, or beside one lab fork and nothing
 * else. A fork dial that names no forwarder throws: it never falls back to the live target.
 */
export function browserRoutesIn(
  universe: LoginUniverse,
  hostOwned: VirtualUpstreamMap,
): LoopbackRoutes {
  switch (universe.kind) {
    case 'canonical':
      return { targetDial: CANONICAL_TARGET_DIAL, virtualUpstreams: hostOwned }
    case 'fork': {
      const fork = createLoopbackTargetDial(universe.dial)
      if (fork === null)
        throw new Error(
          `fork_dial_invalid: lab fork ${universe.dial.forkId} has no loopback forwarder for its target.`,
        )
      return { targetDial: fork, virtualUpstreams: hostOwned }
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
  const connectHost = stripBracketsAndZone(target.hostname) // a CONNECT names an IPv6 literal bare
  return {
    targetDial: CANONICAL_TARGET_DIAL,
    allowLocalLab: true,
    allowLoopbackOrigin: o => o === origin,
    allowLocalLabOrigin: o => o === origin,
    labTargetOrigin: o => o === origin,
    allowOrigin: o => o === origin || { allowed: false, reason: `proxy admits only ${origin}` },
    allowConnectPort: (p, host) => p === port && host === connectHost,
    admitForward,
  }
}

/** The authority of one `CONNECT`, with the origin it stands for under each scheme. */
export interface ConnectTarget {
  readonly hostname: string
  readonly port: number
  readonly hostHeader: string
  readonly secureOrigin: CanonicalOrigin
  /** The `http:` origin at the SAME port, which `ws://` tunnels are granted by. */
  readonly plaintextOrigin: CanonicalOrigin
}

/**
 * The `http:` origin at the port `secure` dials. Swapping only the scheme would turn an unsaid 443 into 80, so a grant
 * for port 80 would admit a tunnel to 443.
 */
export function plaintextTwinOrigin(secure: URL): CanonicalOrigin {
  const url = new URL(secure.href)
  const port = urlDialPort(secure)
  url.protocol = 'http:'
  url.port = String(port)
  return requireCanonicalOrigin(url.origin)
}

function connectTarget(hostname: string, host: string, rawPort: string): ConnectTarget | null {
  const port = Number(rawPort)
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return null
  const hostHeader = `${host}:${port}`
  if (!URL.canParse(`https://${hostHeader}`)) return null
  const secure = new URL(`https://${hostHeader}`)
  const plaintextOrigin = plaintextTwinOrigin(secure)
  return {
    hostname,
    port,
    hostHeader,
    secureOrigin: requireCanonicalOrigin(secure.origin),
    plaintextOrigin,
  }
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
