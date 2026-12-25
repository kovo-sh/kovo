/**
 * Where the target's sockets of one loopback proxy go (`layer: core`, pure): the live target itself, or the loopback
 * forwarder of ONE lab fork. Every check above the socket (scope, admission, custody, `Host`) reads the canonical URL
 * either way; the dial decides only which copy of the target answers.
 */
import type { RuntimeForkDial } from './kovo-scan-runtime-http.ts'

export type { EgressUniverse } from '../ids/exchange-universe.ts'

/** The loopback address a fork's port is bound on. */
export type LoopbackBind = '127.0.0.1' | '::1'

/**
 * The address a fork whose live origin names loopback host `hostname` (URL form) listens on; `null`: no such host. It is
 * the host's own bind, never a resolution: a fork published as `localhost` is dialed at `127.0.0.1` without DNS.
 */
export function loopbackBindOf(hostname: string): LoopbackBind | null {
  switch (hostname) {
    case '127.0.0.1':
    case 'localhost':
      return '127.0.0.1'
    case '[::1]':
      return '::1'
    default:
      return null
  }
}

/** One lab fork's forwarder, and the one canonical origin it serves (its `ws:` / `wss:` upgrades included). */
export interface ForkTargetDial {
  readonly kind: 'fork_forwarder'
  readonly forkId: string
  /** `http:` or `https:` on `127.0.0.1`, `[::1]` or `localhost`, with an explicit port. */
  readonly canonicalOrigin: string
  /** The forwarder under the canonical scheme: its host name is the one TLS checks the fork's certificate against. */
  readonly forwarderOrigin: string
  /** The canonical (and so the forwarder's) scheme: the forwarder relays bytes, so a TLS target's fork speaks TLS. */
  readonly scheme: 'http' | 'https'
  readonly physicalHost: LoopbackBind
  readonly physicalPort: number
}

export type LoopbackTargetDial = { readonly kind: 'canonical' } | ForkTargetDial

export const CANONICAL_TARGET_DIAL: LoopbackTargetDial = Object.freeze({ kind: 'canonical' })

interface LoopbackOrigin {
  readonly url: URL
  readonly scheme: ForkTargetDial['scheme']
  readonly bind: LoopbackBind
}

/** `raw` as an HTTP(S) origin on a loopback host with an explicit port; `null` when it is none. */
function loopbackOriginOf(raw: string): LoopbackOrigin | null {
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  const bind = loopbackBindOf(url.hostname)
  if (bind === null || url.port === '') return null
  if (url.protocol === 'http:') return { url, scheme: 'http', bind }
  return url.protocol === 'https:' ? { url, scheme: 'https', bind } : null
}

/** Whether a fork's forwarder could ever serve `origin`: a page there needs it before any fork is checked out. */
export const forkServableOrigin = (origin: string): boolean => literalLoopbackHttp(origin) !== null

/**
 * `dial` as a validated, frozen target dial. A fork answers under its target's own scheme and host name
 * (`lab-fork-origin.ts`) or on `127.0.0.1`. `null` when the dial names no fork, either end is no loopback origin, the
 * forwarder is spelled any other way, or it is the canonical origin's own socket. A caller refuses on `null`; it never
 * falls back to the live target.
 */
export function createLoopbackTargetDial(dial: RuntimeForkDial): ForkTargetDial | null {
  const forwarder = loopbackOriginOf(dial.loopbackOrigin)
  const canonical = loopbackOriginOf(dial.canonicalOrigin)
  if (dial.forkId.trim() === '' || forwarder === null || canonical === null) return null
  const { hostname, port, origin } = forwarder.url
  if (forwarder.scheme !== canonical.scheme) return null
  if (hostname !== canonical.url.hostname && hostname !== '127.0.0.1') return null
  if (forwarder.bind === canonical.bind && port === canonical.url.port) return null
  return Object.freeze({
    kind: 'fork_forwarder',
    forkId: dial.forkId,
    canonicalOrigin: canonical.url.origin,
    forwarderOrigin: origin,
    scheme: canonical.scheme,
    physicalHost: forwarder.bind,
    physicalPort: Number(port),
  })
}
