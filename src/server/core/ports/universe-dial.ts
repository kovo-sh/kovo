/**
 * Where the target's sockets of one loopback proxy go (`layer: core`, pure): the live target itself, or the loopback
 * forwarder of ONE lab fork. Every check above the socket (scope, admission, custody, `Host`) reads the canonical URL
 * either way; the dial decides only which copy of the target answers.
 */
import type { RuntimeForkDial } from './kovo-scan-runtime-http.ts'

export type { EgressUniverse } from '../ids/exchange-universe.ts'

/** The one loopback address a host fork forwarder listens on. */
const FORWARDER_HOST = '127.0.0.1'

/** One lab fork's forwarder, and the one canonical origin it serves over plain HTTP (`ws:` upgrades included). */
export interface ForkTargetDial {
  readonly kind: 'fork_forwarder'
  readonly forkId: string
  /** `http://127.0.0.1:<port>` or `http://[::1]:<port>`: a DNS name's resolution is not attested. */
  readonly canonicalOrigin: string
  readonly physicalHost: typeof FORWARDER_HOST
  readonly physicalPort: number
}

export type LoopbackTargetDial = { readonly kind: 'canonical' } | ForkTargetDial

export const CANONICAL_TARGET_DIAL: LoopbackTargetDial = Object.freeze({ kind: 'canonical' })

/** `raw` as a plain-HTTP literal loopback origin with an explicit port; `null` when it is none (`https:` included). */
function literalLoopbackHttp(raw: string): URL | null {
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  const literal = url.hostname === FORWARDER_HOST || url.hostname === '[::1]'
  return url.protocol === 'http:' && literal && url.port !== '' ? url : null
}

/**
 * `dial` as a validated, frozen target dial; `null` when it names no fork, no `http://127.0.0.1:<port>` forwarder, no
 * literal loopback `http:` canonical origin (no forwarder speaks TLS), or the canonical origin as its own forwarder. A
 * caller refuses on `null`; it never falls back to the live target.
 */
export function createLoopbackTargetDial(dial: RuntimeForkDial): ForkTargetDial | null {
  const forwarder = literalLoopbackHttp(dial.loopbackOrigin)
  const canonical = literalLoopbackHttp(dial.canonicalOrigin)
  if (dial.forkId.trim() === '' || forwarder === null || canonical === null) return null
  if (forwarder.hostname !== FORWARDER_HOST || forwarder.origin === canonical.origin) return null
  return Object.freeze({
    kind: 'fork_forwarder',
    forkId: dial.forkId,
    canonicalOrigin: canonical.origin,
    physicalHost: FORWARDER_HOST,
    physicalPort: Number(forwarder.port),
  })
}
