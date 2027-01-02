/**
 * Pure helpers of the broker's JWT auth mutations (`applyAuthMutationIfNeeded`): where a persona's JWT rides, the
 * compact-segment JSON codec, the signature flip and the `jku` / `x5u` canary URL guard.
 */
import { bearerToken68 } from '../../core/http/auth-credentials.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { DerivedJwsCarrier } from '../../core/ports/host-derived-jws.ts'
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import { isIpLiteralHost } from '../../public-suffix.ts'
import { EgressGateway } from '../egress/gateway.ts'
import type { BrokerOptions } from './broker.ts'
import { parseCookieHeaderPairs } from './broker-jar-cookies.ts'
import { hasDestructiveContent } from './request-admission.ts'

// CanaryBroker callback (`/c/<token>`) and per-token readback (`/r/<token>`, `/r/<token>.json`) endpoints.
const canaryUrlRegex = /^\/(?:c\/kovo-canary-[a-f0-9]{32}|r\/kovo-canary-[a-f0-9]{32}(?:\.json)?)$/i

/** The JWT a persona's headers carry: its place, the header that holds it, and the token. */
interface PersonaJwt {
  readonly carrier: DerivedJwsCarrier
  readonly headerKey: string
  readonly headerValue: string
  readonly token: string
}

/** A persona's JWT: its `Authorization: Bearer` token, else the first cookie that is one (`null`: it has none). */
export function personaJwtOf(headers: NonNullable<HeaderBag>): PersonaJwt | null {
  const entries = Object.entries(headers)
  for (const [headerKey, headerValue] of entries) {
    const token = headerKey.toLowerCase() === 'authorization' ? bearerToken68(headerValue) : null
    if (token !== null && token.split('.').length === 3)
      return { carrier: { kind: 'authorization_bearer' }, headerKey, headerValue, token }
  }
  for (const [headerKey, headerValue] of entries) {
    if (headerKey.toLowerCase() !== 'cookie') continue
    for (const [name, token] of parseCookieHeaderPairs(headerValue))
      if (token.split('.').length === 3 && token.startsWith('eyJ'))
        return { carrier: { kind: 'cookie', name }, headerKey, headerValue, token }
  }
  return null
}

/** The header value `held` was found in, with `token` in the place of its JWT. */
export function headerWithJwt(held: PersonaJwt, token: string): string {
  if (held.carrier.kind === 'authorization_bearer') return `Bearer ${token}`
  const pairs = parseCookieHeaderPairs(held.headerValue)
  pairs.set(held.carrier.name, token)
  return [...pairs].map(([name, value]) => `${name}=${value}`).join('; ')
}

/**
 * The signature with one bit of its last decoded byte flipped. Changing the last base64url character instead may only
 * touch padding bits, which decode to the same signature.
 */
export function flippedSignature(signature: string, deny: (reason: string) => never): string {
  const bytes = Buffer.from(signature, 'base64url')
  if (bytes.length === 0)
    deny("bad_sig requires a signed JWT; this persona's token has no signature.")
  const last = bytes.length - 1
  bytes.writeUInt8(bytes.readUInt8(last) ^ 1, last)
  return bytes.toString('base64url')
}

export function decodeJwtSegmentJson(seg: string): Record<string, unknown> | null {
  try {
    const raw = Buffer.from(seg, 'base64url').toString('utf8')
    const parsed = JSON.parse(raw) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    return parsed as Record<string, unknown>
  } catch {
    return null
  }
}

export function encodeJwtJson(obj: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url')
}

/** `jku_x5u_canary` URL guard: http(s) CanaryBroker endpoint only, no metadata / private / local targets. */
export function assertJkuCanaryUrlAllowed(
  canaryUrl: string,
  prepared: { readonly localLab: boolean },
  cb: BrokerOptions['canaryBroker'],
  deny: (reason: string) => never,
): void {
  if (/[\r\n\0]/.test(canaryUrl) || hasDestructiveContent(canaryUrl)) {
    deny('jku_x5u_canary URL rejected.')
  }
  let parsedCanary: URL
  try {
    parsedCanary = new URL(canaryUrl)
  } catch {
    deny('jku_x5u_canary URL is malformed.')
  }
  if (parsedCanary.protocol !== 'http:' && parsedCanary.protocol !== 'https:') {
    deny('jku_x5u_canary URL must use http: or https: protocol.')
  }
  if (parsedCanary.search || parsedCanary.hash || parsedCanary.username || parsedCanary.password) {
    deny('jku_x5u_canary URL must not contain query, fragment, or userinfo.')
  }
  if (!canaryUrlRegex.test(parsedCanary.pathname)) {
    deny('jku_x5u_canary URL must target a Kovo CanaryBroker endpoint.')
  }
  const canaryHost = stripBracketsAndZone(parsedCanary.hostname).toLowerCase()
  const canaryAddrClass = EgressGateway.classifyDetailedAddress(canaryHost)
  if (
    canaryAddrClass === 'metadata_or_link_local' ||
    canaryHost === 'metadata.google.internal' ||
    canaryHost === 'metadata.goog'
  ) {
    deny('jku_x5u_canary URL cannot target cloud metadata or link-local endpoints.')
  }
  if (isIpLiteralHost(canaryHost)) {
    if (!prepared.localLab && canaryAddrClass !== 'public') {
      deny('jku_x5u_canary URL cannot target private or loopback IPs on public projects.')
    }
  } else if (
    !prepared.localLab &&
    (canaryHost === 'localhost' ||
      canaryHost.endsWith('.localhost') ||
      canaryHost.endsWith('.local') ||
      canaryHost.endsWith('.internal'))
  ) {
    deny('jku_x5u_canary URL cannot target local/internal hostnames on public projects.')
  }
  if (cb) {
    const info = cb.listenerInfo()
    const allowedOrigins = new Set<string>()
    for (const base of [info.effectiveBaseUrl, info.localBaseUrl, info.publicBaseUrl]) {
      if (base) {
        try {
          allowedOrigins.add(new URL(base).origin)
        } catch {
          /* ignore */
        }
      }
    }
    if (allowedOrigins.size > 0 && !allowedOrigins.has(parsedCanary.origin)) {
      deny('jku_x5u_canary URL origin does not match the active Kovo CanaryBroker.')
    }
  }
}
