/**
 * Core-owned host-literal / lab-origin predicates for the target load policy (`target-load-policy.ts`) and the egress /
 * transport boundary.
 *
 * They sit in the `core` layer so `core` callers never import upward from boundary (`boundary/egress/**`); boundary
 * modules import this file directly, keeping one canonical definition.
 *
 * Zero I/O, zero module-level mutable state.
 */
import ipaddr from 'ipaddr.js'

/** Strip IPv6 literal brackets and any `%zone` suffix from a host or address. */
export function stripBracketsAndZone(address: string): string {
  const bare = address.trim().replace(/^\[|\]$/g, '')
  const zoneIdx = bare.indexOf('%')
  return zoneIdx >= 0 ? bare.slice(0, zoneIdx) : bare
}

/** True for `localhost` and any loopback IP literal (`127.0.0.0/8`, `::1`, IPv4-mapped loopback). */
export function isLoopbackLiteral(host: string): boolean {
  const bare = stripBracketsAndZone(host)
  if (!bare) return false
  if (bare.toLowerCase() === 'localhost') return true
  if (!ipaddr.isValid(bare)) return false
  return ipaddr.process(bare).range() === 'loopback'
}

/**
 * Cloud metadata endpoints (AWS/GCP/Azure/DigitalOcean IMDS, AWS ECS task metadata, Alibaba Cloud, AWS IPv6 IMDS).
 * Mirrors `CLOUD_METADATA_IPS` in `boundary/egress/gateway-address.ts` for core-layer callers.
 */
// @syntactic-regex: wire-grammar IPv4 / IPv6 cloud-metadata address literals — wire addresses, not a semantic wordlist
const CLOUD_METADATA_LITERALS: ReadonlySet<string> = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'fd00:ec2::254',
])

/** Address class of a strict IP literal; `range` is the `ipaddr.js` special-range name (`unicast` when none). */
export interface IpRange {
  readonly kind: 'ipv4' | 'ipv6'
  readonly range: string
  /** True for a cloud metadata endpoint, including its IPv4-mapped IPv6 spelling. */
  readonly isMetadata: boolean
  /** Network-order address bytes (4 for IPv4, 16 for IPv6). */
  readonly bytes: readonly number[]
  /** The embedded IPv4 class of an IPv4-mapped IPv6 literal (`::ffff:a.b.c.d`), else `null`. */
  readonly embeddedIpv4: IpRange | null
}

function ipRangeOfAddress(ip: ipaddr.IPv4 | ipaddr.IPv6): IpRange {
  const unmapped = ip.kind() === 'ipv6' && (ip as ipaddr.IPv6).isIPv4MappedAddress()
  const embeddedIpv4 = unmapped ? ipRangeOfAddress((ip as ipaddr.IPv6).toIPv4Address()) : null
  return {
    kind: ip.kind(),
    range: ip.range(),
    isMetadata: embeddedIpv4?.isMetadata ?? CLOUD_METADATA_LITERALS.has(ip.toString()),
    bytes: ip.toByteArray(),
    embeddedIpv4,
  }
}

/**
 * Classify an IP literal (surrounding whitespace trimmed). IPv4 must be strict four-part decimal (`127.1`, `1..2.3`,
 * `0x7f.0.0.1`, `010.0.0.1` rejected) with no brackets or `%zone`; IPv6 may be bracketed and carry a `%zone` suffix.
 * Returns `null` for anything that is not such a literal (hostnames included).
 */
export function ipRangeOf(literal: string): IpRange | null {
  const trimmed = literal.trim()
  const bare = stripBracketsAndZone(trimmed)
  if (!bare) return null
  if (ipaddr.IPv4.isValidFourPartDecimal(bare)) {
    return bare === trimmed ? ipRangeOfAddress(ipaddr.IPv4.parse(bare)) : null
  }
  return ipaddr.IPv6.isValid(bare) ? ipRangeOfAddress(ipaddr.IPv6.parse(bare)) : null
}

declare const validatedIpLiteralBrand: unique symbol

/**
 * A strict IP literal that passed {@link ipRangeOf}: `ip` is the canonical `ipaddr.js` spelling (no brackets / zone),
 * `zoned` records whether the raw literal carried an IPv6 `%zone` scope (which has no wire form). Only
 * {@link toValidatedIpLiteral} mints the brand, so a raw `string` can never reach an IP-consuming helper unchecked.
 */
export type ValidatedIpLiteral = IpRange & {
  readonly ip: string
  readonly zoned: boolean
  readonly [validatedIpLiteralBrand]: true
}

/** Validate an IP literal under the {@link ipRangeOf} grammar; `null` for hostnames and malformed literals. */
export function toValidatedIpLiteral(raw: string): ValidatedIpLiteral | null {
  const range = ipRangeOf(raw)
  if (!range) return null
  const ip = stripBracketsAndZone(raw)
  const canonical =
    range.kind === 'ipv4' ? ipaddr.IPv4.parse(ip).toString() : ipaddr.IPv6.parse(ip).toString()
  const literal = { ...range, ip: canonical, zoned: raw.includes('%') }
  return literal as ValidatedIpLiteral
}

declare const canonicalOriginBrand: unique symbol

/** A lowercased WHATWG serialized origin (`scheme://host[:non-default-port]`) of an `http(s)` / `ws(s)` URL. */
export type CanonicalOrigin = string & { readonly [canonicalOriginBrand]: true }

// @syntactic-regex: wire-grammar WHATWG URL special schemes with a tuple origin — not a semantic wordlist
const ORIGIN_SCHEMES: ReadonlySet<string> = new Set(['http:', 'https:', 'ws:', 'wss:'])

/**
 * Canonicalize a URL or origin to its serialized origin: scheme and host lowercased, default port elided, path /
 * query / fragment / userinfo dropped. `null` for malformed input and opaque-origin schemes (`file:`, `data:`, …).
 */
export function toCanonicalOrigin(raw: string): CanonicalOrigin | null {
  let url: URL
  try {
    url = new URL(raw.trim())
  } catch {
    return null
  }
  if (!ORIGIN_SCHEMES.has(url.protocol) || !url.hostname) return null
  return url.origin.toLowerCase() as CanonicalOrigin
}

/** Whether `value` is already spelled as {@link toCanonicalOrigin} spells it. */
export const isCanonicalOrigin = (value: unknown): value is CanonicalOrigin =>
  typeof value === 'string' && toCanonicalOrigin(value) === value

/** Canonicalize an origin the host already parsed and admitted; throws (fail closed) when it has no canonical form. */
export function requireCanonicalOrigin(raw: string): CanonicalOrigin {
  const origin = toCanonicalOrigin(raw)
  if (origin === null) throw new TypeError('Expected a URL origin with an http(s) or ws(s) scheme.')
  return origin
}

/**
 * Ask a branded-origin admission predicate about a raw string, fail closed: malformed input, an opaque origin, or a URL
 * that carries userinfo is never admitted (canonicalizing would silently drop the userinfo).
 */
export function whenCanonicalOrigin(
  admits: (origin: CanonicalOrigin) => boolean,
): (raw: string) => boolean {
  return raw => {
    const url = URL.parse(raw)
    if (url === null || url.username || url.password) return false
    const origin = toCanonicalOrigin(url.origin)
    return origin !== null && admits(origin)
  }
}

/**
 * A lab's secure address: `<service>.<app>-<8 hex digits>.localhost`, in lowercase. The browser takes `*.localhost` for a
 * secure origin over plain HTTP, and Docker leads this one to the service's container. `kovo lab boot` makes both parts of
 * a to z, digits and hyphens; a name of another alphabet, which a URL writes as `xn--…`, is none of its. Exported for the
 * script that asks it inside a page (`launch.ts`); a caller here asks {@link secureLabAppOf}.
 */
export const LAB_HOST =
  // @syntactic-regex: wire-grammar RFC 1123 labels of the one host name `kovo lab boot` gives a service
  /^(?!xn--)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.((?!xn--)[a-z0-9][a-z0-9-]*-[0-9a-f]{8})\.localhost$/

/**
 * The `<app>-<8 hex digits>` of a lab's secure host name (URL form: lowercase, no trailing dot), or `null` for any other
 * name.
 */
export function secureLabAppOf(hostname: string): string | null {
  return LAB_HOST.exec(hostname)?.[1] ?? null
}

const isProjectHash = (part: string): boolean =>
  part.length === 8 && [...part].every(char => '0123456789abcdef'.includes(char))

/**
 * The `<app>-<8 hex digits>` of every lab `hostname` (URL form) can name: of its secure name, or of a container's one-label
 * name, `<app>-<8 hex digits>-<service>`, which may be read in more than one way. Empty: no lab's name. Whether a name is a
 * lab's is asked in this file and nowhere else.
 */
export function labAppsOf(hostname: string): readonly string[] {
  const secure = secureLabAppOf(hostname)
  if (secure !== null) return [secure]
  if (hostname.includes('.') || hostname.startsWith('xn--')) return []
  const parts = hostname.split('-')
  return parts.flatMap((part, at) =>
    at > 0 && at < parts.length - 1 && isProjectHash(part)
      ? [parts.slice(0, at + 1).join('-')]
      : [],
  )
}

/**
 * Zero-trust origin binding for local-lab auto-approval (invariant: a project labeled
 * `local-lab` must still never auto-approve probes against an external hostname).
 *
 * Accepted: loopback (127.0.0.0/8, localhost, ::1), single-label Docker/LabRunner service aliases
 * such as `app` or `kovo-lab-web-1a2b3c4d5e`, and a lab's secure name ({@link secureLabAppOf}).
 *
 * Rejected: public hostnames (`EVIL.example.com`), any other `*.localhost` name, public IPs, RFC1918 addresses (a
 * private-LAN address may be a company's own staging or production server), link-local/metadata addresses
 * (169.254.0.0/16, fe80::/10), unspecified/other special-use ranges.
 */
export function isLocalLabAutoApprovalOrigin(origin: string): boolean {
  let url: URL
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(origin) ? origin : `http://${origin}`)
  } catch {
    return false
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
  if (url.username || url.password) return false
  const host = url.hostname.toLowerCase()
  if (!host) return false
  if (host === 'localhost') return true

  const ip = ipRangeOf(host)
  // Loopback only: `127.0.0.0/8` and `::1` (never an IPv4-mapped spelling). A lab container goes by its name.
  if (ip) return ip.range === 'loopback'
  if (host.includes(':')) return false
  if (secureLabAppOf(host) !== null) return true

  // Single-label hostname: Docker network alias / LabRunner container name. These are only
  // resolvable on the isolated lab network, never a public FQDN.
  return !host.includes('.') && /^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?$/.test(host)
}
