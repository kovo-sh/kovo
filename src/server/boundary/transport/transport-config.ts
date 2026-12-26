/**
 * Transport configuration for the RequestBroker Layer-1 transport (split from `transport.ts`):
 * header profiles, the shared request header section, egress proxy parsing and mTLS material loading. All parsing fails closed.
 */
import { readFileSync, statSync } from 'node:fs'
import ipaddr from 'ipaddr.js'
import { FIELD_VALUE_CTL_RE, hasFieldValueCtl, isHttpToken } from '../../core/http/field-syntax.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { PROFILE_FORBIDDEN } from '../../core/http/hop-by-hop.ts'
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import { isMetadataOrLinkLocalAddress } from '../egress/gateway.ts'
import type { LowerCaseHeaders } from '../egress/wire-header-value.ts'
import { TransportConfigError } from '../egress/wire-stream.ts'
import type { EgressProxy, MtlsMaterial } from '../egress/wire-stream.ts'

export { TransportConfigError } from '../egress/wire-stream.ts'
export type { EgressProxy, MtlsMaterial } from '../egress/wire-stream.ts'

// ---------------------------------------------------------------------------
// Configuration (all fail-closed)
// ---------------------------------------------------------------------------

export type HeaderProfile = {
  userAgent?: string
  headers: Record<string, string>
}

export type TransportConfig = {
  http2: boolean
  proxy?: EgressProxy
  mtls?: MtlsMaterial
  headerProfile?: HeaderProfile
  /** Maximum pooled HTTP/2 sessions (LRU-evicted). */
  http2MaxSessions?: number
}

/** Legacy name for the core field-value CR/LF/NUL grammar (`transport.ts` facade); new callers use `hasFieldValueCtl`. */
export { FIELD_VALUE_CTL_RE as crlf }

export function canonicalizeUniqueHeaders(headers: HeaderBag, source: string): LowerCaseHeaders {
  const out = Object.create(null) as LowerCaseHeaders
  for (const [name, value] of Object.entries(headers ?? {})) {
    if (!isHttpToken(name) || hasFieldValueCtl(value)) {
      throw new TransportConfigError(`${source} contains an invalid header name or value`)
    }
    const lower = name.toLowerCase()
    if (Object.hasOwn(out, lower)) {
      throw new TransportConfigError(
        `${source} contains duplicate case-insensitive header ${lower}`,
      )
    }
    out[lower] = value
  }
  return out
}

function assertHeaderValue(name: string, value: string): void {
  if (!isHttpToken(name) || hasFieldValueCtl(value)) {
    throw new TransportConfigError(
      `header profile entry ${JSON.stringify(name)} contains invalid syntax`,
    )
  }
  if (PROFILE_FORBIDDEN.has(name.toLowerCase())) {
    throw new TransportConfigError(`header profile may not set transport-managed header ${name}`)
  }
}

export function parseBooleanFlag(raw: string | undefined, name: string): boolean | undefined {
  if (raw === undefined || raw === '') return undefined
  if (raw === '1' || raw.toLowerCase() === 'true') return true
  if (raw === '0' || raw.toLowerCase() === 'false') return false
  throw new TransportConfigError(`${name} must be 0 or 1 (got ${JSON.stringify(raw)})`)
}

export function parseHeaderProfileFile(path: string): HeaderProfile {
  let raw: string
  try {
    if (!statSync(path).isFile()) throw new Error('not a regular file')
    raw = readFileSync(path, 'utf8')
  } catch (err) {
    throw new TransportConfigError(`KOVO_UA_PROFILE could not be read: ${(err as Error).message}`)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    throw new TransportConfigError(`KOVO_UA_PROFILE is not valid JSON: ${(err as Error).message}`)
  }
  return normalizeHeaderProfile(parsed, 'KOVO_UA_PROFILE')
}

export function normalizeHeaderProfile(value: unknown, source: string): HeaderProfile {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TransportConfigError(`${source} must be an object`)
  }
  const record = value as Record<string, unknown>
  const profile: HeaderProfile = { headers: {} }
  let headerDisplayNames: Record<string, string> | undefined
  if (record.userAgent !== undefined) {
    if (typeof record.userAgent !== 'string' || record.userAgent.trim() === '') {
      throw new TransportConfigError(`${source}.userAgent must be a non-empty string`)
    }
    if (hasFieldValueCtl(record.userAgent))
      throw new TransportConfigError(`${source}.userAgent contains CR/LF/NUL`)
    profile.userAgent = record.userAgent
  }
  const headers = record.headers === undefined ? {} : record.headers
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    throw new TransportConfigError(`${source}.headers must be an object`)
  }
  for (const [name, raw] of Object.entries(headers as Record<string, unknown>)) {
    if (typeof raw !== 'string')
      throw new TransportConfigError(`${source}.headers.${name} must be a string`)
    assertHeaderValue(name, raw)
    profile.headers[name] = raw
    ;(headerDisplayNames ??= {})[name.toLowerCase()] = name
  }
  // Flat profile files are also accepted (e.g. { "userAgent": "...", "Accept-Language": "en" }).
  for (const [name, raw] of Object.entries(record)) {
    if (name === 'userAgent' || name === 'headers') continue
    if (typeof raw !== 'string')
      throw new TransportConfigError(`${source}.${name} must be a string`)
    assertHeaderValue(name, raw)
    profile.headers[name] = raw
    ;(headerDisplayNames ??= {})[name.toLowerCase()] = name
  }
  const canonical = canonicalizeUniqueHeaders(profile.headers, source)
  if (headerDisplayNames) {
    for (const [lower, display] of Object.entries(headerDisplayNames))
      profile.headers[display] = canonical[lower]!
  }
  return profile
}

export function normalizeProxy(raw: string): EgressProxy {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new TransportConfigError('KOVO_EGRESS_PROXY is not a valid URL')
  }
  if (url.protocol === 'socks5h:') {
    throw new TransportConfigError(
      'KOVO_EGRESS_PROXY scheme socks5h: is refused (proxy-side DNS bypasses the pinned-IP egress check); use socks5:',
    )
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:' && url.protocol !== 'socks5:') {
    throw new TransportConfigError(
      `KOVO_EGRESS_PROXY scheme ${url.protocol} is unsupported (http/https/socks5 only)`,
    )
  }
  if (!url.hostname) throw new TransportConfigError('KOVO_EGRESS_PROXY is missing a host')
  if ((url.pathname !== '/' && url.pathname !== '') || url.search || url.hash) {
    throw new TransportConfigError('KOVO_EGRESS_PROXY must not contain a path, query, or fragment')
  }
  // WHATWG URL hosts never carry an IPv6 zone, but a socks5: opaque host keeps a literal `%`. Reject it before
  // the zone strip so a malformed host fails closed instead of being silently truncated to its pre-`%` prefix.
  if (url.hostname.includes('%'))
    throw new TransportConfigError('KOVO_EGRESS_PROXY host is invalid')
  const rawHostname = stripBracketsAndZone(url.hostname)
  let proxyHost: string
  if (ipaddr.isValid(rawHostname)) {
    const parsed = ipaddr.process(rawHostname)
    if (isMetadataOrLinkLocalAddress(parsed.toString()) || parsed.range() === 'unspecified') {
      throw new TransportConfigError(
        'KOVO_EGRESS_PROXY host is a metadata, link-local, or unspecified address',
      )
    }
    proxyHost = parsed.toNormalizedString()
  } else {
    if (
      rawHostname.includes(':') ||
      !/^[a-z0-9.-]+$/i.test(rawHostname) ||
      rawHostname.includes('..')
    ) {
      throw new TransportConfigError('KOVO_EGRESS_PROXY host is invalid')
    }
    const hostname = rawHostname.toLowerCase().replace(/\.+$/, '')
    if (
      !hostname ||
      hostname === 'localhost' ||
      hostname.endsWith('.localhost') ||
      hostname.endsWith('.local') ||
      hostname === 'metadata.google.internal' ||
      hostname.endsWith('.internal')
    ) {
      throw new TransportConfigError(
        'KOVO_EGRESS_PROXY host is a local or metadata-only destination',
      )
    }
    proxyHost = hostname
  }
  const port = url.port
    ? Number(url.port)
    : url.protocol === 'https:'
      ? 443
      : url.protocol === 'http:'
        ? 80
        : 1080
  if (!Number.isInteger(port) || port <= 0 || port > 65_535) {
    throw new TransportConfigError('KOVO_EGRESS_PROXY has an invalid port')
  }
  const proxy: EgressProxy = {
    protocol: url.protocol as EgressProxy['protocol'],
    host: proxyHost,
    port,
  }
  if (url.username || url.password) {
    let username: string
    let password: string
    try {
      username = decodeURIComponent(url.username)
      password = decodeURIComponent(url.password)
    } catch {
      throw new TransportConfigError('KOVO_EGRESS_PROXY credentials are not valid percent-encoding')
    }
    if (hasFieldValueCtl(username) || hasFieldValueCtl(password)) {
      throw new TransportConfigError('KOVO_EGRESS_PROXY credentials contain CR/LF/NUL')
    }
    proxy.username = username
    proxy.password = password
    proxy.authorization = `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`
  }
  return proxy
}

export function loadMtls(env: Record<string, string | undefined>): MtlsMaterial | undefined {
  const certPath = env.KOVO_MTLS_CERT
  const keyPath = env.KOVO_MTLS_KEY
  const caPath = env.KOVO_MTLS_CA
  if (!certPath && !keyPath) {
    if (caPath)
      throw new TransportConfigError('KOVO_MTLS_CA requires KOVO_MTLS_CERT and KOVO_MTLS_KEY')
    return undefined
  }
  if (!certPath || !keyPath) {
    throw new TransportConfigError('mTLS requires both KOVO_MTLS_CERT and KOVO_MTLS_KEY')
  }
  const read = (path: string, label: string): string => {
    try {
      if (!statSync(path).isFile()) throw new Error('not a regular file')
      const value = readFileSync(path, 'utf8')
      if (value.trim() === '') throw new Error('empty file')
      return value
    } catch (err) {
      throw new TransportConfigError(`${label} could not be read: ${(err as Error).message}`)
    }
  }
  return {
    certPath,
    keyPath,
    ...(caPath ? { caPath } : {}),
    cert: read(certPath, 'KOVO_MTLS_CERT'),
    key: read(keyPath, 'KOVO_MTLS_KEY'),
    ...(caPath ? { ca: read(caPath, 'KOVO_MTLS_CA') } : {}),
  }
}

export const defaultUserAgent = 'Kovo/2 defensive evidence review'

/**
 * Merge the authorized header profile into caller headers: the profile User-Agent always wins,
 * other profile headers only fill gaps the caller left open.
 */
export function applyHeaderProfile(config: TransportConfig, headers: HeaderBag): LowerCaseHeaders {
  const merged = canonicalizeUniqueHeaders(headers, 'HTTP headers')
  if (config.headerProfile?.userAgent) merged['user-agent'] = config.headerProfile.userAgent
  fillHeaderProfileGaps(merged, config.headerProfile)
  return merged
}

/**
 * Fill gaps in lowercase-canonical `headers` from the profile's headers. Profile names keep their
 * operator display case (`Accept`), so the gap test and the inserted key are both lowercased;
 * otherwise `Accept` + a later default `accept` collide as duplicate case-insensitive headers.
 */
export function fillHeaderProfileGaps(
  headers: LowerCaseHeaders,
  profile: HeaderProfile | undefined,
): void {
  for (const [name, value] of Object.entries(profile?.headers ?? {})) {
    const lower = name.toLowerCase()
    if (headers[lower] === undefined) headers[lower] = value
  }
}

declare const profiledRequestHeadersBrand: unique symbol

/**
 * An outbound Layer-1 request header section: the caller's headers after the header profile plus the transport defaults
 * (`user-agent`, `accept-encoding`; never `accept`: the broker records the caller's negotiation plane, so an absent
 * `Accept` stays absent on the wire, COUNCIL-ARM-IDENTITY W0-NEG c60-54db0bb06b). Minted only by
 * {@link finalizeRequestHead}, so a raw caller bag cannot reach a routed dial as a finished section. The route may still
 * set fields it computes itself (`host`, `content-length`, `proxy-authorization`).
 */
export type ProfiledRequestHeaders = LowerCaseHeaders & {
  readonly [profiledRequestHeadersBrand]: true
}

/**
 * The one request header section of every HTTP/2, proxied and mTLS dial. The caller's content-type (or its absence) is
 * sent unchanged; none is invented for a body.
 */
export function finalizeRequestHead(
  config: TransportConfig,
  headers: HeaderBag,
): ProfiledRequestHeaders {
  const head = applyHeaderProfile(config, headers)
  head['user-agent'] ??= defaultUserAgent
  head['accept-encoding'] ??= 'gzip, deflate, br'
  return head as ProfiledRequestHeaders
}
