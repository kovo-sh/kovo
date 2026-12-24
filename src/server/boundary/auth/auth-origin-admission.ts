/**
 * Host / URL admission and cookie/storage-scope helpers of the ONE auth origin policy (`auth-origin-policy.ts`).
 */
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import {
  isIpLiteralHost,
  isMultiTenantPublicSuffix,
  isPublicSuffixHost,
  normalizeHostname,
  registrableDomain,
} from '../../public-suffix.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import { canonicalCookieDomain, cookieDomainMatchesHost } from '../../core/http/cookie-scope.ts'
import { classifyDetailedAddress, isLoopbackLiteral } from '../egress/gateway.ts'

export function assertAllowedBrowserHost(
  hostname: string,
  allowLocalLab: boolean,
  label: string,
): void {
  const host = normalizeHostname(hostname)
  if (!host) {
    throw new Error(`${label} must include a valid hostname.`)
  }
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    (isIpLiteralHost(host) && classifyDetailedAddress(host) === 'metadata_or_link_local')
  ) {
    throw new Error(`${label} cannot target cloud metadata or link-local addresses.`)
  }
  if (allowLocalLab) return
  if (
    isLoopbackLiteral(host) ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error(`${label} cannot target loopback or local hosts for public projects.`)
  }
  if (isIpLiteralHost(host)) {
    const cls = classifyDetailedAddress(host)
    if (cls !== 'public') {
      throw new Error(
        `${label} cannot target loopback, private, or non-public IP addresses for public projects.`,
      )
    }
  }
}

/**
 * The ONE browser URL admission primitive (target origins, origin-list entries, operator navigations): an
 * HTTP(S) URL with no embedded credentials, plaintext HTTP only in local-lab mode, and an allowed host.
 */
export function admitBrowserHttpUrl(raw: string, allowLocalLab: boolean, label: string): URL {
  if (!URL.canParse(raw.trim())) throw new Error(`${label} must be a valid HTTP(S) URL.`)
  const parsed = new URL(raw.trim())
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`${label} must use http:// or https://.`)
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not contain embedded credentials.`)
  }
  if (parsed.protocol === 'http:' && !allowLocalLab) {
    throw new Error(`Plaintext HTTP ${label} is blocked for public projects.`)
  }
  assertAllowedBrowserHost(parsed.hostname, allowLocalLab, label)
  return parsed
}

/** Admitted, scope-normalized origin of an origin-list entry; `strict` throws on refusal, else returns `null`. */
export function validateAndNormalizeOriginEntry(
  raw: string,
  allowLocalLab: boolean,
  label: string,
  strict: boolean,
): string | null {
  try {
    return normalizeScopeOrigin(
      admitBrowserHttpUrl(raw, allowLocalLab, `${label} entry "${raw}"`).origin,
    )
  } catch (err) {
    if (strict) throw err
    return null
  }
}

/**
 * Return the exact `apex <-> www.` sibling origin for a first-party registrable domain origin
 * (e.g. `https://app-a.example` <-> `https://www.app-a.example`), or `null` for IP literals, localhost,
 * public suffixes, multi-tenant PaaS suffixes (`vercel.app`, `github.io`, …), or non-apex subdomains.
 */
export function wwwSiblingOrigin(rawOrigin: string): string | null {
  let parsed: URL
  try {
    parsed = new URL(rawOrigin.trim())
  } catch {
    return null
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null
  const host = normalizeHostname(parsed.hostname)
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    isIpLiteralHost(host) ||
    isPublicSuffixHost(host) ||
    isMultiTenantPublicSuffix(host)
  ) {
    return null
  }
  const apex = registrableDomain(host)
  if (!apex) return null
  let siblingHost: string | null = null
  if (host === apex) {
    siblingHost = `www.${apex}`
  } else if (host === `www.${apex}`) {
    siblingHost = apex
  }
  if (!siblingHost) return null
  const defaultPort = parsed.protocol === 'https:' ? '443' : '80'
  const port = parsed.port && parsed.port !== defaultPort ? `:${parsed.port}` : ''
  return `${parsed.protocol}//${siblingHost}${port}`
}

/**
 * Origin a followed refresh navigation's liveness evidence binds to: the landed document origin when it is
 * the target's egress-approved `apex <-> www.` sibling (the one alias refresh auto-follows), else the target.
 * Any other cross-origin landing (IdP, other allowlisted origins) stays bound to the target and inconclusive.
 */
export function livenessEvidenceOrigin(
  targetOrigin: string,
  landedUrl: string,
  personaOrigins: ReadonlySet<string>,
): string {
  const landed = URL.canParse(landedUrl) ? normalizeScopeOrigin(new URL(landedUrl).origin) : null
  const sibling = wwwSiblingOrigin(targetOrigin)
  return landed && sibling && normalizeScopeOrigin(sibling) === landed && personaOrigins.has(landed)
    ? landed
    : targetOrigin
}

/**
 * Determine whether a cookie's `domain` applies to at least one origin in `allowedOrigins`.
 * Rejects public suffixes (e.g. `.com`, `.co.uk`, `.github.io`) so broad cookies can never match. A host-only cookie
 * (recorded without a leading dot) of exactly an allowed host is never broad, even when that host is a single label the
 * suffix list cannot tell from a TLD: a lab service name such as `app` in `http://app:3000`.
 */
export function cookieMatchesAllowedOrigins(
  cookieDomain: string,
  allowedOrigins: ReadonlySet<string>,
): boolean {
  const cleanCookie = canonicalCookieDomain(cookieDomain)
  if (!cleanCookie) return false
  if (!isIpLiteralHost(cleanCookie) && isPublicSuffixHost(cleanCookie)) {
    return (
      !cookieDomain.startsWith('.') &&
      [...allowedOrigins].some(
        origin =>
          URL.canParse(origin) && normalizeHostname(new URL(origin).hostname) === cleanCookie,
      )
    )
  }
  for (const origin of allowedOrigins) {
    if (URL.canParse(origin) && cookieDomainMatchesHost(cleanCookie, new URL(origin).hostname))
      return true
  }
  return false
}

export function defaultPortOf(parsed: URL): number {
  return parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80
}

export function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65_535
}

/**
 * R3-H-3: Strip third-party cookies (and out-of-scope localStorage origins) from `storageState` unless
 * `allowThirdPartyCookies: true` is opted in; `cookieAllowed` / `originAllowed` are the policy's scope predicates.
 */
export function filterStorageStateBy(
  storageState: PlaywrightStorageState,
  cookieAllowed: (domain: string) => boolean,
  originAllowed: (origin: string) => boolean,
  allowThirdPartyCookies: boolean,
): {
  storageState: PlaywrightStorageState
  droppedCookiesCount: number
  droppedOriginsCount: number
} {
  const keptCookies = allowThirdPartyCookies
    ? [...storageState.cookies]
    : storageState.cookies.filter(c => cookieAllowed(c.domain))
  const keptOrigins = storageState.origins.filter(entry => {
    const normalized = normalizeScopeOrigin(entry.origin)
    return Boolean(normalized && originAllowed(normalized))
  })
  return {
    storageState: { cookies: keptCookies, origins: keptOrigins },
    droppedCookiesCount: storageState.cookies.length - keptCookies.length,
    droppedOriginsCount: storageState.origins.length - keptOrigins.length,
  }
}
