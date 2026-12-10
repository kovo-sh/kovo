/**
 * Browser-session host/origin admission and refresh-time storage
 * scoping (split from `browser-session-auth.ts`).
 */
import { canonicalPathAndQuery, normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { defaultScopeEvaluator as scopeEvaluator } from '../../core/scope/spi.ts'
import {
  isIpLiteralHost,
  isMultiTenantPublicSuffix,
  isPublicSuffixHost,
  normalizeHostname,
  registrableDomain,
} from '../../public-suffix.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import { classifyDetailedAddress, isLoopbackLiteral } from '../egress/gateway.ts'
import { BrowserSessionRefreshBlockedError } from './browser-session-auth-types.ts'

// ---------------------------------------------------------------------------
// Helpers: Validation & Proxy Setup
// ---------------------------------------------------------------------------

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

export function normalizeTargetOrigin(raw: string, allowLocalLab: boolean): URL {
  let parsed: URL
  try {
    parsed = new URL(raw.trim())
  } catch {
    throw new Error('targetOrigin must be a valid HTTP(S) origin.')
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('targetOrigin must use http:// or https://.')
  }
  if (parsed.username || parsed.password) {
    throw new Error('targetOrigin must not contain embedded credentials.')
  }
  if (parsed.protocol === 'http:' && !allowLocalLab) {
    throw new Error('Plaintext HTTP targetOrigin is blocked for public projects.')
  }
  assertAllowedBrowserHost(parsed.hostname, allowLocalLab, 'targetOrigin')
  return parsed
}

export function validateAndNormalizeOriginEntry(
  raw: string,
  allowLocalLab: boolean,
  label: string,
  strict: boolean,
): string | null {
  let parsed: URL
  try {
    parsed = new URL(raw.trim())
  } catch {
    if (strict) throw new Error(`${label} entry "${raw}" must be a valid HTTP(S) origin.`)
    return null
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    if (strict) throw new Error(`${label} entry "${raw}" must use http:// or https://.`)
    return null
  }
  if (parsed.username || parsed.password) {
    if (strict) throw new Error(`${label} entry "${raw}" must not contain embedded credentials.`)
    return null
  }
  if (parsed.protocol === 'http:' && !allowLocalLab) {
    if (strict)
      throw new Error(`Plaintext HTTP ${label} entry "${raw}" is blocked for public projects.`)
    return null
  }
  try {
    assertAllowedBrowserHost(parsed.hostname, allowLocalLab, label)
  } catch (err) {
    if (strict) throw err
    return null
  }
  return normalizeScopeOrigin(parsed.origin)
}

/**
 * Return the exact `apex <-> www.` sibling origin for a first-party registrable domain origin
 * (e.g. `https://dyad.sh` <-> `https://www.dyad.sh`), or `null` for IP literals, localhost,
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
 * Rejects public suffixes (e.g. `.com`, `.co.uk`, `.github.io`) so broad cookies can never match.
 */
export function cookieMatchesAllowedOrigins(
  cookieDomain: string,
  allowedOrigins: ReadonlySet<string>,
): boolean {
  const cleanCookie = normalizeHostname(cookieDomain.replace(/^\.+/, ''))
  if (!cleanCookie) return false
  if (!isIpLiteralHost(cleanCookie) && isPublicSuffixHost(cleanCookie)) return false
  for (const origin of allowedOrigins) {
    let originHost: string
    try {
      originHost = normalizeHostname(new URL(origin).hostname)
    } catch {
      continue
    }
    if (!originHost) continue
    if (isIpLiteralHost(originHost) || isIpLiteralHost(cleanCookie)) {
      if (originHost === cleanCookie) return true
    } else if (originHost === cleanCookie || originHost.endsWith(`.${cleanCookie}`)) {
      return true
    }
  }
  return false
}

/**
 * R3-H-3: Strip third-party cookies (and out-of-scope localStorage origins) from `storageState`
 * before seeding a refresher browser context, unless `allowThirdPartyCookies: true` is opted in.
 */
export function filterStorageStateForRefresh(
  storageState: PlaywrightStorageState,
  options: {
    allowedOrigins: ReadonlySet<string>
    allowThirdPartyCookies?: boolean | undefined
  },
): {
  storageState: PlaywrightStorageState
  droppedCookiesCount: number
  droppedOriginsCount: number
} {
  const { allowedOrigins, allowThirdPartyCookies = false } = options
  const keptCookies = allowThirdPartyCookies
    ? [...storageState.cookies]
    : storageState.cookies.filter(c => cookieMatchesAllowedOrigins(c.domain, allowedOrigins))
  const keptOrigins = storageState.origins.filter(entry => {
    const normalized = normalizeScopeOrigin(entry.origin)
    return Boolean(normalized && allowedOrigins.has(normalized))
  })
  return {
    storageState: {
      cookies: keptCookies,
      origins: keptOrigins,
    },
    droppedCookiesCount: storageState.cookies.length - keptCookies.length,
    droppedOriginsCount: storageState.origins.length - keptOrigins.length,
  }
}

function normalizePathnameForMatch(pathname: string): string {
  const trimmed = pathname.trim()
  if (!trimmed || trimmed === '/') return '/'
  return trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed
}

/**
 * R3-H-3: Check whether `verifyPath` on `targetOrigin` matches any path or URL known to have
 * been modified by the active run (preventing automated JS refresh on stored-XSS / mutated routes).
 */
export function isVerifyPathModifiedByRun(
  verifyPath: string,
  targetOrigin: string,
  modifiedPaths: readonly string[] | ReadonlySet<string>,
): boolean {
  if (modifiedPaths == null) {
    throw new BrowserSessionRefreshBlockedError(
      'Refusing automated browser session refresh: modifiedPaths is required.',
      'VERIFY_PATH_MODIFIED',
    )
  }
  const entries = Array.isArray(modifiedPaths) ? modifiedPaths : [...modifiedPaths]
  if (entries.length === 0) return false
  const canonicalVerify = canonicalPathAndQuery(verifyPath) ?? verifyPath
  const verifyPathname = normalizePathnameForMatch(canonicalVerify.split('?', 1)[0] ?? '/')
  const normalizedTargetOrigin = normalizeScopeOrigin(targetOrigin)

  for (const rawEntry of entries) {
    if (typeof rawEntry !== 'string') continue
    const trimmed = rawEntry.trim()
    if (!trimmed) continue
    let candidatePath = trimmed
    if (/^https?:\/\//i.test(trimmed)) {
      try {
        const parsed = new URL(trimmed)
        const entryOrigin = normalizeScopeOrigin(parsed.origin)
        if (!entryOrigin || !normalizedTargetOrigin || entryOrigin !== normalizedTargetOrigin)
          continue
        candidatePath = `${parsed.pathname}${parsed.search}`
      } catch {
        continue
      }
    }
    if (candidatePath.endsWith('/*') || candidatePath.endsWith('/**')) {
      const prefix = normalizePathnameForMatch(candidatePath.replace(/\/\*+$/, ''))
      if (prefix === '/' || verifyPathname === prefix || verifyPathname.startsWith(`${prefix}/`)) {
        return true
      }
      continue
    }
    const canonicalEntry = canonicalPathAndQuery(candidatePath) ?? candidatePath
    if (canonicalEntry === canonicalVerify) return true
    const entryPathname = normalizePathnameForMatch(canonicalEntry.split('?', 1)[0] ?? '/')
    if (entryPathname === verifyPathname) return true
  }
  return false
}

/** Interactive-capture egress policy: `targetOrigins` are the operator-granted origins (target, allowlist, IdPs). */
export interface InteractiveCaptureOriginPolicy {
  readonly allowLocalLab: boolean
  readonly targetOrigins: readonly string[]
  /** Explicit `undefined` = no ScopePolicy layer (target grants come from `targetOrigins` alone). */
  readonly scopePolicy: ScopePolicy | undefined
}

/**
 * An operator-typed address-bar navigation is itself an operator grant (only the authenticated operator drives
 * `capture.navigate`; page scripts never reach it): the policy with `origin` added to `targetOrigins`, so a
 * distinct-origin local-lab IdP hop the operator opens is admitted while unrequested local origins stay refused.
 */
export function withInteractiveOperatorGrant(
  policy: InteractiveCaptureOriginPolicy,
  origin: string,
): InteractiveCaptureOriginPolicy {
  return policy.targetOrigins.includes(origin)
    ? policy
    : { ...policy, targetOrigins: [...policy.targetOrigins, origin] }
}

/**
 * Exact operator-granted origin: an initial/allowlisted target or approved IdP origin, its apex <-> `www.` sibling,
 * or a `target`/`auth`-role origin declared by the ScopePolicy.
 */
export function isInteractiveTargetOrigin(
  policy: InteractiveCaptureOriginPolicy,
  origin: string,
): boolean {
  const normalized = normalizeScopeOrigin(origin)
  if (!normalized) return false
  for (const raw of policy.targetOrigins) {
    const granted = normalizeScopeOrigin(raw)
    if (granted && (granted === normalized || wwwSiblingOrigin(granted) === normalized)) return true
  }
  const role = policy.scopePolicy ? scopeEvaluator.originRole(policy.scopePolicy, normalized) : null
  return role === 'target' || role === 'auth'
}

/**
 * B5: interactive-capture CONNECT tunnels reach 443 plus the granted target origins' ports only (never every port
 * under local-lab), so a third-party script cannot tunnel to arbitrary localhost/LAN services.
 */
export function isInteractiveConnectPortAllowed(
  policy: InteractiveCaptureOriginPolicy,
  port: number,
  hostname: string,
): boolean {
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return false
  try {
    assertAllowedBrowserHost(hostname, policy.allowLocalLab, 'Interactive sign-in browser')
  } catch {
    return false
  }
  if (port === 443) return true
  if (!policy.allowLocalLab) return false
  const scope = policy.scopePolicy
  for (const raw of [
    ...policy.targetOrigins,
    ...(scope?.targetOrigins ?? []),
    ...(scope?.authOrigins ?? []),
  ]) {
    try {
      const parsed = new URL(raw)
      if ((parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80) === port)
        return true
    } catch {
      // Malformed entries grant nothing.
    }
  }
  return false
}
