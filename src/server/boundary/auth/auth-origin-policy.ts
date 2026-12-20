/**
 * The ONE auth origin policy: host/URL admission, origin + cookie-domain scope, egress verdicts, CONNECT admission,
 * and the loopback proxy for every auth browser/fetch profile. Each `AuthEgressProfile` keeps its own fail-closed
 * rule set (the profiles differ on purpose; they share one home, one interface, and one proxy factory):
 *
 * - `interactive_capture`: the operator-driven sign-in browser. Any admissible public HTTPS origin (SSO, CDNs,
 *   challenge widgets), local-lab loopback/plaintext only on operator-granted target origins, ScopePolicy denylist.
 * - `headless_refresh`: the unattended `storageState` refresher. Exactly the persona origins (+ `apex <-> www.`
 *   sibling) and approved IdP origins, intersected with the ScopePolicy; mutations only to IdP POST or an exact
 *   custody-manifest minter tuple.
 * - `form_login`: the form/OIDC login browser. Exact allowlisted auth origins, read-only in-scope subresources.
 * - `credential_fetch`: a direct credential request. HTTPS in-scope credential-scope hosts; loopback only when
 *   exactly allowlisted. DNS resolution and pinning stay with the caller (`persona-auth-manager-base.ts`).
 */
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { defaultScopeEvaluator as scopeEvaluator } from '../../core/scope/spi.ts'
import {
  isCredentialScopeHost,
  isIpLiteralHost,
  isMultiTenantPublicSuffix,
  isPublicSuffixHost,
  normalizeHostname,
  registrableDomain,
} from '../../public-suffix.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import { canonicalCookieDomain, cookieDomainMatchesHost } from '../../core/http/cookie-scope.ts'
import { classifyDetailedAddress, isLoopbackLiteral } from '../egress/gateway.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import { isRefreshRequestAllowed } from './observed-custody-manifest.ts'
import type { ObservedCustodyManifest } from './observed-custody-manifest.ts'
import {
  allowlistOrigins,
  cookieDomainInAllowlist,
  isExactAllowlistedOrigin,
  isOriginInScope,
} from './persona-auth-cookies.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'

export type AuthEgressProfile =
  | 'interactive_capture'
  | 'headless_refresh'
  | 'form_login'
  | 'credential_fetch'
export type EgressVerdict =
  | { readonly allowed: true }
  | { readonly allowed: false; readonly reason: string }

export interface AuthEgressRequest {
  readonly origin: string
  readonly method: string
  readonly url: URL
}

export interface AuthOriginPolicy {
  readonly profile: AuthEgressProfile
  /**
   * Origins the profile's scope predicates evaluate against: the live operator grants (`interactive_capture`),
   * `[target]` (`headless_refresh`), the subresource scope list (`form_login`), or the allowlist (`credential_fetch`).
   */
  readonly targetOrigins: readonly string[]
  /** Exact admitted first-party origins (refresh persona set, form auth origins, normalized allowlist / grants). */
  readonly personaOrigins: ReadonlySet<string>
  /** Explicit, operator-approved IdP origins. */
  readonly idpOrigins: ReadonlySet<string>
  readonly allowLocalLab: boolean
  readonly scopePolicy: ScopePolicy | undefined
  readonly custodyManifest: ObservedCustodyManifest | undefined
  /** Admit a browser navigation/origin-list URL under this policy's local-lab mode (throws a labelled refusal). */
  admitUrl(raw: string, label: string): URL
  /** Header/bearer capture scope (non-exact profiles) and the egress admission set of `headless_refresh`. */
  isInScope(origin: string): boolean
  /** Exact operator-granted / allowlisted origin (local-lab grants, refresh header scope, form exact set). */
  isExactAllowlisted(origin: string): boolean
  cookieDomainAllowed(domain: string): boolean
  evaluateEgress(req: AuthEgressRequest): EgressVerdict
  connectAllowed(hostname: string, port: number): boolean
  /** `interactive_capture` only: the policy with `origin` added to the operator grants (other profiles throw). */
  withOperatorGrant(origin: string): AuthOriginPolicy
  filterStorageState(
    s: PlaywrightStorageState,
    o?: { readonly allowThirdPartyCookies?: boolean | undefined },
  ): {
    readonly storageState: PlaywrightStorageState
    readonly droppedCookiesCount: number
    readonly droppedOriginsCount: number
  }
}

export interface ResolveAuthOriginPolicyParams {
  readonly profile: AuthEgressProfile
  readonly targetUrl: URL
  readonly allowlist: readonly string[]
  readonly allowLocalLab: boolean
  readonly idpOrigins: readonly string[] | undefined
  readonly scopePolicy: ScopePolicy | undefined
  readonly custodyManifest: ObservedCustodyManifest | undefined
}

// ---------------------------------------------------------------------------
// Host / URL admission
// ---------------------------------------------------------------------------

function assertAllowedBrowserHost(hostname: string, allowLocalLab: boolean, label: string): void {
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
 * Rejects public suffixes (e.g. `.com`, `.co.uk`, `.github.io`) so broad cookies can never match.
 */
export function cookieMatchesAllowedOrigins(
  cookieDomain: string,
  allowedOrigins: ReadonlySet<string>,
): boolean {
  const cleanCookie = canonicalCookieDomain(cookieDomain)
  if (!cleanCookie) return false
  if (!isIpLiteralHost(cleanCookie) && isPublicSuffixHost(cleanCookie)) return false
  for (const origin of allowedOrigins) {
    if (URL.canParse(origin) && cookieDomainMatchesHost(cleanCookie, new URL(origin).hostname))
      return true
  }
  return false
}

function defaultPortOf(parsed: URL): number {
  return parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80
}

function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65_535
}

/**
 * R3-H-3: Strip third-party cookies (and out-of-scope localStorage origins) from `storageState` unless
 * `allowThirdPartyCookies: true` is opted in; `cookieAllowed` / `originAllowed` are the policy's scope predicates.
 */
function filterStorageStateBy(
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

function denylistVerdict(
  scopePolicy: ScopePolicy | undefined,
  normalized: string,
  method: string,
  url: URL,
  refuser: string,
): EgressVerdict | null {
  if (!scopePolicy || method === 'CONNECT') return null
  if (scopeEvaluator.originRole(scopePolicy, normalized) !== 'target') return null
  const pathAndQuery = `${url.pathname}${url.search}`
  return scopeEvaluator.isRouteDenylisted(scopePolicy, pathAndQuery)
    ? {
        allowed: false,
        reason: `${refuser} refused denylisted route "${pathAndQuery}" on "${normalized}".`,
      }
    : null
}

const ALLOWED: EgressVerdict = Object.freeze({ allowed: true })

// ---------------------------------------------------------------------------
// Profile: interactive_capture
// ---------------------------------------------------------------------------

const INTERACTIVE = 'Interactive sign-in browser'

function interactiveCapturePolicy(
  grants: readonly string[],
  base: {
    allowLocalLab: boolean
    scopePolicy: ScopePolicy | undefined
    idpOrigins: ReadonlySet<string>
  },
): AuthOriginPolicy {
  const { allowLocalLab, scopePolicy } = base
  const normalizedGrants = new Set<string>()
  for (const raw of grants) {
    const granted = normalizeScopeOrigin(raw)
    if (granted) normalizedGrants.add(granted)
  }
  /**
   * Exact operator-granted origin: an initial/allowlisted target or approved IdP origin, its apex <-> `www.`
   * sibling, or a `target`/`auth`-role origin declared by the ScopePolicy.
   */
  const isExactAllowlisted = (origin: string): boolean => {
    const normalized = normalizeScopeOrigin(origin)
    if (!normalized) return false
    for (const granted of normalizedGrants) {
      if (granted === normalized || wwwSiblingOrigin(granted) === normalized) return true
    }
    const role = scopePolicy ? scopeEvaluator.originRole(scopePolicy, normalized) : null
    return role === 'target' || role === 'auth'
  }
  const evaluateEgress = ({ origin, method, url }: AuthEgressRequest): EgressVerdict => {
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      return {
        allowed: false,
        reason: `${INTERACTIVE} refused unsupported scheme "${url.protocol}" for "${origin}".`,
      }
    }
    if (url.protocol === 'http:' && !allowLocalLab) {
      return { allowed: false, reason: `${INTERACTIVE} refused plaintext HTTP origin "${origin}".` }
    }
    try {
      assertAllowedBrowserHost(url.hostname, allowLocalLab, INTERACTIVE)
    } catch (err) {
      return {
        allowed: false,
        reason:
          err instanceof Error ? err.message : `${INTERACTIVE} refused host "${url.hostname}".`,
      }
    }
    const normalized = normalizeScopeOrigin(origin) ?? normalizeScopeOrigin(url.origin)
    if (!normalized)
      return { allowed: false, reason: `${INTERACTIVE} refused malformed origin "${origin}".` }
    // B5: local-lab loopback/private literals and plaintext HTTP are reachable ONLY on granted target origins, so a
    // third-party script cannot probe arbitrary localhost/LAN ports (DNS names are pinned public by the gateway).
    if (allowLocalLab && !isExactAllowlisted(normalized)) {
      if (url.protocol === 'http:') {
        return {
          allowed: false,
          reason: `${INTERACTIVE} refused plaintext HTTP to non-target origin "${normalized}".`,
        }
      }
      const bare = stripBracketsAndZone(url.hostname)
      if (
        isLoopbackLiteral(bare) ||
        (isIpLiteralHost(bare) && classifyDetailedAddress(bare) !== 'public')
      ) {
        return {
          allowed: false,
          reason: `${INTERACTIVE} refused non-target local address "${normalized}".`,
        }
      }
    }
    return (
      denylistVerdict(scopePolicy, normalized, (method || 'GET').toUpperCase(), url, INTERACTIVE) ??
      ALLOWED
    )
  }
  /**
   * B5: CONNECT tunnels reach 443 plus the granted target origins' ports only (never every port under local-lab),
   * so a third-party script cannot tunnel to arbitrary localhost/LAN services.
   */
  const connectAllowed = (hostname: string, port: number): boolean => {
    if (!isValidPort(port)) return false
    try {
      assertAllowedBrowserHost(hostname, allowLocalLab, INTERACTIVE)
    } catch {
      return false
    }
    if (port === 443) return true
    if (!allowLocalLab) return false
    for (const raw of [
      ...grants,
      ...(scopePolicy?.targetOrigins ?? []),
      ...(scopePolicy?.authOrigins ?? []),
    ]) {
      if (URL.canParse(raw) && defaultPortOf(new URL(raw)) === port) return true
    }
    return false
  }
  // Header capture scope: any admissible origin (the bundle keeps only classified first-party app origins).
  const isInScope = (origin: string): boolean =>
    validateAndNormalizeOriginEntry(origin, allowLocalLab, 'origin', false) !== null
  const policy: AuthOriginPolicy = Object.freeze<AuthOriginPolicy>({
    profile: 'interactive_capture' as const,
    targetOrigins: Object.freeze([...grants]),
    personaOrigins: normalizedGrants,
    idpOrigins: base.idpOrigins,
    allowLocalLab,
    scopePolicy,
    custodyManifest: undefined,
    admitUrl: (raw: string, label: string) => admitBrowserHttpUrl(raw, allowLocalLab, label),
    isInScope,
    isExactAllowlisted,
    cookieDomainAllowed: (domain: string) => cookieMatchesAllowedOrigins(domain, normalizedGrants),
    evaluateEgress,
    connectAllowed,
    // An operator-typed address-bar navigation is itself an operator grant (only the authenticated operator drives
    // `capture.navigate`; page scripts never reach it), so a distinct-origin local-lab IdP hop is admitted.
    withOperatorGrant: (origin: string) =>
      grants.includes(origin) ? policy : interactiveCapturePolicy([...grants, origin], base),
    filterStorageState: (s, o) =>
      filterStorageStateBy(
        s,
        d => cookieMatchesAllowedOrigins(d, normalizedGrants),
        origin => normalizedGrants.has(origin),
        o?.allowThirdPartyCookies ?? false,
      ),
  })
  return policy
}

// ---------------------------------------------------------------------------
// Profile: headless_refresh
// ---------------------------------------------------------------------------

const REFRESH = 'Browser session proxy'

function noOperatorGrant(profile: AuthEgressProfile): (origin: string) => AuthOriginPolicy {
  return origin => {
    throw new Error(
      `Operator grant "${origin}" refused: ${profile} policies never widen at runtime.`,
    )
  }
}

/**
 * R3-H-3: unattended refresh egress is strictly scoped to `persona.originAllowlist` (plus the target and its exact
 * `apex <-> www.` sibling, intersected with the ScopePolicy) AND explicit, operator-approved IdP origins
 * (`idpOrigins` + `scopePolicy.authOrigins`). Arbitrary public HTTPS origins are NEVER permitted.
 */
function headlessRefreshPolicy(p: ResolveAuthOriginPolicyParams): AuthOriginPolicy {
  const { targetUrl, allowLocalLab, scopePolicy, custodyManifest } = p
  const targetOrigin = normalizeScopeOrigin(targetUrl.origin)
  if (!targetOrigin) throw new Error('targetOrigin must be a valid HTTP(S) origin.')

  const idpOrigins = new Set<string>()
  for (const entry of p.idpOrigins ?? []) {
    const normalized = validateAndNormalizeOriginEntry(entry, allowLocalLab, 'idpOrigins', true)
    if (normalized) idpOrigins.add(normalized)
  }
  for (const entry of scopePolicy?.authOrigins ?? []) {
    const normalized = validateAndNormalizeOriginEntry(
      entry,
      allowLocalLab,
      'scopePolicy.authOrigins',
      false,
    )
    if (normalized) idpOrigins.add(normalized)
  }
  let effectiveScope: ScopePolicy | undefined = scopePolicy
    ? {
        ...scopePolicy,
        authOrigins: [...new Set([...(scopePolicy.authOrigins ?? []), ...idpOrigins])],
      }
    : undefined
  if (effectiveScope && scopeEvaluator.originRole(effectiveScope, targetOrigin) === null) {
    throw new Error(`targetOrigin "${targetOrigin}" is outside the project ScopePolicy.`)
  }
  const personaOrigins = new Set<string>([targetOrigin])
  for (const entry of p.allowlist) {
    const normalized = validateAndNormalizeOriginEntry(
      entry,
      allowLocalLab,
      'originAllowlist',
      false,
    )
    if (!normalized) continue
    if (effectiveScope && scopeEvaluator.originRole(effectiveScope, normalized) === null) continue
    personaOrigins.add(normalized)
  }
  // The exact `apex <-> www.` sibling alias of a first-party persona origin, so an apex -> www. redirect never fails
  // with ERR_TUNNEL_CONNECTION_FAILED. Never expands arbitrary subdomains or multi-tenant suffixes.
  const addedWwwSiblings: string[] = []
  for (const origin of [...personaOrigins]) {
    const sibling = wwwSiblingOrigin(origin)
    if (!sibling || personaOrigins.has(sibling)) continue
    const validated = validateAndNormalizeOriginEntry(
      sibling,
      allowLocalLab,
      'originAllowlist',
      false,
    )
    if (!validated || personaOrigins.has(validated)) continue
    personaOrigins.add(validated)
    addedWwwSiblings.push(validated)
  }
  if (effectiveScope && addedWwwSiblings.length > 0) {
    effectiveScope = {
      ...effectiveScope,
      targetOrigins: [...new Set([...effectiveScope.targetOrigins, ...addedWwwSiblings])],
    }
  }
  const allowed = new Set<string>([...personaOrigins, ...idpOrigins])
  const connectTargets = new Set<string>()
  for (const origin of allowed) {
    if (!URL.canParse(origin)) continue
    const parsed = new URL(origin)
    const host = normalizeHostname(parsed.hostname)
    const port = defaultPortOf(parsed)
    if (host && isValidPort(port)) connectTargets.add(`${host}:${port}`)
  }
  const scope = effectiveScope
  /**
   * R3-H-3 / R4-H-3: ONLY `allowed` origins, enforcing scheme, `allowLocalLab`, ScopePolicy (`routeDenylist`), and
   * blocking non-GET/HEAD mutations unless they POST to an approved IdP origin or match an exact custody-manifest
   * `(origin, method, path)` minter tuple (no manifest admits no first-party mutation).
   */
  const evaluateEgress = ({ origin, method, url }: AuthEgressRequest): EgressVerdict => {
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      return {
        allowed: false,
        reason: `${REFRESH} refused unsupported scheme "${url.protocol}" for "${origin}".`,
      }
    }
    if (url.protocol === 'http:' && !allowLocalLab) {
      return { allowed: false, reason: `${REFRESH} refused plaintext HTTP origin "${origin}".` }
    }
    const normalized = normalizeScopeOrigin(origin) ?? normalizeScopeOrigin(url.origin)
    if (!normalized || !allowed.has(normalized)) {
      return {
        allowed: false,
        reason: `${REFRESH} refused out-of-scope origin "${normalized ?? origin}" (not in persona allowlist or approved IdP origins).`,
      }
    }
    const upperMethod = (method || 'GET').toUpperCase()
    if (scope && !scopeEvaluator.originRole(scope, normalized)) {
      return {
        allowed: false,
        reason: `${REFRESH} refused origin "${normalized}" outside project ScopePolicy.`,
      }
    }
    const denied = denylistVerdict(scope, normalized, upperMethod, url, REFRESH)
    if (denied) return denied
    if (
      upperMethod === 'GET' ||
      upperMethod === 'HEAD' ||
      upperMethod === 'OPTIONS' ||
      upperMethod === 'CONNECT'
    ) {
      return ALLOWED
    }
    const allowedMutation =
      (upperMethod === 'POST' && idpOrigins.has(normalized)) ||
      isRefreshRequestAllowed(custodyManifest, { method: upperMethod, url })
    return allowedMutation
      ? ALLOWED
      : {
          allowed: false,
          reason:
            `Browser session refresher blocked non-GET/HEAD method "${upperMethod}" to "${normalized}${url.pathname}" ` +
            '(only approved IdP token endpoints or custody-manifest minters may accept mutations).',
        }
  }
  const isAllowed = (origin: string) => {
    const normalized = normalizeScopeOrigin(origin)
    return Boolean(normalized && allowed.has(normalized))
  }
  return Object.freeze<AuthOriginPolicy>({
    profile: 'headless_refresh' as const,
    targetOrigins: Object.freeze([targetOrigin]),
    personaOrigins,
    idpOrigins,
    allowLocalLab,
    scopePolicy: scope,
    custodyManifest,
    admitUrl: (raw: string, label: string) => admitBrowserHttpUrl(raw, allowLocalLab, label),
    isInScope: isAllowed,
    isExactAllowlisted: (origin: string) => {
      const normalized = normalizeScopeOrigin(origin)
      return Boolean(normalized && personaOrigins.has(normalized))
    },
    cookieDomainAllowed: (domain: string) => cookieMatchesAllowedOrigins(domain, allowed),
    evaluateEgress,
    connectAllowed: (hostname: string, port: number) => {
      const host = normalizeHostname(hostname)
      return isValidPort(port) && Boolean(host) && connectTargets.has(`${host}:${port}`)
    },
    withOperatorGrant: noOperatorGrant('headless_refresh'),
    filterStorageState: (s, o) =>
      filterStorageStateBy(
        s,
        d => cookieMatchesAllowedOrigins(d, allowed),
        origin => allowed.has(origin),
        o?.allowThirdPartyCookies ?? false,
      ),
  })
}

// ---------------------------------------------------------------------------
// Profiles: form_login + credential_fetch (persona allowlist scope)
// ---------------------------------------------------------------------------

/**
 * Form/OIDC login browser: `idpOrigins` is the runtime `authOrigins` extra list, honoured only for entries already
 * inside the persona allowlist scope. Exact origins (allowlist + login origin + in-scope extras) are reachable with
 * any method; other in-scope origins (the allowlist + login origin scope) only read-only; plaintext only exactly.
 */
function formLoginPolicy(p: ResolveAuthOriginPolicyParams): AuthOriginPolicy {
  const { allowlist } = p
  const loginOrigin = p.targetUrl.origin
  const authOrigins = [
    ...new Set([...allowlistOrigins(allowlist), loginOrigin, ...(p.idpOrigins ?? [])]),
  ].filter(origin => origin === loginOrigin || isOriginInScope(origin, allowlist))
  const exact = new Set<string>([...authOrigins, loginOrigin])
  const subresourceScope = Object.freeze([...allowlist, loginOrigin])
  const loopbackHosts = new Set<string>()
  const ports = new Set<number>([443])
  for (const origin of exact) {
    if (!URL.canParse(origin)) continue
    const parsed = new URL(origin)
    const host = normalizeHostname(parsed.hostname)
    if (host && isLoopbackLiteral(host)) loopbackHosts.add(host)
    const port = defaultPortOf(parsed)
    if (isValidPort(port)) ports.add(port)
  }
  const evaluateEgress = ({ origin, method, url }: AuthEgressRequest): EgressVerdict => {
    const exactAllowed = exact.has(origin)
    if (method === 'CONNECT') {
      if (exactAllowed || isOriginInScope(origin, subresourceScope)) return ALLOWED
      if (loopbackHosts.size > 0 && origin.startsWith('https://')) {
        if (exact.has(origin.replace(/^https:/i, 'http:'))) return ALLOWED
      }
      return { allowed: false, reason: `Form-login proxy denied CONNECT origin "${origin}".` }
    }
    if (url.protocol === 'http:' && !exactAllowed) {
      return {
        allowed: false,
        reason: `Form-login proxy denied non-allowlisted HTTP origin "${origin}".`,
      }
    }
    const isReadOnly = method === 'GET' || method === 'HEAD'
    if (exactAllowed || (isReadOnly && isOriginInScope(origin, subresourceScope))) return ALLOWED
    return { allowed: false, reason: `Form-login proxy denied out-of-scope origin "${origin}".` }
  }
  return Object.freeze<AuthOriginPolicy>({
    profile: 'form_login' as const,
    targetOrigins: subresourceScope,
    personaOrigins: exact,
    idpOrigins: new Set(
      authOrigins.filter(origin => !allowlistOrigins(allowlist).includes(origin)),
    ),
    allowLocalLab: false,
    scopePolicy: p.scopePolicy,
    custodyManifest: undefined,
    admitUrl: (raw: string, label: string) => admitBrowserHttpUrl(raw, false, label),
    // Wire-bearer capture scope is the persona allowlist itself (never the login-origin-widened subresource list).
    isInScope: (origin: string) => isOriginInScope(origin, allowlist),
    isExactAllowlisted: (origin: string) => exact.has(origin),
    cookieDomainAllowed: (domain: string) => cookieDomainInAllowlist(domain, allowlist),
    evaluateEgress,
    connectAllowed: (_hostname: string, port: number) => ports.has(port),
    withOperatorGrant: noOperatorGrant('form_login'),
    filterStorageState: (s, o) =>
      filterStorageStateBy(
        s,
        d => cookieDomainInAllowlist(d, allowlist),
        origin => exact.has(origin),
        o?.allowThirdPartyCookies ?? false,
      ),
  })
}

/**
 * Direct credential request target: HTTPS (plaintext only for an exactly allowlisted loopback lab), no URL
 * credentials, inside the persona allowlist scope, and a host that can anchor a credential scope. Refusal reasons
 * are the label-free tail of `assertCredentialTarget`'s `"<label> <reason>"` errors.
 */
function credentialFetchPolicy(p: ResolveAuthOriginPolicyParams): AuthOriginPolicy {
  const { allowlist } = p
  const exactAllowlisted = (origin: string) => isExactAllowlistedOrigin(origin, allowlist)
  const evaluateEgress = ({ url }: AuthEgressRequest): EgressVerdict => {
    if (url.protocol !== 'https:' && url.protocol !== 'http:')
      return { allowed: false, reason: 'must use HTTPS.' }
    if (url.username || url.password)
      return { allowed: false, reason: 'must not contain URL credentials.' }
    if (!isOriginInScope(url.origin, allowlist) && !exactAllowlisted(url.origin)) {
      return {
        allowed: false,
        reason: `host ${url.hostname} is outside the persona origin allowlist.`,
      }
    }
    const loopback = isLoopbackLiteral(url.hostname)
    if (url.protocol === 'http:' && !loopback) {
      return {
        allowed: false,
        reason: 'must use HTTPS; credentials are never sent over plaintext HTTP.',
      }
    }
    if (loopback && !exactAllowlisted(url.origin)) {
      return { allowed: false, reason: 'points at loopback without an explicit allowlist entry.' }
    }
    // A shared platform/private suffix (or a bare single label) is not a security boundary.
    if (!loopback && !isCredentialScopeHost(url.hostname)) {
      return {
        allowed: false,
        reason:
          `host ${url.hostname} is a shared public/private suffix or an opaque single-label host and cannot ` +
          'anchor a credential scope.',
      }
    }
    return ALLOWED
  }
  const origins = new Set(allowlistOrigins(allowlist))
  return Object.freeze<AuthOriginPolicy>({
    profile: 'credential_fetch' as const,
    targetOrigins: Object.freeze([...allowlist]),
    personaOrigins: origins,
    idpOrigins: new Set<string>(),
    allowLocalLab: false,
    scopePolicy: p.scopePolicy,
    custodyManifest: undefined,
    admitUrl: (raw: string, label: string) => admitBrowserHttpUrl(raw, false, label),
    isInScope: (origin: string) => isOriginInScope(origin, allowlist),
    isExactAllowlisted: exactAllowlisted,
    cookieDomainAllowed: (domain: string) => cookieDomainInAllowlist(domain, allowlist),
    evaluateEgress,
    connectAllowed: (hostname: string, port: number) =>
      [...origins].some(origin => {
        const parsed = new URL(origin)
        return (
          normalizeHostname(parsed.hostname) === normalizeHostname(hostname) &&
          defaultPortOf(parsed) === port
        )
      }),
    withOperatorGrant: noOperatorGrant('credential_fetch'),
    filterStorageState: (s, o) =>
      filterStorageStateBy(
        s,
        d => cookieDomainInAllowlist(d, allowlist),
        origin => origins.has(origin),
        o?.allowThirdPartyCookies ?? false,
      ),
  })
}

/** Resolve the one auth origin policy of `profile` (throws on an invalid target or out-of-ScopePolicy refresh target). */
export function resolveAuthOriginPolicy(p: ResolveAuthOriginPolicyParams): AuthOriginPolicy {
  switch (p.profile) {
    case 'interactive_capture': {
      const idpOrigins = new Set<string>()
      for (const entry of p.idpOrigins ?? []) {
        const normalized = validateAndNormalizeOriginEntry(
          entry,
          p.allowLocalLab,
          'idpOrigins',
          false,
        )
        if (normalized) idpOrigins.add(normalized)
      }
      const grants = [p.targetUrl.origin, ...p.allowlist, ...(p.idpOrigins ?? [])]
      return interactiveCapturePolicy(grants, {
        allowLocalLab: p.allowLocalLab,
        scopePolicy: p.scopePolicy,
        idpOrigins,
      })
    }
    case 'headless_refresh':
      return headlessRefreshPolicy(p)
    case 'form_login':
      return formLoginPolicy(p)
    case 'credential_fetch':
      return credentialFetchPolicy(p)
    default:
      return assertNever(p.profile)
  }
}

/** A policy slot the proxy and context guards read per request; `interactive_capture` swaps in operator grants. */
export interface AuthPolicyCell {
  current: AuthOriginPolicy
}

/**
 * The ONE auth loopback proxy (`EgressGateway.createLoopbackProxy`): every HTTP request and CONNECT tunnel is
 * admitted by `cell.current`. `credential_fetch` dials through `egressFetch` and never opens a browser proxy.
 */
export async function createAuthLoopbackProxy(
  cell: AuthPolicyCell,
  opts: {
    readonly egress: EgressBoundary
    readonly timeoutMs: number
    readonly resolveHost: ((hostname: string) => Promise<string[]>) | undefined
  },
): Promise<EgressLoopbackProxy> {
  const policy = cell.current
  const shared = {
    allowConnectPort: (port: number, hostname: string) =>
      cell.current.connectAllowed(hostname, port),
    allowOrigin: (origin: string, method: string, url: URL) =>
      cell.current.evaluateEgress({ origin, method, url }),
    ...(opts.resolveHost ? { resolveHost: opts.resolveHost } : {}),
    timeoutMs: opts.timeoutMs,
  }
  const lab = policy.allowLocalLab
  switch (policy.profile) {
    case 'interactive_capture':
      return await opts.egress.createLoopbackProxy({
        ...shared,
        allowLocalLab: lab,
        ...(lab ? { allowHttp: true } : {}),
        allowLocalLabOrigin: origin => cell.current.isExactAllowlisted(origin),
        maxResponseBytes: 12 * 1024 * 1024,
      })
    case 'headless_refresh':
      return await opts.egress.createLoopbackProxy({
        ...shared,
        allowLocalLab: lab,
        ...(lab ? { allowHttp: true } : {}),
        allowedOrigins: [...policy.personaOrigins, ...policy.idpOrigins],
        maxResponseBytes: 8 * 1024 * 1024,
      })
    case 'form_login': {
      const loopbackHosts = [...policy.personaOrigins].flatMap(origin => {
        const host = URL.canParse(origin) ? normalizeHostname(new URL(origin).hostname) : ''
        return host && isLoopbackLiteral(host) ? [host] : []
      })
      return await opts.egress.createLoopbackProxy({
        ...shared,
        // No `allowHttp` override: the gateway admits plaintext only for the exact allowlisted loopback hosts
        // (the JSON-login loopback grant); every non-loopback `http:` origin stays `scheme_blocked`.
        allowLocalLab: false,
        ...(loopbackHosts.length > 0
          ? { allowedLoopbackOnlyHosts: [...new Set(loopbackHosts)] }
          : {}),
        maxResponseBytes: 2 * 1024 * 1024,
      })
    }
    case 'credential_fetch':
      throw new Error(
        'credential_fetch policies dial through egressFetch; they never open a loopback proxy.',
      )
    default:
      return assertNever(policy.profile)
  }
}
