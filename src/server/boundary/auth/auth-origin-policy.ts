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
 *
 * `form_login` / `credential_fetch` resolved with `allowLocalLab` (a local-lab project on a lab-enabled server) also
 * admit plaintext for exactly allowlisted lab origins ({@link isLabCredentialOrigin}); every other origin stays HTTPS.
 */
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { defaultScopeEvaluator as scopeEvaluator } from '../../core/scope/spi.ts'
import { isCredentialScopeHost, isIpLiteralHost, normalizeHostname } from '../../public-suffix.ts'
import type { PlaywrightStorageState } from '../custody/vault.ts'
import { classifyDetailedAddress, isLoopbackLiteral } from '../egress/gateway.ts'
import type { EgressLoopbackProxy, EgressPolicy } from '../egress/gateway.ts'
import type { LoopbackForwardHop } from '../egress/gateway-types.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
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
import { keepLabSecureCookies } from './lab-secure-cookie.ts'
import {
  isLocalLabAutoApprovalOrigin,
  stripBracketsAndZone,
} from '../../core/ports/floor-and-load.ts'
import {
  admitBrowserHttpUrl,
  assertAllowedBrowserHost,
  cookieMatchesAllowedOrigins,
  defaultPortOf,
  filterStorageStateBy,
  isValidPort,
  validateAndNormalizeOriginEntry,
  wwwSiblingOrigin,
} from './auth-origin-admission.ts'

export {
  admitBrowserHttpUrl,
  cookieMatchesAllowedOrigins,
  livenessEvidenceOrigin,
  validateAndNormalizeOriginEntry,
  wwwSiblingOrigin,
} from './auth-origin-admission.ts'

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
  evaluateEgress(req: AuthEgressRequest): EgressVerdict
  connectAllowed(hostname: string, port: number): boolean
  /** `interactive_capture` only: the policy with `origin` added to the operator grants (other profiles throw). */
  withOperatorGrant(origin: string): AuthOriginPolicy
  /** The single cookie-scope surface: cookies outside the profile's scope (incl. public suffixes) are dropped. */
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
  /**
   * `form_login` only: the registered sign-in providers' declared asset origins (`PersonaSignIn.assetOrigins`), HTTPS
   * subresource reads only (other profiles ignore it).
   */
  readonly assetOrigins: readonly string[] | undefined
  readonly scopePolicy: ScopePolicy | undefined
  readonly custodyManifest: ObservedCustodyManifest | undefined
}

/** The refusal tail for a plaintext credential destination: the HTTPS rule plus its one remediation. */
const PLAINTEXT_CREDENTIAL_REFUSAL =
  'must use HTTPS; credentials are never sent over plaintext HTTP. Plaintext sign-in is allowed only on a ' +
  'local-lab project for a lab origin (localhost, a private IP, or a lab service name such as http://app:3000); ' +
  'otherwise serve the app over HTTPS.'

/**
 * Kovo's own local lab: under a `form_login` / `credential_fetch` policy resolved with `allowLocalLab` (the persona's
 * project is `local-lab` on a lab-enabled server), plaintext credentials and a lab-network address are admitted only
 * for an exactly allowlisted origin that passes the approval judge's lab-origin predicate
 * (`isLocalLabAutoApprovalOrigin`: loopback, RFC1918, single-label lab service names). Public names never qualify.
 */
export function isLabCredentialOrigin(
  policy: Pick<AuthOriginPolicy, 'allowLocalLab' | 'isExactAllowlisted'>,
  origin: string,
): boolean {
  return (
    policy.allowLocalLab &&
    policy.isExactAllowlisted(origin) &&
    isLocalLabAutoApprovalOrigin(origin)
  )
}

/**
 * A resolved credential-host address admitted for connect: public always; loopback only for an exactly allowlisted
 * origin or a lab credential origin; private (RFC1918/ULA) only for a lab credential origin
 * ({@link isLabCredentialOrigin}). Metadata/link-local and every other special-use range are never admitted.
 */
export function isCredentialAddressAdmitted(
  address: string,
  grant: { readonly exactAllowlisted: boolean; readonly labOrigin: boolean },
): boolean {
  const kind = classifyDetailedAddress(address)
  if (kind === 'public') return true
  if (kind === 'loopback') return grant.exactAllowlisted || grant.labOrigin
  return kind === 'private' && grant.labOrigin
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
 * Form/OIDC login browser: exact origins (allowlist + login origin) are reachable with any method; other in-scope
 * origins (the allowlist + login origin scope) only read-only; plaintext only exactly. `idpOrigins` are the lab sign-in
 * identity providers the host registered for the persona (`lab-sign-in-providers.ts`): HTTPS only, any method (the
 * sign-in widget navigates and submits there), and never an exact credential origin (no cookie, storage or bearer
 * capture, no lab plaintext grant). `assetOrigins` are those providers' declared asset hosts: HTTPS reads only.
 */
function formLoginPolicy(p: ResolveAuthOriginPolicyParams): AuthOriginPolicy {
  const { allowlist } = p
  const loginOrigin = p.targetUrl.origin
  const exact = new Set<string>([...allowlistOrigins(allowlist), loginOrigin])
  const signInProviders = new Set<string>()
  for (const entry of p.idpOrigins ?? []) {
    const normalized = validateAndNormalizeOriginEntry(entry, false, 'idpOrigins', true)
    if (normalized && !exact.has(normalized)) signInProviders.add(normalized)
  }
  // Declared sign-in asset origins: CONNECT and GET/HEAD over HTTPS only (the route guard refuses a document there),
  // never an exact origin, so no navigation, submit, cookie, storage or bearer capture.
  const signInAssets = new Set<string>()
  for (const entry of p.assetOrigins ?? []) {
    const normalized = validateAndNormalizeOriginEntry(entry, false, 'assetOrigins', true)
    if (normalized && !exact.has(normalized) && !signInProviders.has(normalized)) {
      signInAssets.add(normalized)
    }
  }
  const lab = { allowLocalLab: p.allowLocalLab, isExactAllowlisted: (o: string) => exact.has(o) }
  const subresourceScope = Object.freeze([...allowlist, loginOrigin])
  const loopbackHosts = new Set<string>()
  const ports = new Set<number>([443])
  for (const origin of [...exact, ...signInProviders]) {
    if (!URL.canParse(origin)) continue
    const parsed = new URL(origin)
    const host = normalizeHostname(parsed.hostname)
    if (host && isLoopbackLiteral(host)) loopbackHosts.add(host)
    const port = defaultPortOf(parsed)
    if (isValidPort(port)) ports.add(port)
  }
  const evaluateEgress = ({ origin, method, url }: AuthEgressRequest): EgressVerdict => {
    if (signInProviders.has(origin) && url.protocol === 'https:') return ALLOWED
    const assetRead = method === 'CONNECT' || method === 'GET' || method === 'HEAD'
    if (signInAssets.has(origin) && url.protocol === 'https:' && assetRead) return ALLOWED
    const exactAllowed = exact.has(origin)
    if (method === 'CONNECT') {
      if (exactAllowed || isOriginInScope(origin, subresourceScope)) return ALLOWED
      if (loopbackHosts.size > 0 && origin.startsWith('https://')) {
        if (exact.has(origin.replace(/^https:/i, 'http:'))) return ALLOWED
      }
      return { allowed: false, reason: `Form-login proxy denied CONNECT origin "${origin}".` }
    }
    // Plaintext only to an exact loopback origin or an exact local-lab origin (never a public `http:` name).
    const plaintextAllowed =
      exactAllowed && (isLoopbackLiteral(url.hostname) || isLabCredentialOrigin(lab, origin))
    if (url.protocol === 'http:' && !plaintextAllowed) {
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
    idpOrigins: signInProviders,
    allowLocalLab: p.allowLocalLab,
    scopePolicy: p.scopePolicy,
    custodyManifest: undefined,
    admitUrl: (raw: string, label: string) => admitBrowserHttpUrl(raw, false, label),
    // Wire-bearer capture scope is the persona allowlist itself (never the login-origin-widened subresource list).
    isInScope: (origin: string) => isOriginInScope(origin, allowlist),
    isExactAllowlisted: (origin: string) => exact.has(origin),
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
  const lab = { allowLocalLab: p.allowLocalLab, isExactAllowlisted: exactAllowlisted }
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
    const labOrigin = isLabCredentialOrigin(lab, url.origin)
    if (url.protocol === 'http:' && !loopback && !labOrigin) {
      return { allowed: false, reason: PLAINTEXT_CREDENTIAL_REFUSAL }
    }
    if (loopback && !exactAllowlisted(url.origin)) {
      return { allowed: false, reason: 'points at loopback without an explicit allowlist entry.' }
    }
    // A shared platform/private suffix (or a bare single label) is not a security boundary; an exact lab service
    // name is (it only resolves on the isolated lab network).
    if (!loopback && !labOrigin && !isCredentialScopeHost(url.hostname)) {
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
    allowLocalLab: p.allowLocalLab,
    scopePolicy: p.scopePolicy,
    custodyManifest: undefined,
    admitUrl: (raw: string, label: string) => admitBrowserHttpUrl(raw, false, label),
    isInScope: (origin: string) => isOriginInScope(origin, allowlist),
    isExactAllowlisted: exactAllowlisted,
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

/** A request must still pass the live policy at its dial; a tunnel was admitted by `connectAllowed` and is unreadable. */
async function admitAuthForward(cell: AuthPolicyCell, hop: LoopbackForwardHop): Promise<void> {
  if (hop.kind === 'tunnel') return
  const { method, url } = hop
  const verdict = cell.current.evaluateEgress({ origin: url.origin, method, url })
  if (!verdict.allowed) throw new Error(verdict.reason)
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
    /** The lab vendor relay's upstreams (`browser/lab-vendor-relay.ts`): empty outside a lab sign-in. */
    readonly labVendorUpstreams: VirtualUpstreamMap
    /** Every request or tunnel the proxy refused; `undefined` = the caller does not report them. */
    readonly onDenied: EgressPolicy['onDenied']
  },
): Promise<EgressLoopbackProxy> {
  const policy = cell.current
  const shared = {
    allowConnectPort: (port: number, hostname: string) =>
      cell.current.connectAllowed(hostname, port),
    allowOrigin: (origin: string, method: string, url: URL) =>
      cell.current.evaluateEgress({ origin, method, url }),
    // Asked again right before the dial: the policy cell may have changed while the host resolved.
    admitForward: (hop: LoopbackForwardHop) => admitAuthForward(cell, hop),
    ...(opts.resolveHost ? { resolveHost: opts.resolveHost } : {}),
    timeoutMs: opts.timeoutMs,
    ...(opts.onDenied ? { onDenied: opts.onDenied } : {}),
  }
  const lab = policy.allowLocalLab
  switch (policy.profile) {
    case 'interactive_capture':
      return await opts.egress.createLoopbackProxy({
        ...shared,
        allowLocalLab: lab,
        ...(lab ? { allowHttp: true } : {}),
        allowLocalLabOrigin: origin => cell.current.isExactAllowlisted(origin),
      })
    case 'headless_refresh':
      return await opts.egress.createLoopbackProxy({
        ...shared,
        allowLocalLab: lab,
        ...(lab ? { allowHttp: true } : {}),
        allowedOrigins: [...policy.personaOrigins, ...policy.idpOrigins],
      })
    case 'form_login': {
      const loopbackHosts = [...policy.personaOrigins].flatMap(origin => {
        const host = URL.canParse(origin) ? normalizeHostname(new URL(origin).hostname) : ''
        return host && isLoopbackLiteral(host) ? [host] : []
      })
      const labOrigins = new Set(
        [...policy.personaOrigins].filter(origin => isLabCredentialOrigin(cell.current, origin)),
      )
      return await opts.egress.createLoopbackProxy({
        ...shared,
        // No `allowHttp` override: the gateway admits plaintext only for the exact allowlisted loopback hosts
        // (the JSON-login loopback grant) and, on a local-lab project, the exact lab origins the policy's
        // `evaluateEgress` admits; every other `http:` origin stays refused.
        allowLocalLab: labOrigins.size > 0,
        allowLocalLabOrigin: origin => labOrigins.has(origin),
        // A lab origin's `Secure` session cookie survives plain HTTP in the sign-in browser (`lab-secure-cookie.ts`).
        transformResponseHeaders: keepLabSecureCookies(origin => labOrigins.has(origin)),
        ...(loopbackHosts.length > 0
          ? { allowedLoopbackOnlyHosts: [...new Set(loopbackHosts)] }
          : {}),
        // Every connection to a faked vendor host (redirect hops included) goes to the lab vendor relay, never DNS.
        virtualUpstreams: opts.labVendorUpstreams,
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
