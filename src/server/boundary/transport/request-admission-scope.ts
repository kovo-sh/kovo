/**
 * Tier conversion, and URL/port/origin scope primitives for request admission
 * (split from `request-admission.ts`).
 */
import type { CapabilityTier } from '../../../domain.ts'
import { canonicalPathAndQuery, originRoleFor } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { grantAllowsLocalLab, resolveSafetyConfig } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import { isLoopbackLiteral, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { AdmissionTier } from './request-admission-types.ts'
import type { AdmissionGrant } from './request-admission.ts'

// ---------------------------------------------------------------------------
// Tier conversion helpers
// ---------------------------------------------------------------------------

export function admissionTierToCapabilityTier(
  tier: CapabilityTier | AdmissionTier | undefined,
): CapabilityTier {
  if (tier === undefined) return 1
  if (typeof tier === 'number') return tier
  switch (tier) {
    case 'passive':
      return 1
    case 'supervised':
      return 2
    case 'autonomous':
      return 3
  }
}

export function capabilityTierToAdmissionTier(
  tier: CapabilityTier | AdmissionTier | undefined,
): AdmissionTier {
  const numeric = admissionTierToCapabilityTier(tier)
  switch (numeric) {
    case 1:
      return 'passive'
    case 2:
      return 'supervised'
    case 3:
      return 'autonomous'
  }
}

// ---------------------------------------------------------------------------
// URL, port, origin scope, header & denylist primitives
// ---------------------------------------------------------------------------

export function isLocalLabEnabled(
  grant: Pick<AdmissionGrant, 'allowLocalLab'>,
  env?: ConfigEnv,
): boolean {
  return grantAllowsLocalLab(grant, env)
}

export function operatorApprovedPorts(env?: ConfigEnv): readonly number[] {
  return resolveSafetyConfig(env).allowedPorts
}

export function isPortAllowed(
  port: string,
  protocol: string,
  allowedPorts?: readonly number[],
  env?: ConfigEnv,
): boolean {
  if (!port) return true
  const defaultPort = protocol === 'https:' ? '443' : '80'
  if (port === defaultPort) return true
  const numeric = Number(port)
  if (!Number.isInteger(numeric)) return false
  return Boolean(allowedPorts?.includes(numeric)) || operatorApprovedPorts(env).includes(numeric)
}

/**
 * The ONE plaintext-loopback grant rule shared by broker admission, redirect hops, the browser WireTap classifier,
 * and the egress loopback proxies: an exact in-scope (`canRead`: scheme + host + port) origin on a loopback LITERAL
 * host. Loopback bytes never leave the machine, so the plaintext/port gates have nothing to protect there, while a
 * sibling port, a DNS name resolving to loopback, RFC1918/ULA, and metadata hosts stay refused.
 */
export function isGrantedLoopbackOrigin(
  origin: CanonicalOrigin,
  canRead: (origin: CanonicalOrigin) => boolean,
): boolean {
  let parsed: URL
  try {
    parsed = new URL(origin)
  } catch {
    return false
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false
  if (parsed.username || parsed.password) return false
  return isLoopbackLiteral(parsed.hostname) && canRead(origin)
}

/** `grantedLoopback`: the URL's origin passed {@link isGrantedLoopbackOrigin} (plaintext + exact port admitted). */
export function isSafeAdmissionUrl(
  url: URL,
  allowQuery: boolean,
  localLab: boolean,
  grantedLoopback: boolean,
  allowedPorts?: readonly number[],
  env?: ConfigEnv,
): boolean {
  const plaintextAllowed = localLab || grantedLoopback
  const validProtocol = url.protocol === 'https:' || (plaintextAllowed && url.protocol === 'http:')
  if (!validProtocol || url.username || url.password || url.hash) return false
  if (!plaintextAllowed && !isPortAllowed(url.port, url.protocol, allowedPorts, env)) return false
  if (!allowQuery && !localLab && url.search) return false
  const full = url.pathname + url.search
  return canonicalPathAndQuery(full) !== null && !url.pathname.startsWith('//')
}

export function isOriginInGrantScope(
  grant: Pick<AdmissionGrant, 'canRead' | 'scopePolicy'>,
  origin: CanonicalOrigin,
  effectiveScopePolicy?: ScopePolicy,
): boolean {
  const policy = effectiveScopePolicy ?? grant.scopePolicy
  if (policy) {
    const role = originRoleFor(policy, origin)
    if (!role) return false
    if (role === 'auth' || role === 'asset') return true
  }
  return grant.canRead(origin)
}
