import { isIP } from 'node:net'
import {
  icannRegistrableDomain,
  isMultiTenantPublicSuffix,
  isPublicSuffixHost,
  registrableDomain,
} from '../../public-suffix.ts'
import type { ThirdPartyCnameClassification } from './subdomain-discovery-types.ts'

const SKIPPED_LOCAL_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.test',
  '.invalid',
  '.home.arpa',
]
const EXPLICIT_LOCAL_SWEEP_SUFFIXES = ['.local', '.internal', '.test', '.home.arpa']
export const VALID_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/

export function normalizeHostname(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, '')
}

export function isLocalSuffixHost(host: string): boolean {
  for (const suffix of SKIPPED_LOCAL_SUFFIXES) {
    if (host.endsWith(suffix)) return true
  }
  return false
}

function isExplicitLocalSweepHost(host: string): boolean {
  for (const suffix of EXPLICIT_LOCAL_SWEEP_SUFFIXES) {
    if (host.endsWith(suffix)) return true
  }
  return false
}

function isLocalOrNonPublicHost(hostname: string): boolean {
  const host = normalizeHostname(hostname)
  if (!host || host === 'localhost' || !host.includes('.')) return true
  if (host.startsWith('[') && host.endsWith(']')) return true
  if (isIP(host) !== 0) return true
  return isLocalSuffixHost(host)
}

function extractLocalApex(hostname: string): string | null {
  const host = normalizeHostname(hostname)
  if (!host || host === 'localhost' || !host.includes('.')) return null
  if (host.startsWith('[') && host.endsWith(']')) return null
  if (isIP(host) !== 0 || !VALID_HOSTNAME_RE.test(host)) return null
  if (!isExplicitLocalSweepHost(host)) return null
  if (host.endsWith('.home.arpa')) {
    const labels = host.split('.')
    if (labels.length < 3) return null
    return labels.slice(-3).join('.')
  }
  const labels = host.split('.')
  if (labels.length < 2) return null
  return labels.slice(-2).join('.')
}

/**
 * The single shared-tenant predicate: true when `hostname` is or resides under a PSL PRIVATE
 * multi-tenant suffix (e.g. `my-app.vercel.app`, `bar.github.io`, `acme.myshopify.com`,
 * `bucket.s3.amazonaws.com`). Sibling hosts under such a suffix are different security principals,
 * so apex/anchor widening refuses them. Vendors the PSL does not carry are refused by the RFC 4592
 * wildcard-DNS probe of the registrable apex before any widening (`subdomain-discovery-apex.ts`).
 */
export function isMultiTenantSaasHost(hostname: string): boolean {
  const host = normalizeHostname(hostname)
  if (!host) return false
  return isMultiTenantPublicSuffix(host)
}

export function isMultiTenantSaasOrigin(origin: string): boolean {
  try {
    return isMultiTenantSaasHost(new URL(origin).hostname)
  } catch {
    return false
  }
}

export function apexDomainOfHost(hostname: string): string | null {
  const host = normalizeHostname(hostname)
  if (isLocalOrNonPublicHost(host) || !VALID_HOSTNAME_RE.test(host)) return null
  if (isPublicSuffixHost(host) || isMultiTenantSaasHost(host)) return null
  const registrable = registrableDomain(host)
  if (!registrable || isPublicSuffixHost(registrable) || isMultiTenantSaasHost(registrable))
    return null
  return registrable
}

/**
 * Compute the strict auto-admission anchor host for an approved asset origin (`R2-H-5`):
 * - Anchors at the approved asset's hostname with only a leading `www.` stripped (never
 *   widening `tenant.vendor.io` or `app.corp.example` up to the registrable apex).
 * - Refuses local/IP hosts, bare public suffixes, and shared tenants (`isMultiTenantSaasHost`).
 */
export function autoAdmitAnchorForOrigin(origin: string): string | null {
  let url: URL
  try {
    url = new URL(origin)
  } catch {
    return null
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  const host = normalizeHostname(url.hostname)
  if (isLocalOrNonPublicHost(host) || !VALID_HOSTNAME_RE.test(host)) return null
  if (isPublicSuffixHost(host) || isMultiTenantSaasHost(host)) return null
  const anchor = host.startsWith('www.') ? host.slice(4) : host
  if (!anchor || !VALID_HOSTNAME_RE.test(anchor)) return null
  if (isPublicSuffixHost(anchor) || isMultiTenantSaasHost(anchor)) return null
  return anchor
}

/** Returns true strictly when `hostname` is a proper subdomain of `anchor` (`*.anchor`). */
export function matchesAutoAdmitAnchor(hostname: string, anchor: string): boolean {
  const host = normalizeHostname(hostname)
  const normAnchor = normalizeHostname(anchor)
  if (!host || !normAnchor) return false
  return host.endsWith(`.${normAnchor}`)
}

/**
 * Format a discovered subdomain origin while preserving the seed origin's scheme (`http:`
 * or `https:`) and explicit non-default port (e.g. `:8443` or `:8080`). Default ports
 * (`https:` + `443`, `http:` + `80`) are normalized away.
 */
export function formatSubdomainOrigin(hostname: string, parentOrigin: string): string {
  const normalizedHost = normalizeHostname(hostname)
  let protocol = 'https:'
  let port = ''
  try {
    const parsed = new URL(parentOrigin)
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      protocol = parsed.protocol
      const isDefaultPort =
        (parsed.protocol === 'https:' && (parsed.port === '' || parsed.port === '443')) ||
        (parsed.protocol === 'http:' && (parsed.port === '' || parsed.port === '80'))
      port = isDefaultPort ? '' : parsed.port
    }
  } catch {
    // Fallback to https default
  }
  return port ? `${protocol}//${normalizedHost}:${port}` : `${protocol}//${normalizedHost}`
}

/**
 * Returns the discoverable apex domain for an HTTP or HTTPS origin (preserving explicit
 * non-default ports such as `:8443` or `:8080`), or `null` when the origin is malformed,
 * non-HTTP(S), localhost, an IP literal, a shared multi-tenant PSL private suffix, or a
 * local/internal domain (unless `options.allowLocal` is explicitly set).
 */
export function extractDiscoverableApex(
  origin: string,
  options: { allowLocal?: boolean } = {},
): string | null {
  let url: URL
  try {
    url = new URL(origin)
  } catch {
    return null
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  const publicApex = apexDomainOfHost(url.hostname)
  if (publicApex) return publicApex
  if (options.allowLocal) {
    return extractLocalApex(url.hostname)
  }
  return null
}

export function isPublicDiscoverableOrigin(origin: string): boolean {
  return extractDiscoverableApex(origin) !== null
}

/**
 * Universal CNAME Apex Ownership Check:
 * Walks the resolved CNAME chain and compares each CNAME target's PSL registrable apex
 * against `targetHost`'s PSL registrable apex. Whenever a CNAME points to a different
 * apex it is classified as external/third-party (`thirdParty: true`, `externalCname: true`)
 * with `matchedVendor` and `cnameApex` set to the resolved external apex. There is no vendor
 * allowlist: DNS alone cannot tell a customer app on a PaaS/CDN from a multi-tenant SaaS, so
 * every cross-apex CNAME fails closed as third-party pending operator approval.
 */

export function classifyThirdPartyCname(
  cnames: readonly string[],
  targetHost?: string,
): ThirdPartyCnameClassification {
  const normalizedTarget = targetHost ? normalizeHostname(targetHost) : ''
  const targetPslApex = normalizedTarget ? registrableDomain(normalizedTarget) : null
  const targetIcannApex = normalizedTarget ? icannRegistrableDomain(normalizedTarget) : null
  const targetIsSharedTenant = normalizedTarget
    ? isMultiTenantPublicSuffix(normalizedTarget)
    : false

  let firstCname: string | null = null
  let firstCnameApex: string | null = null

  for (const raw of cnames) {
    const target = normalizeHostname(raw)
    if (!target) continue
    const cnamePslApex = registrableDomain(target)
    const cnameIcannApex = icannRegistrableDomain(target)
    const effectiveApex = cnameIcannApex ?? cnamePslApex ?? target
    if (firstCname === null) {
      firstCname = target
      firstCnameApex = effectiveApex
    }

    // Same-apex CNAME hop (e.g. `api.acme.co.uk -> lb.acme.co.uk`) stays first-party. On a PSL
    // shared-tenant host the PSL registrable domain is the ownership boundary, so a sibling tenant
    // under the same ICANN apex (`acme.github.io -> evil.github.io`) is never treated as same-owner.
    if (
      normalizedTarget &&
      (target === normalizedTarget ||
        (targetPslApex !== null && cnamePslApex !== null && cnamePslApex === targetPslApex) ||
        (!targetIsSharedTenant &&
          targetIcannApex !== null &&
          cnameIcannApex !== null &&
          cnameIcannApex === targetIcannApex))
    ) {
      continue
    }

    // External CNAME apex mismatch -> classify as third-party with the resolved apex.
    return {
      thirdParty: true,
      externalCname: true,
      matchedVendor: effectiveApex,
      cnameApex: effectiveApex,
      cnameTarget: target,
    }
  }

  return {
    thirdParty: false,
    externalCname: false,
    matchedVendor: null,
    cnameApex: firstCnameApex,
    cnameTarget: firstCname,
  }
}
