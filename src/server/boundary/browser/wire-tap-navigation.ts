/**
 * WireTap navigation helpers (split from `wire-tap.ts`): the affordance / UI-state fingerprint used as the
 * Operation Ledger `stateId`, the issuing document of a sub-resource, and the scope check of a document 3xx
 * passthrough. Header reads go through the shared case-insensitive `headerCI`.
 */
import { createHash } from 'node:crypto'
import { headerCI } from '../../core/http/header-read.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { originRoleFor } from '../../core/scope/policy.ts'
import { isRedirectStatus } from '../egress/gateway-headers.ts'
import { matchLabVendorHost, NO_LAB_VENDOR_ROUTES } from '../egress/lab-vendor-route.ts'
import type { Grant } from '../transport/broker.ts'
import type { TappedNavigation } from './browser-session-hydration.ts'
import { isAssetOriginAllowed } from './scoped-browser-request-policy.ts'
import type { AssetOriginScope } from './scoped-browser-types.ts'
import { deniedRequestOf, type DeniedRequest } from './wire-tap-nav-ledger.ts'

/** The request fields navigation helpers read (structurally the WireTap's tapped request). */
interface NavigationRequest {
  readonly url: URL
  readonly resourceType: string
  readonly headers: HeaderBag
  readonly navigation: TappedNavigation
}

/** The visit scope navigation helpers read (structurally a `WireTapSite`). */
interface NavigationScope {
  readonly grant: Pick<Grant, 'canRead' | 'labVendorRoutes' | 'scopePolicy'>
  readonly pageOrigin: string
  readonly secrets: readonly NamedSecret[]
  readonly onDenied: (denied: DeniedRequest) => void
}

/** 64-bit (16 hex) fingerprint of an affordance / UI-state tuple (route, persona, visible affordances). */
export function affordanceFingerprint(parts: readonly string[]): string {
  const hex = createHash('sha256').update(parts.join('\u0000')).digest('hex')
  return hex.substring(0, 16)
}

/** UI state that issued the request: the referring page route (SPA `pushState` updates it), else the request's own. */
export function requestStateParts(req: NavigationRequest, persona: string | undefined): string[] {
  const referer = headerCI(req.headers, 'referer')
  const state = (referer ? URL.parse(referer) : null) ?? req.url
  return [persona ?? '', state.origin, state.pathname, state.hash.split('?')[0] ?? '']
}

/** The document that issued a sub-resource request: its `Referer` when in-grant, else the visit's page origin root. */
export function requestPageUrl(site: NavigationScope, req: NavigationRequest): string {
  const referer = headerCI(req.headers, 'referer')
  const page = referer ? URL.parse(referer) : null
  if (page !== null && site.grant.canRead(page.origin)) return redact(page.href, site.secrets)
  return `${site.pageOrigin}/`
}

/**
 * Document 3xx passthrough: the redirect target Chromium should follow itself (so `window.location` and the SPA router
 * hydrate at the real post-redirect URL); the followed request is brokered like the first (`wire-tap-native-hops.ts`). An unparseable, non-http(s) or out-of-grant target is reported as a
 * full `redirect_refused` {@link DeniedRequest} (a root-document redirect is a root navigation attempt) and never
 * passed on (`null`); `undefined` when the response is not a document redirect. A sub-resource's is
 * {@link subresourceRedirectOf}.
 */
export function documentRedirectTarget(
  site: NavigationScope,
  req: NavigationRequest,
  status: number,
  responseHeaders: HeaderBag,
): URL | null | undefined {
  if (req.resourceType !== 'document' || status < 300 || status >= 400) return undefined
  const raw = headerCI(responseHeaders, 'location')
  if (!raw) return null
  const target = URL.parse(raw, req.url)
  if (
    target === null ||
    (target.protocol !== 'http:' && target.protocol !== 'https:') ||
    // A faked vendor page of the lab (`lab-vendor-route.ts`) is followed, and answered through the lab gate.
    (!site.grant.canRead(target.origin) &&
      matchLabVendorHost(site.grant.labVendorRoutes ?? NO_LAB_VENDOR_ROUTES, target).kind !==
        'vendor')
  ) {
    const href = target?.href ?? raw
    site.onDenied(deniedRequestOf(href, req.navigation, { kind: 'redirect_refused' }))
    return null
  }
  return target
}

/** A sub-resource's redirect: Chromium follows it (by its own CORS rules), or the host refuses its target first. */
export type SubresourceRedirect =
  | { readonly kind: 'none' }
  | { readonly kind: 'followed'; readonly target: URL }
  | { readonly kind: 'refused'; readonly code: 'malformed_location' | 'out_of_scope' }

/**
 * Judged before Chromium is handed the 3xx: a target the visit's scope gives no role is never followed. A target on the
 * redirecting origin itself needs none (a passive asset's host); every followed request is judged in full again.
 */
export function subresourceRedirectOf(
  site: NavigationScope & { readonly assetScope: AssetOriginScope | undefined },
  req: NavigationRequest,
  status: number,
  responseHeaders: HeaderBag,
): SubresourceRedirect {
  const location = headerCI(responseHeaders, 'location')
  if (req.resourceType === 'document' || !isRedirectStatus(status) || location === '')
    return { kind: 'none' }
  const target = URL.parse(location, req.url)
  if (target === null) return { kind: 'refused', code: 'malformed_location' }
  const { canRead, scopePolicy, labVendorRoutes } = site.grant
  const isAsset = whenCanonicalOrigin(origin => isAssetOriginAllowed(origin, site.assetScope))
  const inScope =
    target.origin === req.url.origin ||
    canRead(target.origin) ||
    (scopePolicy !== undefined && originRoleFor(scopePolicy, target.origin) !== null) ||
    isAsset(target.origin) ||
    matchLabVendorHost(labVendorRoutes ?? NO_LAB_VENDOR_ROUTES, target).kind === 'vendor'
  const web = target.protocol === 'http:' || target.protocol === 'https:'
  return web && inScope ? { kind: 'followed', target } : { kind: 'refused', code: 'out_of_scope' }
}
