/**
 * WireTap navigation helpers (split from `wire-tap.ts`): the router-history init script, the affordance / UI-state
 * fingerprint used as the Operation Ledger `stateId`, the issuing document of a sub-resource, and the scope check of a
 * document 3xx passthrough. Header reads go through the shared case-insensitive `headerCI`.
 */
import { createHash } from 'node:crypto'
import { headerCI } from '../../core/http/header-read.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { matchLabVendorHost, NO_LAB_VENDOR_ROUTES } from '../egress/lab-vendor-route.ts'
import type { Grant } from '../transport/broker.ts'
import type { TappedNavigation } from './wire-tap-document-load.ts'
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
  readonly grant: Pick<Grant, 'canRead' | 'labVendorRoutes'>
  readonly pageOrigin: string
  readonly secrets: readonly NamedSecret[]
  readonly onDenied: (denied: DeniedRequest) => void
}

/** 64-bit (16 hex) fingerprint of an affordance / UI-state tuple (route, persona, visible affordances). */
export function affordanceFingerprint(parts: readonly string[]): string {
  const hex = createHash('sha256').update(parts.join('\u0000')).digest('hex')
  return hex.substring(0, 16)
}

/**
 * Router-history capture: SPA client-side navigations (`pushState`, `replaceState`, `hashchange`, `popstate`)
 * append a bounded, value-free trail (pathname + hash route, never query strings) to a hidden window slot.
 */
export const routerTrailInitScript = `
(() => {
  if (Object.prototype.hasOwnProperty.call(window, '__kovoRouterTrail')) return;
  const trail = [];
  Object.defineProperty(window, '__kovoRouterTrail', { value: trail, writable: false, configurable: false, enumerable: false });
  const note = (kind) => {
    try {
      if (trail.length >= 256) trail.shift();
      trail.push({ kind, path: location.pathname, hashRoute: String(location.hash || '').split('?')[0], at: Date.now() });
    } catch (_err) { /* never break the page */ }
  };
  for (const name of ['pushState', 'replaceState']) {
    const original = history[name];
    if (typeof original !== 'function') continue;
    history[name] = function (...args) { const out = original.apply(this, args); note(name); return out; };
  }
  window.addEventListener('hashchange', () => note('hashchange'), true);
  window.addEventListener('popstate', () => note('popstate'), true);
})();
`

/** UI state that issued the request: the referring page route (SPA `pushState` updates it), else the request's own. */
export function requestStateParts(req: NavigationRequest, persona: string | undefined): string[] {
  let state = req.url
  const referer = headerCI(req.headers, 'referer')
  if (referer) {
    try {
      state = new URL(referer)
    } catch {
      /* keep request URL */
    }
  }
  return [persona ?? '', state.origin, state.pathname, state.hash.split('?')[0] ?? '']
}

/** The document that issued a sub-resource request: its `Referer` when in-grant, else the visit's page origin root. */
export function requestPageUrl(site: NavigationScope, req: NavigationRequest): string {
  const referer = headerCI(req.headers, 'referer')
  if (referer) {
    try {
      const page = new URL(referer)
      if (site.grant.canRead(page.origin)) return redact(page.href, site.secrets)
    } catch {
      /* fall back to the page origin */
    }
  }
  return `${site.pageOrigin}/`
}

/**
 * Document 3xx passthrough: the redirect target Chromium should follow natively (so `window.location` and the SPA
 * router hydrate at the real post-redirect URL). An unparseable, non-http(s) or out-of-grant target is reported as a
 * full `redirect_refused` {@link DeniedRequest} (a root-document redirect is a root navigation attempt) and never
 * passed on (`null`); `undefined` when the response is not a document redirect.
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
