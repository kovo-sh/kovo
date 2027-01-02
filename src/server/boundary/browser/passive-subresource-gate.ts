/**
 * Passive subresources a page may load from origins outside the visit's scope (`layer: boundary`): the CDN scripts and
 * stylesheets an in-scope document references, and the module chunks those scripts import. Without them a client-rendered
 * app never hydrates, and a refused load is a host intervention that disqualifies the page's own later navigation.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import {
  toCanonicalOrigin,
  whenCanonicalOrigin,
  type CanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { isRedirectStatus } from '../egress/gateway-headers.ts'
import { matchLabVendorHost, NO_LAB_VENDOR_ROUTES } from '../egress/lab-vendor-route.ts'
import type { Grant } from '../transport/broker.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'
import { corsFulfillHeaders } from './cors-fulfill-parity.ts'
import { RunScopedGrantCache } from './browser-run-scoped-grant-cache.ts'
import {
  isUnscopedSubresourceOrigin,
  passiveSubresourceAssetScope,
  passiveSubresourceGrant,
  verifySubresourceIntegrity,
  type PassiveSubresourceLedger,
  type PassiveSubresourceReference,
} from './scoped-browser-request-policy.ts'
import type { AssetOriginScope } from './scoped-browser-types.ts'
import type { WireTapRoute, WireTapSite } from './wire-tap.ts'

/** Read-through pin of one document-referenced subresource: the first fetched 2xx (or redirect) every later visit sees. */
interface PinnedSubresource {
  readonly status: number
  readonly headers: Record<string, string> | undefined
  readonly contentType: string | undefined
  readonly bytes: Buffer
  readonly sha256: string
}

// kovo-cap: physical:BROWSER_PASSIVE_SUBRESOURCE_PINS — per-grant pinned subresource entries / total body bytes.
const PASSIVE_SUBRESOURCE_PIN_ENTRIES = 512
// kovo-cap: physical:BROWSER_PASSIVE_SUBRESOURCE_PINS
const PASSIVE_SUBRESOURCE_PIN_BYTES = 33_554_432

export interface SubresourcePins {
  /** By {@link pinKeyOf}. */
  readonly entries: Map<string, PinnedSubresource>
  bytes: number
}

/**
 * Host read-through pin cache keyed by the visit grant (one bound grant spans a round's probe AND control visits) and
 * the exact subresource URL and `Origin` it was asked with: both arms execute byte-identical (SHA-256 pinned) third-party
 * code, and a re-visit never re-fetches it (offline / no-egress benches stay deterministic). One store per
 * `ScopedBrowser`, evicted per run by `ScopedBrowser.releaseRun`.
 */
export type SubresourcePinStore = RunScopedGrantCache<SubresourcePins>

export function createSubresourcePinStore(): SubresourcePinStore {
  return new RunScopedGrantCache<SubresourcePins>(() => ({ entries: new Map(), bytes: 0 }))
}

/**
 * Which answer of the asset host a request is given: that to its own URL and `Origin` (none on a load in no CORS mode). A
 * host may permit a read, or choose its bytes, by that header alone, so one kind's answer never stands in for another's.
 */
const pinKeyOf = (request: ReturnType<WireTapRoute['request']>, href: string): string =>
  `${headerCI(request.headers(), 'origin')} ${href}`

type WireTapHandler = (route: WireTapRoute) => Promise<void> | void

/** Whether a request on an origin outside the visit's scope is one of the page's own passive subresources. */
type SubresourceAdmission =
  | { readonly kind: 'document_referenced'; readonly ref: PassiveSubresourceReference }
  /** A script (an ES-module import, a lazy chunk) on an origin a document-referenced script already ran from. */
  | {
      readonly kind: 'imported_by_pinned_origin'
      readonly origin: CanonicalOrigin
      readonly resourceType: 'script'
    }
  | {
      readonly kind: 'refused'
      readonly reason: 'unpinned_origin' | 'disallowed_method' | 'disallowed_resource_type'
    }

type Admitted = Exclude<SubresourceAdmission, { kind: 'refused' }>

function resourceTypeOf(admission: Admitted): string {
  switch (admission.kind) {
    case 'document_referenced':
      return admission.ref.kind
    case 'imported_by_pinned_origin':
      return admission.resourceType
    default:
      return assertNever(admission, 'SubresourceAdmission')
  }
}

/** Why the gate refused one subresource request. */
export type SubresourceRefusal =
  | Extract<SubresourceAdmission, { kind: 'refused' }>['reason']
  | 'integrity_unverified'
  | 'pin_ceiling'

/** How a browser surface treats subresources on origins outside its scope; every WireTap assembly names one. */
export type SubresourceGatePolicy =
  | { readonly kind: 'document_referenced'; readonly gate: PassiveSubresourceGate }
  | { readonly kind: 'strict_scope_only'; readonly reason: 'unarmed_visit' }

/**
 * The gate in front of the ONE WireTap route handler. It decides only subresource requests on origins nothing else in the
 * visit's scope admits ({@link isUnscopedSubresourceOrigin}); a navigation is never a subresource and stays the WireTap's,
 * and so does every hop to a faked vendor host of the grant's lab (`wire-tap-lab-vendor.ts` answers it, whatever its type).
 * An admitted request is a credential-free `GET` through the WireTap / broker as passive asset hydration (no persona,
 * session jar, cookie / `Authorization` / `x-*` header). The first 2xx bytes are SRI-checked when the document declares an
 * `integrity` (a mismatch or unparseable value refuses fail-closed) and SHA-256 pinned per URL and `Origin`; later pages
 * of the grant are served the pinned bytes, so probe and clean twin run identical third-party code. A redirect is pinned
 * too, and Chromium follows it: its target on the same origin is the same subresource. Everything else is refused.
 */
export class PassiveSubresourceGate {
  readonly #deps: {
    readonly grant: Grant
    readonly assetScope: () => AssetOriginScope | undefined
    readonly allowLocalLab: boolean
    readonly ledger: PassiveSubresourceLedger
    readonly pins: SubresourcePins
    readonly refuse: (url: string, reason: SubresourceRefusal) => void
  }
  readonly #owns: (origin: string) => boolean
  /** Origins a document-referenced script of this page was served from. */
  readonly #scriptOrigins = new Set<CanonicalOrigin>()
  /** Targets (on the same origin) of the redirects admitted subresources of this page were answered with. */
  readonly #redirectTargets = new Map<string, Admitted>()
  /** Asset origin of the admitted hop whose WireTap site is resolving right now (set only synchronously around it). */
  #admittedOrigin: string | null = null

  constructor(deps: {
    readonly grant: Grant
    readonly assetScope: () => AssetOriginScope | undefined
    readonly allowLocalLab: boolean
    readonly ledger: PassiveSubresourceLedger
    readonly pins: SubresourcePins
    readonly refuse: (url: string, reason: SubresourceRefusal) => void
  }) {
    this.#deps = deps
    this.#owns = whenCanonicalOrigin(origin =>
      isUnscopedSubresourceOrigin(origin, deps.grant, deps.assetScope(), deps.allowLocalLab),
    )
  }

  /** `site` for the hop resolving now: an admitted hop's origin joins the asset scope alone, and no jar rides it. */
  siteOf(site: WireTapSite): WireTapSite {
    const origin = this.#admittedOrigin
    if (origin === null) return site
    return {
      ...site,
      grant: passiveSubresourceGrant(site.grant, origin),
      assetScope: passiveSubresourceAssetScope(site.assetScope, origin),
      brokerScope: {
        ...site.brokerScope,
        ...{ session: undefined, forkFromRound: undefined, csrfBind: undefined },
      },
    }
  }

  async intercept(route: WireTapRoute, next: WireTapHandler): Promise<void> {
    const request = route.request()
    const url = URL.parse(request.url())
    if (
      url === null ||
      (url.protocol !== 'http:' && url.protocol !== 'https:') ||
      request.resourceType() === 'document' ||
      // Read per request: a grant's lab routes are a live view of the project's registration.
      matchLabVendorHost(this.#deps.grant.labVendorRoutes ?? NO_LAB_VENDOR_ROUTES, url).kind ===
        'vendor' ||
      !this.#owns(url.origin)
    )
      return next(route)
    url.hash = ''
    const admission = this.#admissionOf(url, request.method(), request.resourceType())
    if (admission.kind === 'refused') return this.#deny(route, admission.reason)
    const { href, origin } = url
    const pinned = this.#deps.pins.entries.get(pinKeyOf(request, href))
    if (pinned !== undefined) return this.#serve(route, admission, href, pinned)
    // The WireTap resolves its site synchronously inside `next`: only this hop sees the widened passive asset grant.
    this.#admittedOrigin = origin
    let handled: Promise<void> | void
    try {
      handled = next(this.#pinning(route, admission, href))
    } finally {
      this.#admittedOrigin = null
    }
    await handled
  }

  #admissionOf(url: URL, method: string, resourceType: string): SubresourceAdmission {
    if (method.toUpperCase() !== 'GET') return { kind: 'refused', reason: 'disallowed_method' }
    const ref = this.#deps.ledger.referenceFor(url)
    if (ref !== undefined && resourceType === ref.kind) return { kind: 'document_referenced', ref }
    const redirected = this.#redirectTargets.get(url.href)
    if (redirected !== undefined && resourceType === resourceTypeOf(redirected)) return redirected
    if (resourceType !== 'script') return { kind: 'refused', reason: 'disallowed_resource_type' }
    const origin = toCanonicalOrigin(url.origin)
    return origin !== null && this.#scriptOrigins.has(origin)
      ? { kind: 'imported_by_pinned_origin', origin, resourceType }
      : { kind: 'refused', reason: 'unpinned_origin' }
  }

  async #deny(route: WireTapRoute, reason: SubresourceRefusal): Promise<void> {
    this.#deps.refuse(route.request().url(), reason)
    await route.abort('blockedbyclient').catch(reportCustodyFailure('route_abort'))
  }

  /** The admitted request's bytes satisfy what the document declared of them (an import declares nothing). */
  #integrityHolds(admission: Admitted, bytes: Buffer): boolean {
    switch (admission.kind) {
      case 'document_referenced': {
        const check = verifySubresourceIntegrity(admission.ref.integrity, bytes)
        return check === 'absent' || check === 'verified'
      }
      case 'imported_by_pinned_origin':
        return true
      default:
        return assertNever(admission, 'SubresourceAdmission')
    }
  }

  async #serve(
    route: WireTapRoute,
    admission: Admitted,
    href: string,
    pin: PinnedSubresource,
  ): Promise<void> {
    if (isRedirectStatus(pin.status)) this.#admitTarget(admission, href, pin.headers)
    else if (!this.#integrityHolds(admission, pin.bytes))
      return this.#deny(route, 'integrity_unverified')
    else {
      // Reported by the URL the document names, wherever its redirects ended.
      const declared = admission.kind === 'document_referenced' ? admission.ref.href : href
      this.#deps.ledger.recordPinned(declared, pin.sha256)
      const origin = toCanonicalOrigin(new URL(href).origin)
      if (
        origin !== null &&
        admission.kind === 'document_referenced' &&
        admission.ref.kind === 'script'
      )
        this.#scriptOrigins.add(origin)
    }
    await route
      .fulfill({
        status: pin.status,
        headers: corsFulfillHeaders(route.request(), new URL(href), pin.headers ?? {}),
        ...(pin.contentType ? { contentType: pin.contentType } : {}),
        body: pin.bytes,
      })
      .catch(reportCustodyFailure('route_fulfill'))
  }

  /** The declared integrity is of the bytes the redirect ends at: the target keeps the admission. */
  #admitTarget(admission: Admitted, href: string, headers: PinnedSubresource['headers']): void {
    const target = URL.parse(headerCI(headers, 'location'), href)
    if (target === null || target.origin !== new URL(href).origin) return
    target.hash = ''
    this.#redirectTargets.set(target.href, admission)
  }

  /** The brokered response pins (SRI-checked) before Chromium sees it; a concurrent earlier pin wins. */
  #pinning(route: WireTapRoute, admission: Admitted, href: string): WireTapRoute {
    const { pins } = this.#deps
    const key = pinKeyOf(route.request(), href)
    return {
      request: () => route.request(),
      abort: code => route.abort(code),
      fulfill: async response => {
        const status = response.status ?? 200
        if (!isRedirectStatus(status) && (status < 200 || status >= 300))
          return route.fulfill(response)
        const body = response.body ?? ''
        const bytes = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8')
        const existing = pins.entries.get(key)
        if (existing !== undefined) return this.#serve(route, admission, href, existing)
        // A subresource the host can no longer pin would differ between arms: refused fail-closed, never unpinned.
        if (
          pins.entries.size >= PASSIVE_SUBRESOURCE_PIN_ENTRIES ||
          pins.bytes + bytes.length > PASSIVE_SUBRESOURCE_PIN_BYTES
        )
          return this.#deny(route, 'pin_ceiling')
        if (!isRedirectStatus(status) && !this.#integrityHolds(admission, bytes))
          return this.#deny(route, 'integrity_unverified')
        const pin: PinnedSubresource = {
          status,
          headers: response.headers,
          contentType: response.contentType,
          bytes,
          sha256: createHash('sha256').update(bytes).digest('hex'),
        }
        pins.entries.set(key, pin)
        pins.bytes += bytes.length
        return this.#serve(route, admission, href, pin)
      },
    }
  }
}

/** The WireTap `handler` behind `policy`. */
export function behindSubresourceGate(
  policy: SubresourceGatePolicy,
  handler: WireTapHandler,
): WireTapHandler {
  switch (policy.kind) {
    case 'document_referenced':
      return route => policy.gate.intercept(route, handler)
    case 'strict_scope_only':
      return handler
    default:
      return assertNever(policy, 'SubresourceGatePolicy')
  }
}

/** The WireTap site of the hop resolving now under `policy`. */
export const gatedSiteOf = (policy: SubresourceGatePolicy, site: WireTapSite): WireTapSite =>
  policy.kind === 'document_referenced' ? policy.gate.siteOf(site) : site
