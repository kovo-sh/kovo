/**
 * The scoped browser's faked vendor hops (`boundary/egress/lab-vendor-route.ts`): in a local-lab run, a page request to
 * one of the project's registered vendor hosts (`https://checkout.stripe.com` faked by the lab) is answered through the
 * lab's egress gate with lab-CA TLS, so a signed-in persona follows the app to the fake checkout or billing portal.
 *
 * A vendor hop never enters the broker: it is not recorded, never evidence, never a finding, and carries no persona
 * credential (credentialless headers, and a hop holding any of the visit's secrets is refused before it is sent), except
 * that a saved session may be read at the lab's Firebase sign-in service (`boundary/egress/lab-firebase-service.ts`), and that
 * the pages of an account read and listen as that account at the lab's Firestore (`boundary/egress/lab-firestore-service.ts`).
 *
 * The visit's pre-send request guard judges every hop but those to that Firestore. A page reads there by `POST` too, which a
 * guard that knows only the method takes for a write, and what changes data there leaves in no scan anyway. Every request to
 * another host keeps the ordinary WireTap pipeline.
 */
import {
  answerLabVendorHop,
  LabVendorSession,
  matchLabVendorHost,
  NO_LAB_VENDOR_ROUTES,
} from '../egress/lab-vendor-route.ts'
import { asksLabFirebase, type ScanBrowser } from '../egress/lab-firebase-service.ts'
import { asksFirestore, waitsForNews } from '../egress/lab-firestore-service.ts'
import type { Grant } from '../transport/broker.ts'
import { personaSecrets } from '../custody/vault.ts'
import { personaTotpSeed, personaVaultSlotValue } from '../custody/vault-persona-slots.ts'
import type { TappedNavigation } from './browser-session-hydration.ts'
import { deniedRequestOf } from './wire-tap-nav-ledger.ts'
import { wireGuardRefuses } from './wire-tap-request-guard.ts'
import type { TappedBody } from './wire-tap-resource-types.ts'
import { canonicalOrigin } from '../custody/persona-session-snapshot.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import type { WireTapContext, WireTapRoute, WireTapSite } from './wire-tap.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'

/** The request facts a vendor hop reads (structurally the WireTap's own tapped request). */
export interface LabVendorTappedRequest {
  readonly url: URL
  readonly method: string
  readonly wireBody: TappedBody
  readonly navigation: TappedNavigation
}

/** Whose pages a scan browser shows (`persona`: none for a visitor's), and who is told of a change that did not leave. */
export interface ScanPages {
  readonly grant: Pick<Grant, 'personas' | 'canRead' | 'labVendorRoutes'>
  readonly persona: string | null | undefined
  readonly onHeldBack: (reason: string) => void
}

/** A scan browser to the lab's own Firebase services. */
export function scanFirebaseBrowser({ grant, persona, onHeldBack }: ScanPages): ScanBrowser {
  const { personas } = grant
  const own = persona == null ? undefined : personas?.get(persona)
  // The page keeps what it was opened with, while a new sign-in may replace that in the vault.
  const saved = new Set<string>()
  const read = (): void => {
    if (own === undefined) return
    for (const { value } of personaSecrets(new Map([[own.handle, own]]))) saved.add(value)
  }
  if (grant.labVendorRoutes?.kind === 'gate') read()
  // A saved session may hold a token inside a longer text: the library keeps its user as JSON in `localStorage`.
  const holds = (text: string): boolean => [...saved].some(value => value.includes(text))
  return {
    kind: 'scan',
    passwords: () =>
      [...(personas?.values() ?? [])]
        .flatMap(account => [personaVaultSlotValue(account, 'password'), personaTotpSeed(account)])
        .filter(value => value !== null),
    isOwn: text => holds(text) || (read(), holds(text)),
    isApp: origin => {
      const page = canonicalOrigin(origin)
      return page !== null && grant.canRead(page)
    },
    onHeldBack,
  }
}

/** One vendor session (the vendor's own cookies) per browser context, released with the context. */
const sessions = new WeakMap<WireTapContext, LabVendorSession>()

/**
 * Answer `context`'s routed vendor requests with `session`: the session its loopback proxy's lab vendor relay
 * (`lab-vendor-relay.ts`) answers the context's unrouted vendor connections with, so both share the vendor's cookies.
 */
export function bindLabVendorSession(context: WireTapContext, session: LabVendorSession): void {
  sessions.set(context, session)
}

function sessionOf(context: WireTapContext): LabVendorSession {
  const known = sessions.get(context)
  if (known !== undefined) return known
  const session = new LabVendorSession()
  sessions.set(context, session)
  return session
}

function bodyOf(body: TappedBody): Buffer | null {
  switch (body.kind) {
    case 'none':
      return null
    case 'text':
      return Buffer.from(body.text, 'utf8')
    case 'bytes':
      return Buffer.from(body.base64, 'base64')
    default:
      return assertNever(body, 'TappedBody')
  }
}

/**
 * Answer `req` through the lab gate when it is a vendor hop of the visit's grant; `false` (nothing done) for every
 * other request.
 */
export async function answerLabVendorRequest(
  route: WireTapRoute,
  context: WireTapContext,
  site: WireTapSite,
  req: LabVendorTappedRequest,
): Promise<boolean> {
  const match = matchLabVendorHost(site.grant.labVendorRoutes ?? NO_LAB_VENDOR_ROUTES, req.url)
  if (match.kind !== 'vendor') return false
  const toFirestore = asksLabFirebase(match, req.url) && asksFirestore(req.url)
  if (
    !toFirestore &&
    (await wireGuardRefuses(site.requestGuard, { method: req.method, url: req.url.href }))
  ) {
    site.onDenied(
      deniedRequestOf(req.url.href, req.navigation, {
        kind: 'request_guard',
        code: 'request_guard_refused',
      }),
    )
    await route.abort('blockedbyclient').catch(reportCustodyFailure('route_abort'))
    return true
  }
  const outcome = await answerLabVendorHop(
    route,
    sessionOf(context),
    match,
    {
      method: req.method,
      url: req.url,
      headers: asRawCallerHeaders(route.request().headers()),
      body: bodyOf(req.wireBody),
    },
    site.secrets.map(s => s.value),
    // What waits for news lasts until there are any, as long as its page is open.
    toFirestore && waitsForNews(req.method, req.url.href)
      ? site.signal
      : AbortSignal.any([site.signal, AbortSignal.timeout(site.timeoutMs)]),
  )
  if (outcome.kind === 'refused')
    site.onDenied(
      deniedRequestOf(req.url.href, req.navigation, {
        kind: 'policy',
        code: outcome.code,
        offGrant: true,
      }),
    )
  return true
}
