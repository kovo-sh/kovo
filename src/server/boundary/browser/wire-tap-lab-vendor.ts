/**
 * The scoped browser's faked vendor hops (`boundary/egress/lab-vendor-route.ts`): in a local-lab run, a page request to
 * one of the project's registered vendor hosts (`https://checkout.stripe.com` faked by the lab) is answered through the
 * lab's egress gate with lab-CA TLS, so a signed-in persona follows the app to the fake checkout or billing portal.
 *
 * A vendor hop never enters the broker: it is not recorded, never evidence, never a finding, and carries no persona
 * credential (credentialless headers, and a hop holding any of the visit's secrets is refused before it is sent), except
 * that a saved session may be read at the lab's Firebase sign-in service (`boundary/egress/lab-firebase-service.ts`). The
 * visit's pre-send request guard still applies. Every other request keeps the ordinary WireTap pipeline.
 */
import {
  answerLabVendorHop,
  LabVendorSession,
  matchLabVendorHost,
  NO_LAB_VENDOR_ROUTES,
} from '../egress/lab-vendor-route.ts'
import type { FirebaseBrowser } from '../egress/lab-firebase-service.ts'
import { personaTotpSeed, personaVaultSlotValue } from '../custody/vault-persona-slots.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { TappedNavigation } from './browser-session-hydration.ts'
import { deniedRequestOf } from './wire-tap-nav-ledger.ts'
import { wireGuardRefuses } from './wire-tap-request-guard.ts'
import type { TappedBody } from './wire-tap-resource-types.ts'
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

/** A scan browser to the lab's Firebase sign-in service: what its accounts sign in with is never a token. */
export const scanFirebaseBrowser = (
  personas: ReadonlyMap<string, ResolvedPersona> | undefined,
): FirebaseBrowser => ({
  kind: 'scan',
  passwords: () =>
    [...(personas?.values() ?? [])]
      .flatMap(persona => [personaVaultSlotValue(persona, 'password'), personaTotpSeed(persona)])
      .filter(value => value !== null),
})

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
  if (await wireGuardRefuses(site.requestGuard, { method: req.method, url: req.url.href })) {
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
    AbortSignal.any([site.signal, AbortSignal.timeout(site.timeoutMs)]),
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
