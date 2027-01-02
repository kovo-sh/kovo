/**
 * The {@link CrossSiteSurfaceFact} of a finished round (`layer: verify`, pure): which browser-stack claim its explicit
 * `kovo.crossSite` recording makes, read off what the host's CDP records show its pages DID. Each surface needs its own
 * positive fact; a recording that shows none makes no claim. The round's `ProbeAnchor` is never read: a marked probe says
 * nothing about what a cross-site page put on the wire. It only picks the candidate of a universal `kovo-run --prove`;
 * the untouched kernel judges the recording.
 *
 * A probe page is an owner page of a `kovo.diff` window (the only recording the socket, click and request kernels take):
 *   - `ws_upgrade`: a probe page opened a socket to the target from a foreign document;
 *   - `sso_callback` (login CSRF): no probe page is authenticated, and an unauthenticated page of the round requested a
 *     callback URL another, authenticated context minted;
 *   - `sso_callback` (credential leak): the round recorded no window, and a page drove the relying party or received its
 *     callback (a guarded relying party delivers none: the settlement says so, where no candidate would say nothing);
 *   - `http_mutation`: a probe page is authenticated.
 */
import { wsHttpOrigin } from '../../kernel/support/browser-stack-custody.ts'
import {
  roundCrossSiteDiffInputsOf,
  roundCrossSitePagesOf,
  type CrossSitePageRecord,
} from './prove-cross-site-round-records.ts'
import { unreadCallbacksOf } from './cross-site-callback-messages.ts'
import { witnessedExchangesOf } from './cross-site-wire-log.ts'
import { replaysMintedCallback, trustedCrossSiteCallbackArtifacts } from './prove-cross-site-sso.ts'
import type { RoundState } from './prove-round-state.ts'
import { NO_CROSS_SITE_SURFACE, type CrossSiteSurfaceFact } from './prove-sealed-round-facts.ts'

/**
 * Whether the cross-site document opened a socket to the target. A socket the target's own page opened (the landing page
 * of a forged form post) is none, and one whose handshake never settled carries no attested initiator.
 */
const opensTargetSocket = (page: CrossSitePageRecord): boolean =>
  page.session
    .webSockets()
    .some(
      r =>
        r.kind === 'settled' &&
        wsHttpOrigin(r.capture.wsUrl) === page.targetOrigin &&
        r.capture.initiatorOrigin !== page.targetOrigin,
    )

/** Whether a host-dispatched click landed in a frame that had already loaded a target document. */
const clicksFramedTarget = (page: CrossSitePageRecord): boolean =>
  page.session.witness.dispatchedClicks().some(click => {
    if (click.hitTest.kind !== 'hit') return false
    const { contentFrameId } = click.hitTest.top
    return page.session
      .wireLog()
      .exchanges.some(
        ({ exchange: ex }) =>
          ex.resourceType === 'document' &&
          ex.frameId === contentFrameId &&
          URL.parse(ex.url)?.origin === page.targetOrigin &&
          ex.hostSpan.sent < click.hostSpan.sent,
      )
  })

/** Whether Chromium sent the relying party a request from `page`'s context. */
const drivesRelyingParty = (page: CrossSitePageRecord): boolean =>
  witnessedExchangesOf(page.session.wireLog()).some(
    e => URL.parse(e.exchange.url)?.origin === page.targetOrigin,
  )

/** Whether the relying party delivered a callback to one of the pages (its own request may be missing from a cut log). */
const receivesCallback = (pages: readonly CrossSitePageRecord[]): boolean =>
  trustedCrossSiteCallbackArtifacts(pages).size > 0 || unreadCallbacksOf(pages).length > 0

export function crossSiteSurfaceOf(state: RoundState): CrossSiteSurfaceFact {
  const pages = roundCrossSitePagesOf(state)
  const windows = roundCrossSiteDiffInputsOf(state)
  const probePages = windows.flatMap(d => d.ownerPages)
  if (probePages.some(opensTargetSocket)) return { kind: 'ws_upgrade' }
  const signedIn = probePages.filter(p => p.session.authenticated)
  if (signedIn.length > 0)
    return { kind: 'http_mutation', framedClick: signedIn.some(clicksFramedTarget) }
  if (replaysMintedCallback(state, pages)) return { kind: 'sso_callback' }
  return windows.length === 0 && (pages.some(drivesRelyingParty) || receivesCallback(pages))
    ? { kind: 'sso_callback' }
    : NO_CROSS_SITE_SURFACE
}
