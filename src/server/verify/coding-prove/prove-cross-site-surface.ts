/**
 * The {@link CrossSiteSurfaceFact} of a finished round (`layer: verify`, pure): which browser-stack claim its explicit
 * `kovo.crossSite` recording makes, read off the host's CDP records of the `kovo.diff` probe pages. It only picks the
 * candidate of a universal `kovo-run --prove`; the untouched kernel judges the recording.
 */
import { wsHttpOrigin } from '../../kernel/support/browser-stack-custody.ts'
import {
  roundCrossSiteDiffInputsOf,
  roundCrossSitePagesOf,
  type CrossSitePageRecord,
} from './prove-cross-site-round-records.ts'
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

export function crossSiteSurfaceOf(state: RoundState): CrossSiteSurfaceFact {
  const diffs = roundCrossSiteDiffInputsOf(state)
  if (diffs.length === 0)
    return roundCrossSitePagesOf(state).length === 0
      ? NO_CROSS_SITE_SURFACE
      : { kind: 'sso_callback' }
  const probePages = diffs.flatMap(d => d.ownerPages)
  if (probePages.some(opensTargetSocket)) return { kind: 'ws_upgrade' }
  return { kind: 'http_mutation', framedClick: probePages.some(clicksFramedTarget) }
}
