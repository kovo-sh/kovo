/**
 * Host custody of WHO started a root-page navigation (Gap 2B, live page leases): a host-side CDP session on the root
 * page records every `Page.frameRequestedNavigation` of its main frame (Chromium's own renderer-initiated navigation
 * request: `reason` + `disposition`), so a refused root navigation attempt carries Chromium's classification of how it
 * began (script, link click, form submission, refresh, interstitial) instead of a host guess.
 *
 * Fail closed: before the session attaches, when the page exposes no CDP channel, or for a URL Chromium never reported,
 * {@link CdpNavRequestListener.requestedOf} answers `unattested` (never `script_initiated`). The log lives and dies with
 * its lease (one listener per live page lease).
 */
import { field, openCdpEventSession } from './subresource-initiator-tally.ts'

/** How Chromium says a root-page navigation began (closed union; `unattested` = no CDP fact for it). */
export type NavRequested =
  | 'script_initiated'
  | 'anchor_click'
  | 'form_submission'
  | 'refresh'
  | 'interstitial'
  | 'other'
  | 'unattested'

/** Attach outcome of one lease's listener (`unavailable` leaves every lookup `unattested`). */
export type CdpNavAttach =
  | { readonly kind: 'attached' }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** `Page.frameRequestedNavigation` `reason` -> {@link NavRequested} (CDP `ClientNavigationReason`, closed). */
function requestedOfReason(reason: unknown): NavRequested {
  switch (reason) {
    case 'scriptInitiated':
      return 'script_initiated'
    case 'anchorClick':
      return 'anchor_click'
    case 'formSubmissionGet':
    case 'formSubmissionPost':
      return 'form_submission'
    case 'httpHeaderRefresh':
    case 'metaTagRefresh':
      return 'refresh'
    case 'pageBlockInterstitial':
      return 'interstitial'
    default:
      return 'other'
  }
}

/** A navigation URL without its fragment (Chromium never puts the fragment on the wire). */
export function wireHref(raw: string): string | null {
  const u = URL.parse(raw)
  if (u === null) return null
  u.hash = ''
  return u.href
}

interface RequestedNavigation {
  readonly href: string
  readonly requested: NavRequested
}

export class CdpNavRequestListener {
  private readonly log: RequestedNavigation[] = []
  private mainFrameId: string | null = null

  /** Open the root page's CDP session and record its main frame's navigation requests from now on. */
  async attach(context: unknown, page: unknown): Promise<CdpNavAttach> {
    const session = await openCdpEventSession(context, page)
    if (session === null) return { kind: 'unavailable', reason: 'page_exposes_no_cdp_session' }
    session.on('Page.frameRequestedNavigation', params => this.observe(params))
    await session.send('Page.enable')
    const tree = await session.send('Page.getFrameTree')
    const id = field(field(field(tree, 'frameTree'), 'frame'), 'id')
    if (typeof id !== 'string' || id === '')
      return { kind: 'unavailable', reason: 'main_frame_id_unreadable' }
    this.mainFrameId = id
    return { kind: 'attached' }
  }

  private observe(params: unknown): void {
    const frameId = field(params, 'frameId')
    const url = field(params, 'url')
    if (this.mainFrameId === null || frameId !== this.mainFrameId || typeof url !== 'string') return
    const href = wireHref(url)
    if (href === null) return
    // A navigation into another tab / window / download is never the root page's own document navigation.
    const requested =
      field(params, 'disposition') === 'currentTab'
        ? requestedOfReason(field(params, 'reason'))
        : 'other'
    this.log.push({ href, requested })
  }

  /** Chromium's classification of the LATEST main-frame navigation request to `rawUrl`; `unattested` when none. */
  requestedOf(rawUrl: string): NavRequested {
    const href = wireHref(rawUrl)
    if (href === null) return 'unattested'
    return this.log.findLast(r => r.href === href)?.requested ?? 'unattested'
  }
}
