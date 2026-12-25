/**
 * Mode 2 cross-site wire recorder (`layer: boundary`): a thin shell over the page's CDP witness bus
 * (`browser-witness-cdp.ts`), which records every HTTP hop, plus the page's WebSocket recorder
 * (`cross-site-ws-recorder.ts`), fed from the same session. The record types live in `core/ports/browser-witness.ts`.
 */
import type {
  CrossSiteRecordedWireExchange,
  CrossSiteWireLog,
} from '../../core/ports/browser-witness.ts'
import type { ObservedWsHandshake } from '../egress/ws-handshake-wire-observer.ts'
import { attachCdpWitnessBus, type CdpWitnessBus } from './browser-witness-cdp.ts'
import {
  cdpHeaderLines,
  crossSiteCookieHmac,
  crossSiteHostNow,
} from './browser-witness-wire-ledger.ts'
import { createCrossSiteWsRecorder, type CrossSiteWsRecord } from './cross-site-ws-recorder.ts'
import type { PlaywrightBrowserContext, PlaywrightLivePage } from './launch.ts'

export { mergeCrossSiteWireLogs } from '../../core/ports/browser-witness.ts'
export type {
  CrossSiteAttachedCookies,
  CrossSiteHeaderLine,
  CrossSiteHostSpan,
  CrossSiteRecordedBody,
  CrossSiteRecordedHeaders,
  CrossSiteRecordedWireExchange,
  CrossSiteWireExchange,
  CrossSiteWireLog,
} from '../../core/ports/browser-witness.ts'
export { crossSiteCookieHmac, crossSiteHostNow } from './browser-witness-wire-ledger.ts'

export interface CrossSiteWireRecorder {
  /** The page's one CDP session, which the frame witness (`cross-site-cdp-witness.ts`) joins. */
  readonly bus: CdpWitnessBus
  /** Every hop of the page and its OOPIFs so far, in issue order, sealed iff complete and lossless. */
  exchanges(): readonly CrossSiteRecordedWireExchange[]
  /** The same exchanges plus whether any request was dropped or any frame went unwitnessed. */
  wireLog(): CrossSiteWireLog
  /** Every WebSocket Chromium opened on this page (`cross-site-ws-recorder.ts`), in creation order. */
  webSockets(): readonly CrossSiteWsRecord[]
  /** The page is gone: settle every WebSocket still open on it. */
  teardown(): void
  /** Wait for every started load, issued request and WebSocket handshake of this page to settle. */
  drain(signal: AbortSignal): Promise<void>
}

/** Open `page`'s witness bus and record its wire. Call after the page exists and before it navigates. */
export async function attachCrossSiteWireRecorder(
  context: PlaywrightBrowserContext,
  page: PlaywrightLivePage,
  browserContextId: string,
  sessionKey: Buffer,
  /** The session proxy's wire-attested WebSocket handshakes (cookies HMAC'd under the same `sessionKey`). */
  lookupWsHandshake: (secWebSocketKey: string) => ObservedWsHandshake | null,
): Promise<CrossSiteWireRecorder> {
  const hmac = (v: string) => crossSiteCookieHmac(sessionKey, v)
  const bus = await attachCdpWitnessBus(context, page, browserContextId, hmac)
  const ws = createCrossSiteWsRecorder({
    browserContextId,
    hmac,
    headerLines: raw => cdpHeaderLines(raw, hmac),
    lookupWsHandshake,
    hostNow: crossSiteHostNow,
    initiatorOrigin: () => bus.mainFrameOrigin(),
  })
  await bus.join({
    instrument: () => Promise.resolve(),
    // A frame's own sockets are not the page's: the recorder names the main document as every socket's initiator.
    onEvent: (session, method, params) => {
      if (session.target === 'page') ws.ingest(method, params)
    },
    onDetached: () => undefined,
  })
  return {
    bus,
    exchanges: () => bus.wireLog().exchanges,
    wireLog: () => bus.wireLog(),
    webSockets: () => ws.webSockets(),
    teardown: () => ws.teardown(),
    drain: signal => bus.drain(signal, () => ws.pendingCount() === 0),
  }
}
