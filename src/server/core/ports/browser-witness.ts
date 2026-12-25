/**
 * Browser wire-witness facts (`layer: core`): the sealed record of what Chromium itself put on the wire for one Mode 2
 * cross-site page, as the CDP witness bus (`browser-witness-cdp.ts`) emits it and the verify layer reads it. Types and
 * one pure merge only: no CDP, no browser, no custody.
 */

/** One raw header line as Chromium put it on the wire (credential values replaced by their HMACs). */
export interface CrossSiteHeaderLine {
  readonly name: string
  readonly value: string
}

export type CrossSiteRecordedHeaders =
  | { readonly kind: 'lossless'; readonly lines: readonly CrossSiteHeaderLine[] }
  | { readonly kind: 'truncated' }

export type CrossSiteRecordedBody =
  | { readonly kind: 'lossless'; readonly mediaType: string; readonly text: string }
  | { readonly kind: 'truncated' }

/** Host clock span (ms, `performance` time origin): sent (or begun), then done. */
export interface CrossSiteHostSpan {
  readonly sent: number
  readonly done: number
}

export type CrossSiteAttachedCookies =
  | {
      readonly kind: 'lossless'
      readonly cookies: readonly { readonly name: string; readonly valueHmac: string }[]
    }
  | { readonly kind: 'truncated' }

/**
 * One sealed CDP exchange (`sealed: false` = some fact is missing; it never proves anything). Sealed means the request
 * and the response head crossed the wire, never that the page could read or display the answer (`loadFailed`).
 */
export interface CrossSiteWireExchange {
  readonly sealed: boolean
  /**
   * Chromium ended the load with `Network.loadingFailed` (CORS or framing refusal, 204 navigation, cut body, ...): the
   * answer was never delivered whole. A reader that needs a displayed document must refuse it.
   */
  readonly loadFailed: boolean
  readonly browserContextId: string
  /** CDP frame the request was issued for (`Network.requestWillBeSent.frameId`; an iframe navigation: the iframe). */
  readonly frameId: string | null
  readonly initiatorOrigin: string
  /** Chromium's resource type (`Network.requestWillBeSent.type`, lower-cased: `document`, `fetch`, `image`, ...; `''`). */
  readonly resourceType: string
  readonly method: string
  /** `''` when CDP reported the request's headers but never the request itself (issued before the witness attached). */
  readonly url: string
  readonly requestHeaders: CrossSiteRecordedHeaders
  readonly requestEntity: CrossSiteRecordedBody
  readonly attachedCookies: CrossSiteAttachedCookies
  readonly status: number
  readonly responseHeaders: CrossSiteRecordedHeaders
  readonly responseEntity: CrossSiteRecordedBody
  readonly hostSpan: CrossSiteHostSpan
}

/** One recorded exchange plus whether CDP created it as a redirect follow-up of an earlier hop. */
export interface CrossSiteRecordedWireExchange {
  readonly exchange: CrossSiteWireExchange
  readonly redirectFollowUp: boolean
}

/** Why some requests of a browser context are unknown to its witness. */
export type BrowserWitnessGap =
  | {
      /** The target ran without a CDP witness, so none of its requests were seen. */
      readonly kind: 'attach_failed'
      readonly target: 'popup' | 'oopif'
      readonly detail: string
    }
  | { readonly kind: 'record_overflow'; readonly omitted: number }

/**
 * A context's whole wire log. `overflow`: requests past the record ceiling were dropped (counted, never kept).
 * `incomplete`: a popup or frame was never witnessed. A reader that counts requests, or needs one to be absent, must
 * fail closed on both, so it can never mistake the kept part for every request the context issued.
 */
export type CrossSiteWireLog =
  | { readonly kind: 'lossless'; readonly exchanges: readonly CrossSiteRecordedWireExchange[] }
  | {
      readonly kind: 'overflow'
      readonly exchanges: readonly CrossSiteRecordedWireExchange[]
      readonly omitted: number
    }
  | {
      readonly kind: 'incomplete'
      readonly exchanges: readonly CrossSiteRecordedWireExchange[]
      readonly gaps: readonly [BrowserWitnessGap, ...BrowserWitnessGap[]]
    }

/** Several pages' logs as one (any overflowed or incomplete page makes the whole so). */
export function mergeCrossSiteWireLogs(logs: readonly CrossSiteWireLog[]): CrossSiteWireLog {
  const exchanges = logs.flatMap(l => l.exchanges)
  let omitted = 0
  const unseen: BrowserWitnessGap[] = []
  for (const log of logs) {
    if (log.kind === 'overflow') omitted += log.omitted
    else if (log.kind === 'incomplete') unseen.push(...log.gaps)
  }
  const [first, ...rest] = unseen
  if (first !== undefined) {
    const dropped: BrowserWitnessGap[] = omitted > 0 ? [{ kind: 'record_overflow', omitted }] : []
    return { kind: 'incomplete', exchanges, gaps: [first, ...rest, ...dropped] }
  }
  return omitted > 0 ? { kind: 'overflow', exchanges, omitted } : { kind: 'lossless', exchanges }
}
