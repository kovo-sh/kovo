/**
 * Committed document URL of every frame of one host CDP session (`layer: boundary`).
 *
 * `Page.getFrameTree` names a frame by its CURRENT URL, which page script rewrites without loading anything
 * (`history.pushState` / `replaceState`, a fragment). An execution is judged on the document that ran it, so each frame's
 * URL is recorded when Chromium commits a document (`Page.frameNavigated`, never `Page.navigatedWithinDocument`) and
 * handed out only while the frame still holds that very document (`loaderId`).
 *
 * A frame whose document was never committed from the wire (its initial empty document) has no committed URL: script
 * fills it (`document.write`), and Chromium's live URL of it is the one of the document that wrote it.
 */
import { cdpObj, cdpStr, type CdpJson } from './browser-witness-wire-ledger.ts'
import type { HostCdpSession } from './browser-witness-cdp.ts'

declare const committedDocumentUrl: unique symbol
/** The URL a frame's current document was committed at; minted only by this module. */
export type CommittedDocumentUrl = string & { readonly [committedDocumentUrl]: true }

/** What the tracker knows of a frame at one instant; compared against the live frame before a URL is minted. */
export type FrameDocumentRecord =
  | { readonly kind: 'committed'; readonly loaderId: string; readonly url: string }
  | { readonly kind: 'initial_empty' }

/** The live facts of one frame, from a `Page.getFrameTree` node. */
export interface LiveFrameDocument {
  readonly loaderId: string
  readonly url: string
}

const INITIAL_EMPTY: FrameDocumentRecord = Object.freeze({ kind: 'initial_empty' })
/** The URL Chromium gives a document no response was committed for. */
const EMPTY_DOCUMENT_URL = 'about:blank'

/** A CDP `Frame`'s document URL with its fragment, which Chromium reports apart. */
export const cdpFrameUrl = (frame: CdpJson): string | null => {
  const url = cdpStr(frame.url)
  return url === null ? null : url + (cdpStr(frame.urlFragment) ?? '')
}

/**
 * The document committed in the target's main frame, from a `Page.frameNavigated` event or a `Page.getFrameTree` root;
 * `null` for a child frame and for a window that has loaded nothing yet.
 */
export function mainFrameCommitOf(params: unknown): CommittedDocumentUrl | null {
  const frame = cdpObj(cdpObj(params).frame)
  const url = frame.parentId === undefined ? cdpFrameUrl(frame) : null
  return url === null || url === '' ? null : (url as CommittedDocumentUrl)
}

/** A committed URL with custody secrets removed: still the URL of the same document. */
export const scrubCommittedUrl = (
  url: CommittedDocumentUrl,
  scrub: (text: string) => string,
): CommittedDocumentUrl => scrub(url) as CommittedDocumentUrl

export class FrameCommittedUrlTracker {
  readonly #frames = new Map<string, FrameDocumentRecord>()

  /** Follow `session`'s commits (call before its first `Page.enable`); {@link seed} covers the frames already loaded. */
  constructor(session: Pick<HostCdpSession, 'on'>) {
    session.on('Page.frameNavigated', params => this.#record(cdpObj(cdpObj(params).frame)))
    session.on('Page.frameDetached', params => {
      const id = cdpStr(cdpObj(params).frameId)
      if (id !== null) this.#frames.delete(id)
    })
  }

  /** Record every frame of a `Page.getFrameTree` answer whose document no commit event has named yet. */
  seed(frameTree: unknown): void {
    const { frame: rawFrame, childFrames } = cdpObj(frameTree)
    const frame = cdpObj(rawFrame)
    const known = this.#frames.get(cdpStr(frame.id) ?? '')
    // The commit event of the same document wins: the tree may already show a route script moved it to.
    if (known?.kind !== 'committed' || known.loaderId !== frame.loaderId) this.#record(frame)
    if (Array.isArray(childFrames)) for (const child of childFrames) this.seed(child)
  }

  /** The frame's record right now (read it synchronously when the binding call arrives). */
  recordOf(frameId: string): FrameDocumentRecord {
    return this.#frames.get(frameId) ?? INITIAL_EMPTY
  }

  #record(frame: CdpJson): void {
    const id = cdpStr(frame.id)
    const loaderId = cdpStr(frame.loaderId)
    const url = cdpFrameUrl(frame)
    if (id === null || loaderId === null || url === null) return
    this.#frames.set(
      id,
      url === EMPTY_DOCUMENT_URL ? INITIAL_EMPTY : { kind: 'committed', loaderId, url },
    )
  }
}

/**
 * The URL of the document `record` named when the call arrived, checked against the frame's `live` document read after
 * it. `null`: another document replaced it in between, so the call has no attributable document (fail closed).
 */
export function committedUrlOf(
  record: FrameDocumentRecord,
  live: LiveFrameDocument,
): CommittedDocumentUrl | null {
  switch (record.kind) {
    case 'committed':
      return record.loaderId === live.loaderId ? (record.url as CommittedDocumentUrl) : null
    case 'initial_empty':
      return live.url as CommittedDocumentUrl
  }
}
