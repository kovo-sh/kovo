/**
 * The same-origin reads a live page's subframes still have in flight when its lease closes (`layer: boundary`).
 *
 * `page.goto` can return, and a proof phase can end, while an `<iframe>` of the page is still loading. Aborting that read
 * at the broker would leave a request the target already received with no response to record, which fails the phase
 * closed. So the teardown lets each one finish first and it is recorded like any other page hop. The wait is one bounded
 * teardown step: a read that fails, or is still unanswered at its end, stays unrecorded and the phase still fails closed.
 *
 * A read the page starts after the close began is refused before the broker, so it never reaches the target. A write is
 * never refused here: it keeps the ordinary path, where a hop the broker does not answer is counted.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'
import type { PlaywrightRequest } from './launch.ts'
import { readBeforeAbort } from './page-read-deadline.ts'
import type { PageRoute } from './wire-tap-native-hops.ts'

/** Whether a frame inside the page (never its main frame) reads from the origin of the page's own document. */
function isSameOriginSubframeRead(request: PlaywrightRequest): boolean {
  if (!isReplaySafeReadMethod(request.method())) return false
  try {
    const frame = request.frame()
    if (frame.parentFrame() === null) return false
    const top = URL.parse(frame.page().mainFrame().url())
    return top !== null && URL.parse(request.url())?.origin === top.origin
  } catch {
    // Playwright has no frame for a popup's first navigation: that is a main frame, never a subframe.
    return false
  }
}

export class LiveSubframeReads {
  readonly #inFlight = new Set<Promise<void>>()
  #closing = false

  /** Answer one intercepted page request through `answer`, held as in flight until it was recorded and fulfilled. */
  async track(route: PageRoute, answer: () => Promise<void> | void): Promise<void> {
    const request = route.request()
    if (this.#closing && isReplaySafeReadMethod(request.method()))
      return await route.abort('blockedbyclient').catch(reportCustodyFailure('route_abort'))
    const answered = (async () => await answer())()
    if (!isSameOriginSubframeRead(request)) return await answered
    this.#inFlight.add(answered)
    try {
      await answered
    } finally {
      this.#inFlight.delete(answered)
    }
  }

  /** The lease is closing: start no further read, and resolve once those in flight ended or `signal` aborted. */
  async settle(signal: AbortSignal): Promise<void> {
    this.#closing = true
    if (this.#inFlight.size === 0) return
    await readBeforeAbort(() => Promise.allSettled([...this.#inFlight]), signal)
  }
}
