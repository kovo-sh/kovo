/**
 * A page's write whose answer nobody waits for any more. When a page or its round ends, the app may have received the
 * write already and apply it later. So the write runs to its own end in the background (its answer or its usual time
 * limit) with its mark open on the run's dispatch-order ledger and its place in the broker's origin quiesce barrier: the
 * next proof waits for it. The page is told at once that its request is over, exactly as for one that was cut.
 *
 * The broker keeps the other half of the rule (`BrokerHttpRequest.askedBy`): a request that had not left yet is
 * cancelled, and nothing more is sent for one that had. The end of the scan (its `RunScope`) ends every such write.
 * A read changes nothing, and a page outside any scan has no proof to disturb: both end with their page.
 */
import type { BrokerExchangeResult } from '../transport/broker.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { liveRunScope } from '../../run-disposers.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'

interface PageHopEnds {
  readonly method: string
  readonly runId: string | undefined
  /** The page, its visit or its round ended. */
  readonly pageEnd: AbortSignal
  /** Closes the hop's mark; called once nothing of the hop is under way. */
  readonly settle: () => void
  /** Hands the run's recorder an answer that came after the page ended. */
  readonly recordLate: (exchange: BrokerExchangeResult) => void
  /** Takes the visit's secrets out of a text. */
  readonly scrub: (text: string) => string
}

interface PageHopLifetime {
  /** The broker's caller signal. */
  readonly signal: AbortSignal
  readonly asked: { readonly askedBy?: AbortSignal }
  /** The answer for the page; rejects at the page's end, whatever the write does then. */
  answer(sent: Promise<BrokerExchangeResult>): Promise<BrokerExchangeResult>
  /** The page's part is over: closes the mark, unless the write is still under way. */
  end(): void
}

/** How long one page hop lasts: as long as its page, or for a write of a scan as long as the app may act on it. */
export function pageHopLifetime(hop: PageHopEnds): PageHopLifetime {
  const { pageEnd, settle } = hop
  const scan =
    isReplaySafeReadMethod(hop.method) || !hop.runId ? undefined : liveRunScope(hop.runId)
  if (scan === undefined) return { signal: pageEnd, asked: {}, answer: sent => sent, end: settle }
  let underWay = false
  return {
    signal: scan.signal,
    asked: { askedBy: pageEnd },
    answer: sent =>
      new Promise((resolve, reject) => {
        const onPageEnd = (): void => {
          underWay = true
          reject(pageEnd.reason)
          // Without an answer there is no fact: its time limit, a broken connection, or the end of the scan.
          const report = reportCustodyFailure('late_write', hop.scrub)
          void sent.then(hop.recordLate).catch(report).finally(settle)
        }
        if (pageEnd.aborted) return onPageEnd()
        pageEnd.addEventListener('abort', onPageEnd, { once: true })
        const heard = (): void => pageEnd.removeEventListener('abort', onPageEnd)
        sent.then(
          exchange => (heard(), resolve(exchange)),
          (err: unknown) => (heard(), reject(err)),
        )
      }),
    end: () => {
      if (!underWay) settle()
    },
  }
}
