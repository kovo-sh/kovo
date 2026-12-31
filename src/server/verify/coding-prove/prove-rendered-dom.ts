/**
 * What an explore round's live pages show, read into the run's marker trace (`markupTraceOf`): a page that draws a stored
 * marker with script shows it in no document's own bytes. Raw facts only: nothing here confirms, and a proof round reads
 * nothing, so no extra page call runs inside its timing.
 */
import { readBeforeAbort } from '../../boundary/browser/page-read-deadline.ts'
import type {
  LiveNavCustody,
  ScopedLivePage,
} from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../../core/budgets/run-safety-budgets-witness.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { isActiveDocument, markupTraceOf } from './prove-markup-trace.ts'
import type { RoundState } from './prove-round-state.ts'

/** Reads one open page; `custody` is its root lease's. It never rejects: a page that cannot be read is counted. */
export type RenderedDomReader = (
  page: Pick<ScopedLivePage, 'content' | 'url'>,
  custody: Pick<LiveNavCustody, 'leaseExchangeRefs'>,
) => Promise<void>

const COUNTER = 'coding_prove.rendered_dom'

/**
 * The exchange that served the document `url` shows: the lease's last one at that URL, else (a client-side route) its only
 * one. `null`: the lease loaded several documents (a frame, a popup) and none is at that URL.
 */
function documentExchangeOf(
  log: HostFactLog,
  refs: readonly string[],
  url: string,
): string | null {
  if (!URL.canParse(url)) return null
  const shown = new URL(url)
  shown.hash = ''
  const documents = refs.flatMap(id => {
    const fact = log.getExchange(id)
    return fact !== undefined && isActiveDocument(fact) ? [fact] : []
  })
  const at = documents.findLast(f => new URL(f.pathAndQuery, f.origin).href === shown.href)
  return (at ?? (documents.length === 1 ? documents[0] : undefined))?.exchangeId ?? null
}

/** The round's reader: explore rounds on a bound run fact log trace their pages, every other round reads none. */
export function renderedDomReaderOf(core: ProveHostCore, state: RoundState): RenderedDomReader {
  const log = state.explore ? evidenceFactLog(core.evidence) : undefined
  if (log === undefined) return async () => undefined
  const count = (outcome: string): void => core.onCounter?.(`${COUNTER}.${outcome}`)
  return async (page, custody) => {
    const outcome = await readBeforeAbort(async () => {
      const html = await page.content()
      const url = page.url()
      const documentExchangeId = documentExchangeOf(log, custody.leaseExchangeRefs(), url)
      if (documentExchangeId === null) return 'no_document'
      markupTraceOf(log).noteRenderedDom({ documentExchangeId, url, html })
      return 'read'
    }, AbortSignal.timeout(LIVE_PAGE_SEAL_DEADLINE_MS))
    count(outcome.kind === 'read' ? outcome.value : outcome.kind)
  }
}
