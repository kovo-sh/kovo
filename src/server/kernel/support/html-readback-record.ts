/**
 * B3 HTML readback record (R3-05 confirmation kernel, credit polarity): the ONE header-keyed record a `text/html`
 * response's tables state ({@link htmlTableRecords}, the shared core table codec), read from the exchange's sealed
 * response wire text only. Null on any doubt: another media type, an unsealed / cut / unobservable body, a document
 * whose tables are not all key/value or header-row record tables, or anything but exactly one record on the page.
 * Same-row (same-table) membership is the only binding it states: never a page-wide substring match.
 */
import { hasMediaType } from '../../core/http/header-read.ts'
import { htmlTableRecords, type HtmlTableRecord } from '../../core/http/html-table-codec.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'

function htmlReadbackRecord(view: EvidenceView | null, f: FactExchange): HtmlTableRecord | null {
  if (!view || !hasMediaType(f.responseHeaders, 'text/html')) return null
  const r = view.ref(f.exchangeId)
  if ('kind' in r) return null
  const t = view.rawBodyText(r, 'response')
  if ('kind' in t) return null
  const recs = htmlTableRecords(view.read(t))
  return recs?.length === 1 ? recs[0]! : null
}

/** A readback's record: its stripped plain JSON root, else (no JSON leaf at all) its ONE sealed HTML table record. */
export function readbackRecord(
  view: EvidenceView | null,
  f: FactExchange,
  leaf: unknown,
  strip: (n: unknown) => unknown,
): Readonly<Record<string, unknown>> | null {
  if ((leaf ?? null) === null) return htmlReadbackRecord(view, f)
  const r = strip(leaf)
  return r && typeof r === 'object' && !Array.isArray(r) ? (r as Record<string, unknown>) : null
}
