/** How a browser's routed request gets its vendor host's page (`lab-vendor-route.ts`), and what is told when it does not. */
import type { LosslessHeaderList } from '../../core/http/header-planes.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type {
  LabVendorOutcome,
  LabVendorRequest,
  LabVendorSession,
  VendorMatch,
  VendorSecret,
} from './lab-vendor-route.ts'

/** The Playwright `Route` surface a vendor hop is answered through (both browsers' `context.route` handlers). */
export interface LabVendorRouteHandle {
  fulfill(options: { status: number; headers: Record<string, string>; body: Buffer }): Promise<void>
  abort(errorCode: string): Promise<void>
}

/**
 * Answer one routed browser request with its vendor host's page through the lab gate, or abort it when the hop was
 * refused (never `continue()`: the browser's own network would resolve the real vendor host).
 */
export async function answerLabVendorHop(
  route: LabVendorRouteHandle,
  session: LabVendorSession,
  match: VendorMatch,
  req: LabVendorRequest,
  secrets: readonly VendorSecret[],
  signal: AbortSignal,
  withinMs: number | null = null,
): Promise<LabVendorOutcome> {
  const outcome = await session.exchange(match, req, secrets, signal, withinMs)
  if (outcome.kind === 'answered') {
    const { status, headers, body } = outcome.response
    await route.fulfill({ status, headers: fulfillHeaders(headers), body }).catch(async error => {
      reportCustodyFailure('route_fulfill')(error)
      // Else the page waits for an answer that never comes.
      await route.abort('failed').catch(reportCustodyFailure('route_abort'))
    })
  } else {
    await route.abort('blockedbyclient').catch(reportCustodyFailure('route_abort'))
  }
  return outcome
}

/**
 * The Playwright `fulfill` edge takes one value per header name: repeated lines of a name are joined with `, ` (RFC
 * 9110 §5.3 list syntax; `Set-Cookie`, the one header that cannot be joined, never reaches the page).
 */
function fulfillHeaders(lines: LosslessHeaderList): Record<string, string> {
  const folded = new Map<string, string>()
  for (const [name, value] of lines) {
    const lower = name.toLowerCase()
    const seen = folded.get(lower)
    folded.set(lower, seen === undefined ? value : `${seen}, ${value}`)
  }
  return Object.fromEntries(folded)
}
