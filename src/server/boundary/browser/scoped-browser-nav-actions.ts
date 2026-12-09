/**
 * Universal page-level interactive actions (split from `scoped-browser-interactive.ts`): same-page `navigate` and
 * `dom_snapshot`. Both stay inside the visit's one broker-proxied context: `navigate` targets were scope-validated
 * up front (`validateVisitActions`) and every request it triggers still rides the WireTap; `dom_snapshot` returns the
 * full rendered `outerHTML`, redacted, for the caller to persist (no truncation here — scratch is the sink).
 */
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import type { BrowserActionOutcome, PlaywrightPage } from './scoped-browser-types.ts'

export async function runNavigateAction(
  page: PlaywrightPage,
  url: string,
  remainingMs: number,
  secrets: readonly NamedSecret[],
): Promise<BrowserActionOutcome> {
  const response = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: remainingMs })
  const status = response ? response.status() : null
  return {
    type: 'navigate',
    ok: status === null || status < 400,
    detail: redact(`Navigated to ${page.url()} (status ${status ?? 'none'})`, secrets),
  }
}

export async function runDomSnapshotAction(
  page: PlaywrightPage,
  secrets: readonly NamedSecret[],
): Promise<BrowserActionOutcome> {
  const html = await page.evaluate(() => document.documentElement?.outerHTML ?? '')
  return {
    type: 'dom_snapshot',
    ok: true,
    detail: `Captured ${html.length} chars of rendered DOM`,
    data: { html: redact(html, secrets) },
  }
}
