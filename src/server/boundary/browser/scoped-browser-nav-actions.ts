/**
 * Universal page-level interactive actions (split from `scoped-browser-interactive.ts`): same-page `navigate`, genuine
 * `<form method="post">` navigation (`form_post_navigate`) and `dom_snapshot`. Both stay inside the visit's one broker-proxied context: `navigate` targets were scope-validated
 * up front (`validateVisitActions`) and every request it triggers still rides the WireTap; `dom_snapshot` returns the
 * full rendered `outerHTML`, redacted, for the caller to persist (no truncation here — scratch is the sink).
 */
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import type {
  BrowserActionOutcome,
  BrowserInteractiveAction,
  PlaywrightPage,
} from './scoped-browser-types.ts'

type FormPostNavigateAction = Extract<BrowserInteractiveAction, { type: 'form_post_navigate' }>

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

/**
 * Genuine top-level `<form method="post">` navigation: the current document (which must sit on the action's declared
 * origin, else the step fails without submitting) builds a hidden-field form and Chromium submits it natively. The
 * request is never rewritten in the WireTap, so its `Origin`, `Sec-Fetch-Site` / `Sec-Fetch-Mode: navigate` and the
 * jar's `SameSite` cookie selection are exactly what a browser sends for a form submission from that document.
 */
export async function runFormPostNavigateAction(
  page: PlaywrightPage,
  action: FormPostNavigateAction,
  remainingMs: number,
  secrets: readonly NamedSecret[],
): Promise<BrowserActionOutcome> {
  if (typeof page.waitForNavigation !== 'function') {
    throw new Error('form_post_navigate requires a Playwright page with waitForNavigation.')
  }
  const declared = toCanonicalOrigin(action.declaredOrigin)
  const current = toCanonicalOrigin(page.url())
  if (declared === null || current !== declared) {
    return {
      type: 'form_post_navigate',
      ok: false,
      detail: redact(
        `Form POST not submitted: document ${page.url()} is off the declared origin`,
        secrets,
      ),
    }
  }
  const [response] = await Promise.all([
    page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: remainingMs }),
    page.evaluate(
      ({ url, fields }) => {
        const form = document.createElement('form')
        form.method = 'post'
        form.action = url
        for (const [name, value] of fields) {
          const input = document.createElement('input')
          input.type = 'hidden'
          input.name = name
          input.value = value
          form.append(input)
        }
        ;(document.body ?? document.documentElement).append(form)
        // The prototype method: a field named `submit` shadows `form.submit` on the element itself.
        HTMLFormElement.prototype.submit.call(form)
      },
      { url: action.url, fields: Object.entries(action.fields) },
    ),
  ])
  const status = response ? response.status() : null
  return {
    type: 'form_post_navigate',
    ok: status === null || status < 400,
    detail: redact(`Form POST navigated to ${page.url()} (status ${status ?? 'none'})`, secrets),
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
