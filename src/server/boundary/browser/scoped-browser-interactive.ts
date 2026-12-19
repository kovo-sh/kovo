/**
 * In-page interaction for {@link ScopedBrowser} isolated visits and multi-step sessions (split from
 * `scoped-browser.ts`): the shared, still 100% broker-proxied interactive action runner (fill / click / hover /
 * select / waits / navigate / DOM snapshot / in-memory `set_input_files`) driven by explicit browser actions.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { redact } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { runSetInputFilesAction } from './scoped-browser-file-inputs.ts'
import {
  runDomSnapshotAction,
  runFormPostNavigateAction,
  runNavigateAction,
} from './scoped-browser-nav-actions.ts'
import type {
  BrowserActionOutcome,
  BrowserInteractiveAction,
  BrowserXhrRecord,
  PlaywrightPage,
} from './scoped-browser-types.ts'

/** Live per-visit (or per-session-step) state the shared interactive action runner reads and waits on. */
export interface InteractiveActionContext {
  deadline: AbortSignal
  /** Each action gets `max(500, budgetMs - (now - startedAt))` of the remaining visit/step budget. */
  budgetMs: number
  startedAt: number
  /** The visit's / step's live XHR records (appended by the wire tap). */
  xhrRequests: readonly BrowserXhrRecord[]
  /** Pending `wait_for_xhr` listeners, notified by the wire tap for every new XHR record. */
  xhrWaiters: Array<(rec: BrowserXhrRecord) => void>
  secrets: NamedSecret[]
  canaryToken: string | null
}

export interface InteractiveActionResults {
  actionResults: BrowserActionOutcome[]
}

/**
 * Pointer hover over `selector`: Playwright's actionable `hover` (scroll into view + real pointer move) under the same
 * `min(5s, remaining)` timeout as `click`; page shims without it dispatch the pointer/mouse enter + over sequence.
 */
async function runHoverAction(
  page: PlaywrightPage,
  selector: string,
  remainingMs: number,
): Promise<BrowserActionOutcome> {
  if (typeof page.hover === 'function') {
    await page.hover(selector, { timeout: Math.min(5_000, remainingMs) })
  } else {
    await page.evaluate(sel => {
      const el = document.querySelector(sel)
      if (!el) throw new Error(`Element not found: ${sel}`)
      for (const [type, bubbles] of [
        ['pointerover', true],
        ['pointerenter', false],
        ['mouseover', true],
        ['mouseenter', false],
        ['mousemove', true],
      ] as const) {
        el.dispatchEvent(new MouseEvent(type, { bubbles, cancelable: true, view: window }))
      }
    }, selector)
  }
  return { type: 'hover', ok: true, detail: `Hovered ${selector}` }
}

/** Resolve the first matching XHR (already observed, or the next one within `waitTimeout`), else `null`. */
function waitForMatchingXhr(
  xhrWaiters: Array<(rec: BrowserXhrRecord) => void>,
  matches: (r: BrowserXhrRecord) => boolean,
  waitTimeout: number,
): Promise<BrowserXhrRecord | null> {
  return new Promise<BrowserXhrRecord | null>(resolve => {
    const timer = setTimeout(() => {
      const idx = xhrWaiters.indexOf(onXhr)
      if (idx >= 0) xhrWaiters.splice(idx, 1)
      resolve(null)
    }, waitTimeout)
    const onXhr = (rec: BrowserXhrRecord) => {
      if (matches(rec)) {
        clearTimeout(timer)
        const idx = xhrWaiters.indexOf(onXhr)
        if (idx >= 0) xhrWaiters.splice(idx, 1)
        resolve(rec)
      }
    }
    xhrWaiters.push(onXhr)
  })
}

/** Execute safe interactive actions in order (still 100% broker-proxied); per-action failures are recorded, not thrown. */
export async function runInteractiveActions(
  page: PlaywrightPage,
  actions: readonly BrowserInteractiveAction[],
  ctx: InteractiveActionContext,
): Promise<InteractiveActionResults> {
  const actionResults: BrowserActionOutcome[] = []

  for (const action of actions) {
    ctx.deadline.throwIfAborted()
    const remainingMs = Math.max(500, ctx.budgetMs - (Date.now() - ctx.startedAt))
    try {
      if (action.type === 'dom_xss_sink_hook') {
        actionResults.push({
          type: 'dom_xss_sink_hook',
          ok: true,
          detail: 'DOM XSS sink hook active.',
        })
      } else if (action.type === 'fill') {
        if (typeof page.fill === 'function') {
          await page.fill(action.selector, action.value, { timeout: Math.min(5_000, remainingMs) })
        } else {
          await page.evaluate(
            ({ selector, value }) => {
              const el = document.querySelector(selector) as
                | HTMLInputElement
                | HTMLTextAreaElement
                | null
              if (!el) throw new Error(`Element not found: ${selector}`)
              el.value = value
              el.dispatchEvent(new Event('input', { bubbles: true }))
              el.dispatchEvent(new Event('change', { bubbles: true }))
            },
            { selector: action.selector, value: action.value },
          )
        }
        actionResults.push({ type: 'fill', ok: true, detail: `Filled ${action.selector}` })
      } else if (action.type === 'click') {
        if (typeof page.click === 'function') {
          await page.click(action.selector, { timeout: Math.min(5_000, remainingMs) })
        } else {
          await page.evaluate(selector => {
            const el = document.querySelector(selector) as HTMLElement | null
            if (!el) throw new Error(`Element not found: ${selector}`)
            el.click()
          }, action.selector)
        }
        actionResults.push({ type: 'click', ok: true, detail: `Clicked ${action.selector}` })
      } else if (action.type === 'hover') {
        actionResults.push(await runHoverAction(page, action.selector, remainingMs))
      } else if (action.type === 'select_option') {
        if (typeof page.selectOption === 'function') {
          await page.selectOption(action.selector, action.value, {
            timeout: Math.min(5_000, remainingMs),
          })
        } else {
          await page.evaluate(
            ({ selector, value }) => {
              const el = document.querySelector(selector) as HTMLSelectElement | null
              if (!el) throw new Error(`Element not found: ${selector}`)
              el.value = value
              el.dispatchEvent(new Event('change', { bubbles: true }))
            },
            { selector: action.selector, value: action.value },
          )
        }
        actionResults.push({
          type: 'select_option',
          ok: true,
          detail: `Selected option on ${action.selector}`,
        })
      } else if (action.type === 'wait_for_selector') {
        const waitTimeout = Math.min(action.timeoutMs ?? 5_000, remainingMs)
        if (typeof page.waitForSelector === 'function') {
          await page.waitForSelector(action.selector, { timeout: waitTimeout })
        } else {
          const found = await page.evaluate(
            selector => Boolean(document.querySelector(selector)),
            action.selector,
          )
          if (!found) throw new Error(`Selector not found: ${action.selector}`)
        }
        actionResults.push({
          type: 'wait_for_selector',
          ok: true,
          detail: `Matched ${action.selector}`,
        })
      } else if (action.type === 'wait_for_xhr') {
        const waitTimeout = Math.min(action.timeoutMs ?? 5_000, remainingMs)
        const matches = (r: BrowserXhrRecord) =>
          !action.urlPattern || r.url.includes(action.urlPattern)
        const existing = ctx.xhrRequests.find(matches)
        if (existing) {
          actionResults.push({
            type: 'wait_for_xhr',
            ok: true,
            detail: `Matched XHR ${existing.method} ${existing.url}`,
          })
        } else {
          const matched = await waitForMatchingXhr(ctx.xhrWaiters, matches, waitTimeout)
          actionResults.push({
            type: 'wait_for_xhr',
            ok: Boolean(matched),
            detail: matched
              ? `Observed XHR ${matched.method} ${matched.url}`
              : 'Timed out waiting for matching XHR.',
          })
        }
      } else if (action.type === 'navigate') {
        actionResults.push(await runNavigateAction(page, action.url, remainingMs, ctx.secrets))
      } else if (action.type === 'form_post_navigate') {
        actionResults.push(await runFormPostNavigateAction(page, action, remainingMs, ctx.secrets))
      } else if (action.type === 'set_input_files') {
        actionResults.push(await runSetInputFilesAction(page, action, remainingMs, ctx.secrets))
      } else if (action.type === 'dom_snapshot') {
        actionResults.push(await runDomSnapshotAction(page, ctx.secrets))
      } else if (action.type === 'evaluate_builtin') {
        // Fail closed: the host-authored builtin inspectors are retired (no production producer). Probes read
        // the page through `dom_snapshot` and the visit report instead.
        throw new Error('evaluate_builtin is retired; use dom_snapshot or the visit report.')
      } else {
        assertNever(action, 'browser interactive action')
      }
    } catch (err) {
      actionResults.push({
        type: action.type,
        ok: false,
        detail: redact(err instanceof Error ? err.message : String(err), ctx.secrets).slice(0, 300),
      })
    }
  }
  return { actionResults }
}
