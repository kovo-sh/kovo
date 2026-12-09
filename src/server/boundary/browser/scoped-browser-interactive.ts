/**
 * In-page interaction for {@link ScopedBrowser} isolated visits and multi-step sessions (split from
 * `scoped-browser.ts`): the shared, still 100% broker-proxied interactive action runner (fill / click / select /
 * waits / Kovo-authored read-only builtin inspectors) driven by explicit browser actions.
 */
import type { BrowserBuiltinCheck } from '../../../replay-spec.ts'
import { redact, redactJsonValue } from '../../redact.ts'
import type { NamedSecret } from '../../redact.ts'
import { runDomSnapshotAction, runNavigateAction } from './scoped-browser-nav-actions.ts'
import type {
  BrowserActionOutcome,
  BrowserDomSinkTrace,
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
  builtinResults: Record<string, Record<string, unknown>>
}

/** Strictly Kovo-authored read-only DOM/sink inspectors (never arbitrary JS!). */
function evaluateBuiltinCheck(
  page: PlaywrightPage,
  check: BrowserBuiltinCheck,
  canaryToken: string | null,
) {
  return page.evaluate(
    (opts: { check: BrowserBuiltinCheck; canaryToken: string | null }) => {
      const probe = (
        window as unknown as {
          __kovoBrowserProbe?: {
            handlers: Array<{ preview: string; checksOrigin: boolean }>
            hasOnMessage: boolean
            observedEvents: number
            sinkTraces?: BrowserDomSinkTrace[]
          }
        }
      ).__kovoBrowserProbe

      if (opts.check === 'dom_sinks') {
        return {
          // kovo-cap: render:dom-sink-trace-window (canary-first builtin report sample)
          sinkTraces: [...(probe?.sinkTraces ?? [])]
            .sort((a, b) => Number(b.containsCanary) - Number(a.containsCanary))
            .slice(0, 50),
          inlineScriptsCount: document.querySelectorAll('script:not([src])').length,
          eventHandlerAttrsCount: document.querySelectorAll(
            '[onclick],[onerror],[onload],[onmouseover]',
          ).length,
        }
      }
      if (opts.check === 'forms_inventory') {
        return {
          // kovo-cap: render:forms-inventory-window (builtin report sample)
          forms: Array.from(document.querySelectorAll('form'))
            .slice(0, 30)
            .map(form => ({
              action: form.getAttribute('action') || '',
              method: (form.getAttribute('method') || 'GET').toUpperCase(),
              hasCsrfInput: Boolean(
                form.querySelector(
                  'input[name*="csrf" i], input[name*="token" i], input[name*="nonce" i]',
                ),
              ),
            })),
        }
      }
      if (opts.check === 'storage_keys') {
        let ls: string[] = []
        let ss: string[] = []
        try {
          // kovo-cap: render:storage-key-name-window (builtin report sample)
          ls = Object.keys(window.localStorage).slice(0, 64)
        } catch {
          /* ignore */
        }
        try {
          // kovo-cap: render:storage-key-name-window (builtin report sample)
          ss = Object.keys(window.sessionStorage).slice(0, 64)
        } catch {
          /* ignore */
        }
        return { localStorageKeys: ls, sessionStorageKeys: ss }
      }
      if (opts.check === 'postmessage_audit') {
        return {
          count: probe?.handlers.length ?? 0,
          hasOnMessage: Boolean(probe?.hasOnMessage),
          uncheckedCount: (probe?.handlers ?? []).filter(h => !h.checksOrigin).length,
        }
      }
      if (opts.check === 'canary_presence') {
        const token = opts.canaryToken ?? ''
        const html = document.documentElement?.outerHTML ?? ''
        return {
          canaryToken: token || null,
          presentInHtml: Boolean(token && html.includes(token)),
          presentInSinkTraces: Boolean(
            token && (probe?.sinkTraces ?? []).some(t => t.containsCanary),
          ),
        }
      }
      return {
        // kovo-cap: render:page-title-excerpt (builtin report sample)
        title: document.title.slice(0, 300),
        readyState: document.readyState,
        iframeCount: document.querySelectorAll('iframe').length,
      }
    },
    { check, canaryToken },
  )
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
  const builtinResults: Record<string, Record<string, unknown>> = {}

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
      } else if (action.type === 'dom_snapshot') {
        actionResults.push(await runDomSnapshotAction(page, ctx.secrets))
      } else if (action.type === 'evaluate_builtin') {
        const data = await evaluateBuiltinCheck(page, action.builtinCheck, ctx.canaryToken)
        const safeData = redactJsonValue(data, ctx.secrets) as Record<string, unknown>
        builtinResults[action.builtinCheck] = safeData
        actionResults.push({
          type: 'evaluate_builtin',
          ok: true,
          detail: action.builtinCheck,
          data: safeData,
        })
      }
    } catch (err) {
      actionResults.push({
        type: action.type,
        ok: false,
        detail: redact(err instanceof Error ? err.message : String(err), ctx.secrets).slice(0, 300),
      })
    }
  }
  return { actionResults, builtinResults }
}
