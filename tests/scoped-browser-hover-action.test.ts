/**
 * Pointer hover, end to end through the shared browser spine: a script's `page.locator(selector).hover()` reaches the
 * live page (and fails closed without a selector), the grant maps an isolated session's `hover` step to the interactive
 * `hover` action and echoes the camelCase kind, the safe-selector screen covers it, the executor drives Playwright's
 * `hover(selector, { timeout })` with the same `min(5s, remaining)` bound as `click` (an in-page pointer/mouse event
 * fallback when the page shim lacks it), and the rendered SDK `.d.ts` advertises it.
 *
 * Hermetic: in-memory ports and page fakes; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { runInteractiveActions } from '../src/server/boundary/browser/scoped-browser-interactive.ts'
import type {
  BrowserInteractiveAction,
  BrowserVisitRequest,
  BrowserVisitResult,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { validateVisitActions } from '../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION, QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'http://127.0.0.1:9'

const grant = (t: TestContext) => realGrant(t, { origins: [APP] }).grant

function emptyVisit(url: string): RuntimeBrowserVisitResult {
  return {
    status: 200,
    finalUrl: url,
    title: 't',
    domText: '',
    domHtml: '',
    domHtmlTruncated: false,
    exchangesOmitted: 0,
    exchanges: [],
    console: [],
    steps: [],
    c8Attested: false,
    hydration: QUIESCED_HYDRATION,
    c8Attestation: null,
  }
}

describe('page.locator(selector).hover()', () => {
  /** One script on the real prove host; every locator the page built and hovered lands in `hovers`. */
  async function runScript(script: string) {
    const hovers: string[] = []
    const visit = async (_persona: string, url: string) => emptyVisit(url)
    const rendered = withRenderedLivePages({ visitPage: visit, runSession: visit })
    const port: ProveBrowserPort = {
      ...rendered,
      openLivePage: async (persona, opts) => {
        const page = await rendered.openLivePage(persona, opts)
        const locator: typeof page.locator = selector => ({
          ...page.locator(selector),
          hover: async () => void hovers.push(selector),
        })
        return { ...page, locator }
      },
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'browser-hover',
      targetOrigin: APP,
      personas: [
        { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
      ],
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      browserPort: {
        kind: 'bound',
        forRound: () => port,
        crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
        crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
      },
    })
    const out = await host.runExploreScript({
      script: `const page = await kovo.user('alice').newPage(); await page.goto('/'); ${script}`,
    })
    return { out, hovers }
  }

  test('a hover with a selector reaches the live page unchanged', async () => {
    const { out, hovers } = await runScript("await page.locator('.tooltip-anchor').hover()")
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(hovers, ['.tooltip-anchor'])
  })

  test('a hover without a selector fails closed before the page acts', async () => {
    for (const selector of ['', 'null', '42']) {
      const { out, hovers } = await runScript(`await page.locator(${selector}).hover()`)
      assert.equal(out.ok, false, selector)
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.error))
      assert.deepEqual(hovers, [])
    }
  })

  test('the rendered SDK .d.ts advertises locator.hover()', () => {
    assert.match(renderKovoSdkDts(), /\bhover\(options\?: [^)]*\): Promise<void>/)
  })
})

describe('scoped browser grant hover action', () => {
  test('a hover step maps to the hover interactive action and echoes kind `hover`', async t => {
    const seen: BrowserInteractiveAction[] = []
    const port = createBrowserPort({
      openBrowser: async () => ({
        browser: {
          openLivePage: unexpectedHandleLivePage,
          visitPage: async (req: BrowserVisitRequest) => {
            seen.push(...(req.actions ?? []))
            return {
              ...QUIESCED_VISIT_OUTCOME,
              status: 200,
              finalUrl: `${APP}/`,
              title: 't',
              domSnippet: '',
              xhrRequests: [],
              consoleMessages: [],
              actionResults: (req.actions ?? []).map(a => ({ type: a.type, ok: true })),
            } as unknown as BrowserVisitResult
          },
        },
        close: async () => undefined,
      }),
    })
    const runtime = bindScopedBrowserGrant({
      port,
      grant: grant(t),
      allowedOrigins: [APP],
      maxConcurrent: 1,
    })
    const r = await runtime.runSession(
      'alice',
      `${APP}/`,
      [
        { kind: 'hover', selector: '#menu' },
        { kind: 'click', selector: '#go' },
      ],
      { requestGuard: UNGUARDED_REQUESTS, signal: undefined },
    )
    assert.deepEqual(seen, [
      { type: 'hover', selector: '#menu' },
      { type: 'click', selector: '#go' },
    ])
    assert.deepEqual(
      r.steps.map(s => s.kind),
      ['hover', 'click'],
    )
  })

  test('the safe-selector screen admits a CSS hover selector and denies an empty one', t => {
    validateVisitActions([{ type: 'hover', selector: '#menu .item' }], APP, grant(t), () => false)
    assert.throws(
      () => validateVisitActions([{ type: 'hover', selector: '  ' }], APP, grant(t), () => false),
      BrokerDenied,
    )
  })
})

describe('interactive hover executor', () => {
  const ctx = () => ({
    deadline: new AbortController().signal,
    budgetMs: 2_000,
    startedAt: Date.now(),
    xhrRequests: [],
    xhrWaiters: [],
    secrets: [],
    canaryToken: null,
  })

  test('drives page.hover(selector) bounded by the remaining step budget', async () => {
    const calls: Array<{ selector: string; timeout: number | undefined }> = []
    const page = {
      hover: async (selector: string, options?: { timeout?: number }) => {
        calls.push({ selector, timeout: options?.timeout })
      },
    } as unknown as PlaywrightPage
    const { actionResults } = await runInteractiveActions(
      page,
      [{ type: 'hover', selector: '.tip' }],
      ctx(),
    )
    assert.equal(calls.length, 1)
    assert.equal(calls[0]?.selector, '.tip')
    assert.ok(calls[0]?.timeout !== undefined && calls[0].timeout > 0 && calls[0].timeout <= 2_000)
    assert.deepEqual(actionResults, [{ type: 'hover', ok: true, detail: 'Hovered .tip' }])
  })

  test('a page shim without hover falls back to an in-page evaluate on the selector', async () => {
    const evaluated: unknown[] = []
    const page = {
      evaluate: async (_fn: unknown, arg: unknown) => {
        evaluated.push(arg)
      },
    } as unknown as PlaywrightPage
    const { actionResults } = await runInteractiveActions(
      page,
      [{ type: 'hover', selector: '#row-1' }],
      ctx(),
    )
    assert.deepEqual(evaluated, ['#row-1'])
    assert.equal(actionResults[0]?.ok, true)
  })

  test('a hover failure surfaces as a failed hover outcome, not a thrown visit', async () => {
    const page = {
      hover: async () => {
        throw new Error('Timeout 2000ms exceeded waiting for .missing')
      },
    } as unknown as PlaywrightPage
    const { actionResults } = await runInteractiveActions(
      page,
      [{ type: 'hover', selector: '.missing' }],
      ctx(),
    )
    assert.equal(actionResults.length, 1)
    assert.equal(actionResults[0]?.type, 'hover')
    assert.equal(actionResults[0]?.ok, false)
    assert.ok(actionResults[0]?.detail?.includes('Timeout'))
  })
})
