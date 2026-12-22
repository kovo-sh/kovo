/**
 * `kovo.browser.session` pointer `hover` step, end to end through the shared browser spine: the sandbox step validator
 * admits `{ kind: 'hover', selector }` (and fails closed without a selector), the grant maps it to the interactive
 * `hover` action and echoes the camelCase kind, the safe-selector screen covers it, the executor drives Playwright's
 * `hover(selector, { timeout })` with the same `min(5s, remaining)` bound as `click` (an in-page pointer/mouse event
 * fallback when the page shim lacks it), and the rendered SDK `.d.ts` advertises it.
 *
 * Hermetic: in-memory ports and page fakes; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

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
import { BrokerDenied, type Grant } from '../src/server/boundary/transport/broker.ts'
import type {
  RuntimeBrowserStep,
  RuntimeBrowserVisitResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  createProveBrowserApi,
  type ProveBrowserPort,
} from '../src/server/verify/coding-prove/prove-browser.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import {
  unexpectedHandleLivePage,
  unexpectedRuntimeLivePage,
} from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION, QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

const APP = 'http://127.0.0.1:9'

const grant = {
  canRead: (origin: string) => origin === APP,
  audit: () => undefined,
  scopePolicy: undefined,
  secrets: [],
} as unknown as Grant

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

describe('kovo.browser.session hover step validation', () => {
  function sandboxApi() {
    const sessions: RuntimeBrowserStep[][] = []
    const port: ProveBrowserPort = {
      openLivePage: unexpectedRuntimeLivePage,
      visitPage: async (_p, url) => emptyVisit(url),
      runSession: async (_p, url, steps) => {
        sessions.push([...steps])
        return emptyVisit(url)
      },
    }
    const api = createProveBrowserApi({
      browserPort: port,
      emitCounter: () => {},
      onCapturedExchange: () => {},
      allowedOrigins: [APP],
      personas: ['alice'],
      custody: testBrowserCustody(),
    })
    return { api, sessions }
  }

  test('a hover step with a selector reaches the runtime port unchanged', async () => {
    const { api, sessions } = sandboxApi()
    await api.session('alice', '/', [{ kind: 'hover', selector: '.tooltip-anchor' }])
    assert.deepEqual(sessions, [[{ kind: 'hover', selector: '.tooltip-anchor' }]])
  })

  test('a hover step without a selector fails closed before any lease opens', async () => {
    const { api, sessions } = sandboxApi()
    await assert.rejects(
      api.session('alice', '/', [{ kind: 'hover' } as unknown as RuntimeBrowserStep]),
      (e: unknown) =>
        e instanceof ProveSandboxApiMisuseError &&
        /selector must be a non-empty string for hover/.test(e.message),
    )
    assert.equal(sessions.length, 0)
  })

  test('the rendered SDK .d.ts advertises the hover step kind', () => {
    assert.ok(renderKovoSdkDts().includes("{ kind: 'click' | 'hover'; selector: string"))
  })
})

describe('scoped browser grant hover action', () => {
  test('a hover step maps to the hover interactive action and echoes kind `hover`', async () => {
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
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
    const r = await runtime.runSession(
      'alice',
      `${APP}/`,
      [
        { kind: 'hover', selector: '#menu' },
        { kind: 'click', selector: '#go' },
      ],
      { requestGuard: UNGUARDED_REQUESTS },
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

  test('the safe-selector screen admits a CSS hover selector and denies an empty one', () => {
    validateVisitActions([{ type: 'hover', selector: '#menu .item' }], APP, grant, () => false)
    assert.throws(
      () => validateVisitActions([{ type: 'hover', selector: '  ' }], APP, grant, () => false),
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
