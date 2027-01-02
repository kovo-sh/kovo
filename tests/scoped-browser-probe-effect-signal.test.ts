/**
 * postMessage probe signal: the canary verdict comes only from an OBSERVED effect of the untrusted-origin message
 * (canary newly in the DOM / a hooked sink), never from handler source text. Handler source is emitted raw as
 * advisory evidence, bounded by `BROWSER_MESSAGE_HANDLER_PREVIEW_BUDGETS.maxSourceChars` with a truncation flag.
 * Pure helpers + the instrumentation script in a node:vm sandbox (no browser launch).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import vm from 'node:vm'
import {
  assembleProbeVisitResult,
  evaluatePostMessageCanaryEffect,
} from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import type {
  ProbeSnapshot,
  ProbeVisitResultInput,
} from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import { postMessageInstrumentationScript } from '../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import { BROWSER_MESSAGE_HANDLER_PREVIEW_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import type {
  BrowserExecutionAttestation,
  BrowserPostMessageHandlerPreview,
} from '../src/server/boundary/browser/scoped-browser-types.ts'

import { bindDocumentNavigation } from '../src/server/boundary/browser/browser-session-hydration.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'

const PREVIEW_CHARS = BROWSER_MESSAGE_HANDLER_PREVIEW_BUDGETS.maxSourceChars
const ORIGIN = 'https://app.fixture.test'
const UNTRUSTED = 'https://untrusted-origin.invalid'

describe('evaluatePostMessageCanaryEffect', () => {
  test('no dispatch means no verdict and no detail', () => {
    assert.deepEqual(evaluatePostMessageCanaryEffect(null), { triggered: false, detail: null })
    assert.deepEqual(evaluatePostMessageCanaryEffect(undefined), { triggered: false, detail: null })
  })

  test('unchanged or shrinking counts never trigger', () => {
    const unchanged = evaluatePostMessageCanaryEffect({
      origin: UNTRUSTED,
      before: { dom: 2, sinks: 1, unreadSinks: 0 },
      after: { dom: 2, sinks: 1, unreadSinks: 0 },
    })
    assert.equal(unchanged.triggered, false)
    assert.match(unchanged.detail ?? '', /no observed effect/)
    const shrinking = evaluatePostMessageCanaryEffect({
      origin: UNTRUSTED,
      before: { dom: 3, sinks: 2, unreadSinks: 0 },
      after: { dom: 1, sinks: 0, unreadSinks: 0 },
    })
    assert.equal(shrinking.triggered, false)
  })

  test('a new DOM occurrence of the canary triggers', () => {
    const effect = evaluatePostMessageCanaryEffect({
      origin: UNTRUSTED,
      before: { dom: 0, sinks: 0, unreadSinks: 0 },
      after: { dom: 1, sinks: 0, unreadSinks: 0 },
    })
    assert.equal(effect.triggered, true)
    assert.match(effect.detail ?? '', /1 new DOM occurrence\(s\), 0 new sink trace\(s\)/)
  })

  test('a new sink trace carrying the canary triggers', () => {
    const effect = evaluatePostMessageCanaryEffect({
      origin: UNTRUSTED,
      before: { dom: 1, sinks: 0, unreadSinks: 0 },
      after: { dom: 1, sinks: 2, unreadSinks: 0 },
    })
    assert.equal(effect.triggered, true)
    assert.match(effect.detail ?? '', /0 new DOM occurrence\(s\), 2 new sink trace\(s\)/)
  })
})

type ProbeState = { handlers: Array<Record<string, unknown>>; hasOnMessage: boolean }

function runInstrumentation(register: string): ProbeState {
  const sandbox: Record<string, unknown> = {}
  vm.createContext(sandbox)
  vm.runInContext(
    `class EventTarget { addEventListener() {} }
     class Window extends EventTarget {}
     var window = new Window();`,
    sandbox,
  )
  vm.runInContext(postMessageInstrumentationScript, sandbox)
  vm.runInContext(register, sandbox)
  return vm.runInContext('window.__kovoBrowserProbe', sandbox) as ProbeState
}

describe('postMessage handler source preview', () => {
  test('emits raw handler source without an origin-check guess', () => {
    const state = runInstrumentation(`
      window.addEventListener('message', function (event) { if (event.origin !== 'https://a') return; go(event.data) });
      window.addEventListener('message', function (m) { go(m.data) });
    `)
    assert.equal(state.handlers.length, 2)
    for (const handler of state.handlers) {
      assert.deepEqual(Object.keys(handler).sort(), ['preview', 'previewTruncated', 'sourceChars'])
      assert.equal(handler.previewTruncated, false)
      assert.equal(handler.sourceChars, String(handler.preview).length)
    }
    assert.match(String(state.handlers[0]?.preview), /event\.origin !== 'https:\/\/a'/)
  })

  test('a long handler is clipped at the registered budget and flagged', () => {
    const body = 'x'.repeat(PREVIEW_CHARS * 2)
    const state = runInstrumentation(
      `window.addEventListener('message', function () { '${body}' })`,
    )
    const handler = state.handlers[0]
    assert.ok(handler)
    assert.equal(String(handler.preview).length, PREVIEW_CHARS)
    assert.equal(handler.previewTruncated, true)
    assert.ok(Number(handler.sourceChars) > PREVIEW_CHARS)
  })
})

function attestation(): BrowserExecutionAttestation {
  return {
    nonce: 'nonce-1',
    bindingName: 'kovoAttest',
    verified: false,
    callbackCount: 0,
    rejectedAttempts: 0,
    armedNonceRefused: 0,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    attestedSinks: [],
    sinkTagsOmitted: 0,
    frameOrigin: null,
    attestedAt: null,
  }
}

function snapshotWith(
  handlers: BrowserPostMessageHandlerPreview[],
  postMessageCanary: ProbeSnapshot['postMessageCanary'],
): ProbeSnapshot {
  return {
    domHtml: '<html><body>ok</body></html>',
    links: [],
    linkTotal: 0,
    forms: [],
    formTotal: 0,
    cookieNames: [],
    localStorageKeys: [],
    sessionStorageKeys: [],
    postMessageListeners: {
      count: handlers.length,
      hasOnMessage: false,
      handlers,
      observedEvents: 1,
    },
    postMessageCanary,
    sinkTraces: [],
    selectorResult: null,
    fetchResult: null,
  }
}

function resultInput(snapshot: ProbeSnapshot): ProbeVisitResultInput {
  const page = {
    url: () => `${ORIGIN}/inbox`,
    title: async () => 'Inbox',
  }
  return {
    page,
    snapshot,
    runtimeSecrets: [],
    origin: ORIGIN,
    initialHref: `${ORIGIN}/inbox`,
    identity: {},
    secondOrderStorage: undefined,
    canaryToken: 'kovo-pm-canary',
    status: () => 200,
    takeAttestation: attestation,
    verifyTraceSinks: () => [],
    exchanges: [],
    exchangeIds: [],
    xhrRequests: [],
    allRequests: [],
    blockedOrigins: new Set(),
    consoleMessages: [],
    actions: { actionResults: [] },
    startedAt: Date.now(),
  }
}

describe('assembleProbeVisitResult postMessage verdict', () => {
  const handler: BrowserPostMessageHandlerPreview = {
    preview: 'function (m) { go(m.data) }',
    sourceChars: 27,
    previewTruncated: false,
  }

  test('a listener without an observed effect does not trigger the canary', async () => {
    const result = await assembleProbeVisitResult(
      resultInput(
        snapshotWith([handler], {
          origin: UNTRUSTED,
          before: { dom: 0, sinks: 0, unreadSinks: 0 },
          after: { dom: 0, sinks: 0, unreadSinks: 0 },
        }),
      ),
    )
    assert.equal(result.canaryCheck.triggered, false)
    assert.equal(result.postMessageListeners.canaryHandledWithoutOriginCheck, false)
    assert.deepEqual(result.postMessageListeners.handlers, [handler])
  })

  test('an observed DOM effect triggers the canary and the listener summary', async () => {
    const result = await assembleProbeVisitResult(
      resultInput(
        snapshotWith([{ ...handler, previewTruncated: true, sourceChars: 4_000 }], {
          origin: UNTRUSTED,
          before: { dom: 0, sinks: 0, unreadSinks: 0 },
          after: { dom: 1, sinks: 0, unreadSinks: 0 },
        }),
      ),
    )
    assert.equal(result.canaryCheck.triggered, true)
    assert.equal(result.canaryCheck.attested, false)
    assert.match(result.canaryCheck.detail ?? '', /observed effect/)
    assert.equal(result.postMessageListeners.canaryHandledWithoutOriginCheck, true)
    assert.equal(result.postMessageListeners.handlers[0]?.previewTruncated, true)
    assert.equal(result.postMessageListeners.handlers[0]?.sourceChars, 4_000)
  })
})

describe('assembleProbeVisitResult redirect summary', () => {
  /** The visit of `/inbox`, answered by `hops` and ending with the page at `finalPath`. */
  const visited = (
    finalPath: string,
    hops: readonly { path: string; status: number; to: string | null }[],
  ) => {
    const exchanges = hops.map(({ path, status, to }) => {
      const exchange = {
        method: 'GET',
        origin: ORIGIN,
        pathAndQuery: path,
        status,
        redirectOrigins: [ORIGIN],
      } as unknown as BrokerExchangeResult
      const redirect = to === null ? null : new URL(to, ORIGIN)
      bindDocumentNavigation(
        exchange,
        { kind: 'top_level_document', method: 'GET' },
        new URL(path, ORIGIN),
        redirect,
      )
      return exchange
    })
    const input = resultInput(snapshotWith([], null))
    const page = { url: () => `${ORIGIN}${finalPath}`, title: async () => 'Inbox' }
    return assembleProbeVisitResult({
      ...input,
      exchanges,
      page: page,
    })
  }

  test('a pushState route is a final URL, never a redirect', async () => {
    const result = await visited('/inbox/7', [{ path: '/inbox', status: 200, to: null }])
    assert.equal(result.redirectSummary?.finalUrl, `${ORIGIN}/inbox/7`)
    assert.equal(result.redirectSummary?.redirected, false)
    assert.equal(result.documentLoad?.finalUrl, `${ORIGIN}/inbox`)
  })

  test('a server 302 is a redirect even when script routes the page back to its start URL', async () => {
    const result = await visited('/inbox', [
      { path: '/inbox', status: 302, to: '/login' },
      { path: '/login', status: 200, to: null },
    ])
    assert.equal(result.redirectSummary?.redirected, true)
    assert.equal(result.documentLoad?.finalUrl, `${ORIGIN}/login`)
  })
})
