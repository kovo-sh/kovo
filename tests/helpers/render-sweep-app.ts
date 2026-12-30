/**
 * The production `browser_exec` chain over a real 127.0.0.1 app, for render-sweep tests: `createCodingProveHost`, a
 * sealed run fact log, the sweep and the untouched kernel. Only Chromium is a double: it GETs the page, waits for it to
 * settle with the production `awaitHydrationQuiesceAndCsp` under the production visit clamp, and attests an unescaped
 * binding call. A page holding {@link TICKING} never settles.
 */
import type { TestContext } from 'node:test'

import { awaitHydrationQuiesceAndCsp } from '../../src/server/boundary/browser/scoped-browser-hydration-csp.ts'
import { resolveVisitTimeoutMs } from '../../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import type {
  RuntimeBrowserHydration,
  RuntimeBrowserVisitResult,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserPort } from '../../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import { sealedLoad, sealedProveRun } from './browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './browser-visit-outcome.ts'
import { listenDisposable } from './disposable.ts'
import { unexpectedRuntimeLivePage } from './live-page-test-fakes.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'

export const TICKING =
  '<script>(function tick(){document.title=Date.now();requestAnimationFrame(tick)})()</script>'

export const escapeHtml = (text: string): string =>
  text.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
export const verbatim = (text: string): string => text

export interface AppAnswer {
  readonly status: number
  readonly body: string
  readonly headers?: Readonly<Record<string, string>>
}

/** `answer` serves every request as HTML unless it names another content type. */
export async function renderSweepApp(
  t: TestContext,
  opts: {
    readonly runId: string
    readonly personas: readonly string[]
    readonly roundTimeoutMs: number
    readonly answer: (req: {
      readonly method: string
      readonly path: string
      readonly cookie: string
      readonly body: string
    }) => AppAnswer
  },
) {
  const { origin } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const { method = 'GET', url = '/' } = req
    const served = opts.answer({ method, path: url, cookie: req.headers.cookie ?? '', body })
    res
      .writeHead(served.status, {
        'content-type': 'text/html; charset=utf-8',
        ...served.headers,
      })
      .end(served.body)
  })
  const run = sealedProveRun(async (_persona, req) => {
    const res = await fetch(req.url, {
      method: req.method,
      headers: { ...req.headers } as HeadersInit,
      ...(typeof req.body === 'string' ? { body: req.body } : {}),
      redirect: 'manual',
    })
    return { status: res.status, headers: Object.fromEntries(res.headers), body: await res.text() }
  })
  const visits: string[] = []
  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    const visitStartedAt = Date.now()
    const { pathname, search } = new URL(url)
    visits.push(`${persona} ${pathname}${search}`)
    const timeoutMs = Math.ceil(o?.timeoutMs ?? opts.roundTimeoutMs)
    const deadline = AbortSignal.any([
      AbortSignal.timeout(timeoutMs),
      ...(o?.signal ? [o.signal] : []),
    ])
    const res = await fetch(url, { signal: deadline })
    const html = await res.text()
    const { quiescence } = await awaitHydrationQuiesceAndCsp(
      {
        url: () => url,
        evaluate: (async () => {
          await new Promise(done => setTimeout(done, 16))
          return { revealed: 0, mutations: html.includes(TICKING) ? 1 : 0, complete: true }
        }) as never,
        waitForTimeout: () => Promise.resolve(),
      },
      { kind: 'unavailable', reason: 'test_no_cdp' } as never,
      {
        deadline,
        visitStartedAt,
        visitTimeoutMs: resolveVisitTimeoutMs({ timeoutMs }),
        dwellMs: 0,
      },
    )
    deadline.throwIfAborted()
    const hydration: RuntimeBrowserHydration =
      quiescence.kind === 'budget_exhausted'
        ? {
            kind: 'budget_exhausted',
            cycles: quiescence.cycles,
            elapsedMs: quiescence.elapsedMs,
            inflightRequests: 0,
          }
        : QUIESCED_HYDRATION
    const calls = [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)]
    const count = calls.filter(m => m[1] === o?.attestationNonce).length
    const at = Date.now()
    const callback = { frameUrl: url, runtimeOrigin: origin, attestedAtMs: at }
    const page: RuntimeBrowserVisitResult = {
      ...{ status: res.status, finalUrl: url, title: '', domText: html, domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: count > 0,
      hydration,
      c8Attestation: {
        verified: count > 0,
        callbackCount: count,
        rejectedAttempts: 0,
        frameOrigin: count > 0 ? origin : null,
        attestedAtMs: count > 0 ? at : null,
        callbacks: count > 0 ? [{ ...callback, channel: 'isolated_binding' }] : [],
        shortAlias: { status: 'intact' },
        binding: { kind: 'attached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      },
      documentLoad: sealedLoad(url, run.sealLoad(persona, url, res.status, html), res.status),
    }
    return page
  }
  const user = { tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} }
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: opts.runId,
    targetOrigin: origin,
    personas: attestedPersonas(opts.personas.map(id => ({ id, ...user }))),
    send: run.send,
    browserPort: {
      kind: 'bound',
      forRound: () => ({
        openLivePage: unexpectedRuntimeLivePage,
        visitPage,
        runSession: () => Promise.reject(new Error('no session is driven')),
      }),
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
  return { host, visits, factLog: run.factLog }
}
