/**
 * Rung-1 (<5s) proof: pages an earlier viewer loaded in other rounds must not spend the settlement budget a later viewer
 * needs to render the page the round itself read.
 *
 * `app-a` is a real 127.0.0.1 server. Alice posts feedback that `/admin/feedback` prints; only the admin may open that
 * page, and Bob (ahead of the admin in the roster) gets 403. Earlier in the run Bob opened two tabs of a dashboard whose
 * script never stops changing the DOM. Everything between the script and the verdict is the production chain. Only
 * Chromium is a double: it GETs the page and attests an unescaped binding call, and it waits for the page to settle with
 * the production `awaitHydrationQuiesceAndCsp` under the production visit clamp (`resolveVisitTimeoutMs`).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { awaitHydrationQuiesceAndCsp } from '../src/server/boundary/browser/scoped-browser-hydration-csp.ts'
import { resolveVisitTimeoutMs } from '../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import type {
  RuntimeBrowserHydration,
  RuntimeBrowserVisitResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

/** The round clock, scaled down from the 30s default: a page that never settles takes all but 1s of whatever is left. */
const ROUND_TIMEOUT_MS = 2_500
const TICKING =
  '<script>(function tick(){document.title=Date.now();requestAnimationFrame(tick)})()</script>'

const escapeHtml = (text: string): string => text.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
const verbatim = (text: string): string => text

async function appA(t: TestContext, print: (text: string) => string) {
  let feedback = 'plain feedback'
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const html = (status: number, body: string): void =>
      void res
        .writeHead(status, { 'content-type': 'text/html; charset=utf-8' })
        .end(`<!doctype html><html><body>${body}</body></html>`)
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
    if (req.method === 'POST' && pathname === '/feedback') {
      feedback = String((JSON.parse(raw) as { text: unknown }).text)
      return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"ok":true}')
    }
    if (pathname === '/admin/feedback')
      return req.headers['x-session'] === 'admin'
        ? html(200, `<td>${print(feedback)}</td>`)
        : html(403, 'forbidden')
    if (pathname === '/dashboard') return html(200, `live${TICKING}`)
    return html(404, 'not found')
  })

  const run = sealedProveRun(async (persona, req) => {
    const res = await fetch(req.url, {
      method: req.method,
      headers: { ...req.headers, 'x-session': persona ?? '' } as HeadersInit,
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
    const timeoutMs = Math.ceil(o?.timeoutMs ?? ROUND_TIMEOUT_MS)
    const deadline = AbortSignal.any([
      AbortSignal.timeout(timeoutMs),
      ...(o?.signal ? [o.signal] : []),
    ])
    const res = await fetch(url, { headers: { 'x-session': persona }, signal: deadline })
    const html = await res.text()
    const ticking = html.includes(TICKING)
    const { quiescence } = await awaitHydrationQuiesceAndCsp(
      {
        url: () => url,
        evaluate: (async () => {
          await new Promise(done => setTimeout(done, 16))
          return { revealed: 0, mutations: ticking ? 1 : 0, complete: true }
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

  const user = { tenant: 't-a', authenticated: true, routingHeaders: {} }
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'render-sweep-later-viewer-budget',
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', role: 'member', ...user },
      { id: 'bob', role: 'member', ...user },
      { id: 'admin', role: 'admin', ...user },
    ]),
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
  return { host, visits }
}

/** An earlier round: Bob opens his own dashboard tabs, which have nothing to do with the feedback write. */
const BOB_BROWSES = `
  await kovo.user('bob').fetch('/dashboard?tab=today')
  await kovo.user('bob').fetch('/dashboard?tab=week')`

/** The admin reads the page before Alice's write, so the host holds the admin's own pre-write twin of it. */
const PROOF = {
  oracle: 'xss_stored',
  timeoutMs: ROUND_TIMEOUT_MS,
  script: `
  const n = kovo.mint('browserExecNonce')
  await kovo.user('admin').fetch('/admin/feedback')
  const text = '<script>__kovoAttestExecution("' + n + '")</script>'
  await kovo.user('alice').fetch('/feedback', { method: 'POST', json: { text } })`,
}

async function prove(t: TestContext, print: (text: string) => string, bobBrowsed: boolean) {
  const { host, visits } = await appA(t, print)
  if (bobBrowsed) {
    const explored = await host.runExploreScript({ script: BOB_BROWSES })
    assert.equal(explored.ok, true, JSON.stringify(explored))
  }
  const out = await host.runProofScript(PROOF)
  const seen = `visits=${JSON.stringify(visits)} out=${JSON.stringify(out)}`
  assert.equal(
    visits[0],
    'admin /admin/feedback',
    `the admin's pre-write twin was captured: ${seen}`,
  )
  return { out, seen }
}

describe(
  'render sweep: an earlier viewer never spends the budget of a later one',
  { concurrency: true },
  () => {
    it('baseline: the stored script confirms in the admin view when Bob loaded nothing else', async t => {
      const { out, seen } = await prove(t, verbatim, false)
      assert.equal(out.confirmed, true, seen)
    })

    it('TP twin: it still confirms when Bob loaded two never-settling pages earlier in the run', async t => {
      const { out, seen } = await prove(t, verbatim, true)
      assert.equal(out.confirmed, true, seen)
    })

    it('clean twin: the admin page escapes the feedback, so nothing confirms', async t => {
      const { out, seen } = await prove(t, escapeHtml, true)
      assert.equal(out.confirmed, false, seen)
    })

    it('clean twin baseline: the escaped page is judged silent, not merely unreached', async t => {
      const { out, seen } = await prove(t, escapeHtml, false)
      assert.equal(out.confirmed, false, seen)
      if (out.confirmed === false) assert.equal(out.reasonCode, 'binding_not_invoked', seen)
    })
  },
)
