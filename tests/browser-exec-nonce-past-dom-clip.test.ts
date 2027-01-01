/**
 * Rung-1 (<5s): a silent `browser_exec` probe whose rendered page is longer than the DOM snapshot ceiling. The nonce sits
 * in live markup after the clip, so the host never read the part of the page that holds it: the round may not report the
 * sink safe (`target_safe`). The same page with the nonce inside the clip leaves the lead open, and an executing payload
 * on the long page confirms, so the flaw is real. An escaping app on a fully read page still refutes.
 *
 * Real: the prove host, the kernel, the scoped-browser grant and `assembleProbeVisitResult` (which clips the DOM), over a
 * loopback app. Only the Chromium page and its attestor binding are doubles.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  bindDocumentNavigation,
  documentLoadOf,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import { createBrowserPort, type BrowserHandle } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { assembleProbeVisitResult } from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import type {
  BrowserExecutionAttestation,
  BrowserVisitRequest,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { nonceReflectionOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { refutedReadingOf } from '../src/server/verify/leads/reject-lattice.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BINDING = '__kovoAttestExecution'
/** Ordinary page content above the comment: longer than the 16,384-char DOM snapshot ceiling. */
const LONG_PAGE = '<li class="post">An ordinary earlier post.</li>'.repeat(500)

/** The app under test: whether it escapes the stored comment, and what it renders above it. */
let app = { escapes: false, above: '' }
let latest = ''
let origin = ''
/** Whether the production assembly clipped the DOM of each visit of the current round. */
let clips: boolean[] = []

const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  if (req.method === 'POST' && req.url === '/comments') {
    latest = String((JSON.parse(body) as { text?: unknown }).text ?? '')
    res.writeHead(201, { 'content-type': 'application/json' }).end('{"id":"1"}')
    return
  }
  if (req.method !== 'GET' || req.url !== '/latest') return void res.writeHead(404).end()
  const shown = app.escapes ? escapeHtml(latest) : latest
  res.writeHead(200, { 'content-type': 'text/html' })
  res.end(`<html><head></head><body><ul>${app.above}</ul><p>${shown}</p></body></html>`)
}

const server = createServer((req, res) => {
  let body = ''
  req.on('data', (c: Buffer) => (body += c.toString('utf8')))
  req.on('end', () => handle(req, res, body))
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

/** What the C-8 attestor reports once `html` ran: every inline script that called the binding. */
function attestationOf(html: string, nonce: string, frameUrl: string): BrowserExecutionAttestation {
  const calls = [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)]
  const ok = calls.filter(m => m[1] === nonce).length
  const at = Date.now()
  return {
    ...{ nonce, bindingName: BINDING, verified: ok > 0, callbackCount: ok },
    ...{ rejectedAttempts: calls.length - ok, armedNonceRefused: 0 },
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    ...{ attestedSinks: [], sinkTagsOmitted: 0 },
    ...{ frameOrigin: ok > 0 ? origin : null, attestedAt: ok > 0 ? at : null },
    callbacks: Array.from({ length: ok }, () => ({
      ...{ frameUrl, runtimeOrigin: origin, attestedAt: at },
      channel: 'isolated_binding' as const,
    })),
  }
}

function driver(run: ReturnType<typeof sealedProveRun>): BrowserHandle {
  const visitPage = async (req: BrowserVisitRequest, _grant: Grant, signal: AbortSignal) => {
    const url = new URL(req.pathAndQuery, req.origin)
    const res = await fetch(url, { signal })
    const domHtml = await res.text()
    const exchange = {
      ...{ method: 'GET', origin, finalOrigin: origin, redirectOrigins: [] },
      ...{ pathAndQuery: req.pathAndQuery, status: res.status, reqHeaders: {} },
      respHeaders: Object.fromEntries(res.headers),
    } as unknown as BrokerExchangeResult
    bindDocumentNavigation(exchange, { kind: 'top_level_document', method: 'GET' }, url, null)
    run.sealDocument(exchange, req.persona ?? null, domHtml)
    assert.ok(documentLoadOf([exchange], { method: 'GET', url }, s => s))
    const facts = await assembleProbeVisitResult({
      page: { url: () => url.href, title: async () => '' } as unknown as PlaywrightPage,
      snapshot: {
        ...{ domHtml, links: [], linkTotal: 0, forms: [], formTotal: 0, cookieNames: [] },
        ...{ localStorageKeys: [], sessionStorageKeys: [] },
        postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0 },
        ...{ postMessageCanary: null, sinkTraces: [], selectorResult: null, fetchResult: null },
      },
      ...{ runtimeSecrets: [], origin, initialHref: url.href, identity: {} },
      ...{ secondOrderStorage: undefined, canaryToken: null, status: () => res.status },
      takeAttestation: () => attestationOf(domHtml, req.attestationNonce ?? '', url.href),
      verifyTraceSinks: () => [],
      ...{ exchanges: [exchange], exchangeIds: [], xhrRequests: [], allRequests: [] },
      ...{ blockedOrigins: new Set<string>(), consoleMessages: [], startedAt: Date.now() },
      actions: { actionResults: [] },
    })
    clips.push(facts.domSnippetTruncated === true)
    return { ...facts, ...QUIESCED_VISIT_OUTCOME }
  }
  return { openLivePage: unexpectedHandleLivePage, visitPage }
}

function host(t: TestContext) {
  const run = sealedProveRun(
    async (_persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
      const res = await fetch(new URL(req.url, origin), {
        method: req.method,
        headers: { ...req.headers },
        ...(req.body !== undefined ? { body: req.body } : {}),
        signal,
      })
      const headers = Object.fromEntries(res.headers)
      return { status: res.status, headers, body: await res.text() }
    },
  )
  const port = createBrowserPort({
    openBrowser: async () => ({ browser: driver(run), close: async () => undefined }),
  })
  const grant = realGrant(t, { origins: [origin] }).grant
  const runtime = withRenderedLivePages(
    bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] }),
  )
  const member = { tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} }
  return createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'browser-exec-nonce-past-dom-clip',
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', ...member },
      { id: 'bob', ...member },
    ]),
    send: run.send,
    browserPort: {
      kind: 'bound',
      forRound: () => runtime,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
}

const EXECUTING = `'<script>${BINDING}("' + n + '")</script>'`
/** Live markup that carries the nonce and never calls the binding: this payload fails, another one runs. */
const INERT = `'<b data-n="' + n + '"></b>'`

/** alice stores a benign comment bob opens (control), then `payload`, which bob opens again (probe). */
async function prove(t: TestContext, payload: string, over: typeof app) {
  app = over
  clips = []
  const out = await host(t).runProofScript({
    oracle: 'xss_stored',
    script: `
      const n = kovo.mint('browserExecNonce')
      const store = text => kovo.user('alice').fetch('/comments', { method: 'POST', json: { text } })
      const open = async () => { await (await kovo.user('bob').newPage()).goto('/latest') }
      await store('plain benign comment')
      await kovo.control(open)
      await store(${payload})
      await kovo.probe(open)
    `,
  })
  return out
}

/** What the round's reject says about the target, read as the lead veto and the coverage ledger read it. */
function readingOf(out: Awaited<ReturnType<typeof prove>>) {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
  return refutedReadingOf(out.reasonCode, 'unattested', nonceReflectionOf(out))
}

describe('a silent probe on a page longer than the DOM snapshot ceiling', () => {
  it('the flaw is real: an executing payload past the clip confirms', async t => {
    const out = await prove(t, EXECUTING, { escapes: false, above: LONG_PAGE })
    assert.ok(clips.length > 0 && clips.every(Boolean), 'every visit was clipped')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('a nonce in live markup inside the clip leaves the lead open', async t => {
    const out = await prove(t, INERT, { escapes: false, above: '' })
    assert.ok(clips.length > 0 && !clips.some(Boolean), 'no visit was clipped')
    assert.equal(readingOf(out), 'attempt_defect')
  })

  it('TP twin: a nonce in live markup past the clip never reads as a safe target', async t => {
    const out = await prove(t, INERT, { escapes: false, above: LONG_PAGE })
    assert.ok(clips.length > 0 && clips.every(Boolean), 'every visit was clipped')
    assert.notEqual(nonceReflectionOf(out), 'absent', 'the host never read the whole page')
    assert.equal(readingOf(out), 'attempt_defect')
  })

  it('clean twin: an escaping app on a fully read page still refutes', async t => {
    const out = await prove(t, INERT, { escapes: true, above: '' })
    assert.ok(clips.length > 0 && !clips.some(Boolean), 'no visit was clipped')
    assert.equal(readingOf(out), 'target_safe')
  })

  it('clean twin: an escaping app never confirms on the long page (0 FP)', async t => {
    const out = await prove(t, EXECUTING, { escapes: true, above: LONG_PAGE })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})
