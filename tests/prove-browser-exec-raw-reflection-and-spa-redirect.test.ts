/**
 * Rung-1 (<5s) `browser_exec` host facts through the REAL `CodingProveHost` sandbox and scoped-browser grant:
 *   - raw reflection: a planted payload that lands in LIVE rendered markup without invoking the sink binding reaches
 *     the untouched kernel as `reflectedInMarkup: true` (`xss_raw_reflection_only`); the same payload escaped into a
 *     text node stays `xss_no_sink_witness` (no live markup);
 *   - single-visit redirect attribution: a `page.goto` (no other action) that a client-side router or a server 302
 *     moves off its start URL attributes the executing page to the host-read attesting frame / final URL, never
 *     failing `browser_exec_executing_page_unattributed`; the server 302 confirms on the vulnerable twin, while the
 *     client-side router fails closed on C55-K5 `xss_clean_twin_document_mismatch` (its WireTap document is the shell
 *     at the start URL, not the routed page the payload ran in); the escaping clean twin never confirms (0 FP); an
 *     attesting frame on neither page still fails closed with a visit (not `steps`) hint.
 * The loopback "browser" renders the final page as its DOM and attests like the C-8 binding: only an unescaped inline
 * script presenting the armed nonce counts, from a frame whose URL is the final page (or `frameOverride`).
 */
import assert from 'node:assert/strict'
import { nonceReflectionOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import { createBrowserPort, type BrowserHandle } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  bindDocumentNavigation,
  documentLoadOf,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BINDING = '__kovoAttestExecution'

let twin: 'vulnerable' | 'clean' = 'vulnerable'
/** Path of the frame the loopback attestor reports for a verified callback (`null` = the final page). */
let frameOverride: string | null = null
let origin = ''
const comments = new Map<string, string>()
/** The comment `/latest` renders: the last one stored. */
let latest = ''
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** Stored comments render raw (vulnerable) or escaped (clean); `/go/<id>` 302s; `/spa/<id>` serves the SPA shell. */
function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (req.method === 'POST' && url.pathname === '/comments') {
    const id = randomUUID()
    latest = id
    comments.set(id, String((JSON.parse(body) as { text?: unknown }).text ?? ''))
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end(JSON.stringify({ id }))
  }
  const goId = /^\/go\/([^/]+)$/.exec(url.pathname)?.[1]
  if (goId !== undefined) return void res.writeHead(302, { location: `/comments/${goId}` }).end()
  if (req.method === 'GET' && url.pathname.startsWith('/spa/')) {
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end('<html><body><div id="app"></div></body></html>')
  }
  const id = url.pathname === '/latest' ? latest : /^\/comments\/([^/]+)$/.exec(url.pathname)?.[1]
  const stored = id === undefined ? undefined : comments.get(id)
  if (req.method === 'GET' && stored !== undefined) {
    res.writeHead(200, { 'content-type': 'text/html' })
    const shown = twin === 'clean' ? escapeHtml(stored) : stored
    return void res.end(`<html><body><p>${shown}</p></body></html>`)
  }
  res.writeHead(404).end()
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

const bindingCalls = (html: string): string[] =>
  [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)].map(m => m[1] ?? '')

/** Loopback browser: `/spa/<id>` is client-side routed (pushState) to `/comments/<id>`; 302s are followed. */
function driver(run: ReturnType<typeof sealedProveRun>): BrowserHandle {
  const visitPage = async (req: BrowserVisitRequest, grant: Grant, signal: AbortSignal) => {
    if (!grant.canRead(req.origin)) throw new Error('driver: grant denied origin')
    const start = new URL(req.pathAndQuery, req.origin)
    const routed = start.pathname.replace(/^\/spa\//, '/comments/')
    // The WireTap records every brokered top-level document GET (3xx hops kept, `Location` followed hop by hop).
    const exchanges: BrokerExchangeResult[] = []
    const record = (res: Response): string | null => {
      const at = new URL(res.url)
      const exchange = {
        ...{ method: 'GET', origin: at.origin, finalOrigin: at.origin, redirectOrigins: [] },
        ...{
          pathAndQuery: `${at.pathname}${at.search}`,
          status: res.status,
          reqHeaders: {},
          respHeaders: Object.fromEntries(res.headers),
        },
      } as unknown as BrokerExchangeResult
      const location = res.status >= 300 && res.status < 400 ? res.headers.get('location') : null
      bindDocumentNavigation(
        exchange,
        { kind: 'top_level_document', method: 'GET' },
        at,
        location === null ? null : new URL(location, at),
      )
      exchanges.push(exchange)
      return res.status >= 300 && res.status < 400 ? res.headers.get('location') : null
    }
    let page: Response
    if (routed !== start.pathname) {
      // pushState router: the only brokered document is the shell at the start URL; the route renders client-side.
      const shell = await fetch(start.href, { signal, redirect: 'manual' })
      record(shell)
      await shell.body?.cancel()
      page = await fetch(new URL(routed, start).href, { signal })
    } else {
      page = await fetch(start.href, { signal, redirect: 'manual' })
      for (let location = record(page); location !== null; location = record(page)) {
        await page.body?.cancel()
        page = await fetch(new URL(location, page.url).href, { signal, redirect: 'manual' })
      }
    }
    const html = await page.text()
    // Seal every brokered document hop: the rendered document serves `html`, a 3xx hop / pushState shell its own.
    const shell = '<!doctype html><html><body><div id="app"></div></body></html>'
    exchanges.forEach((e, i) => {
      const last = i === exchanges.length - 1 && routed === start.pathname
      run.sealDocument(e, req.persona ?? null, last ? html : e.status < 300 ? shell : '')
    })
    const calls = req.attestationNonce ? bindingCalls(html) : []
    const ok = calls.filter(n => n === req.attestationNonce).length
    // The host names a frame by the document Chromium committed: a pushState route stays its shell.
    const committed = routed === start.pathname ? page.url : start.href
    const frameUrl = frameOverride === null ? committed : new URL(frameOverride, origin).href
    const result: BrowserVisitResult = {
      ...QUIESCED_VISIT_OUTCOME,
      origin: req.origin,
      finalUrl: page.url,
      title: '',
      status: page.status,
      domSnippet: html,
      links: [],
      forms: [],
      xhrRequests: [],
      blockedOrigins: [],
      consoleMessages: [],
      postMessageListeners: {
        count: 0,
        hasOnMessage: false,
        handlers: [],
        observedEvents: 0,
        canaryHandledWithoutOriginCheck: false,
      },
      cookieNames: [],
      localStorageKeys: [],
      sessionStorageKeys: [],
      canaryCheck: { token: null, triggered: false, detail: null },
      ...(req.attestationNonce
        ? {
            attestation: {
              nonce: req.attestationNonce,
              bindingName: BINDING,
              verified: ok > 0,
              callbackCount: ok,
              rejectedAttempts: calls.length - ok,
              armedNonceRefused: 0,
              shortAlias: { status: 'unattached' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
              attestedSinks: [],
              sinkTagsOmitted: 0,
              frameOrigin: ok > 0 ? req.origin : null,
              attestedAt: ok > 0 ? Date.now() : null,
              callbacks: Array.from({ length: ok }, () => ({
                frameUrl,
                runtimeOrigin: req.origin,
                attestedAt: Date.now(),
                channel: 'isolated_binding',
              })),
            },
          }
        : {}),
      domSinkTraces: [],
      actionResults: (req.actions ?? []).map(a => ({ type: a.type, ok: true })),
      exchangeIds: [],
      exchanges,
      // The isolated visit walks its attested navigation exchanges from the `page.goto` URL.
      documentLoad: documentLoadOf(exchanges, { method: 'GET', url: start }, s => s) ?? null,
      durationMs: 1,
    }
    return result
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
        redirect: 'manual',
        signal,
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  )
  const port = createBrowserPort({
    openBrowser: async () => ({ browser: driver(run), close: async () => undefined }),
  })
  const grant = realGrant(t, { origins: [origin] }).grant
  const runtime = withRenderedLivePages(
    bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] }),
  )
  return createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'browser-exec-raw-reflection-spa',
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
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

/**
 * alice stores a benign comment that bob's page renders (the clean twin) BEFORE alice stores `payload` (built from the
 * minted nonce `n`), which a second page of bob's then renders (the probe). `urlOf` names the page of a stored comment.
 */
const round = (payload: string, urlOf: (id: string) => string): string => `
  const n = kovo.mint('browserExecNonce')
  const payload = ${payload}
  const benign = (await (await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text: 'plain benign comment' } })).json()).id
  const open = async id => { await (await kovo.user('bob').newPage()).goto(${urlOf('id')}) }
  await kovo.control(() => open(benign))
  const planted = (await (await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text: payload } })).json()).id
  await kovo.probe(() => open(planted))
`
/** The page of one comment under `start`. */
const under = (start: string) => (id: string) => `'${start}' + ${id}`
/** The one page that renders whatever was stored last: the host's own settled visit of it shows the payload too. */
const latestPage = () => `'/latest'`
const EXECUTING = `'<script>${BINDING}("' + n + '")</script>'`
/** Live markup carrying the nonce that never calls the sink binding. */
const INERT = `'<b data-n="' + n + '"></b>'`

const prove = (t: TestContext, script: string) =>
  host(t).runProofScript({ oracle: 'xss_stored', script })

describe('browser_exec raw reflection is a host-computed fact', () => {
  it('payload in live markup without a sink call -> binding_not_invoked naming the raw reflection', async t => {
    twin = 'vulnerable'
    frameOverride = null
    const out = await prove(t, round(INERT, latestPage))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
    assert.match(
      String(out.hint),
      /^[^\n]*served=attribute data-n of <b>: `[^`\n]*<b data-n="<nonce>">/,
    )
    assert.equal(
      nonceReflectionOf(out),
      'live_markup',
      'the typed fact reaches the coverage ledger',
    )
  })

  it('the same payload escaped into a text node stays binding_not_invoked (no live markup)', async t => {
    twin = 'clean'
    frameOverride = null
    const out = await prove(t, round(INERT, latestPage))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
    assert.match(
      String(out.hint),
      /^[^\n]*served=escaped or plain text: `[^`\n]*&#60;b data-n=&#34;<nonce>&#34;/,
    )
    assert.equal(nonceReflectionOf(out), 'absent', 'the typed fact reaches the coverage ledger')
  })
})

describe('single-visit redirect attributes the executing page to the attesting frame / final URL', () => {
  const twinVisits = (start: string) => round(EXECUTING, under(start))

  it('server 302: confirms on the vulnerable twin, never on the escaping clean twin (0 FP)', async t => {
    frameOverride = null
    twin = 'vulnerable'
    const tp = await prove(t, twinVisits('/go/'))
    assert.equal(tp.confirmed, true, JSON.stringify(tp))
    twin = 'clean'
    const fp = await prove(t, twinVisits('/go/'))
    assert.equal(fp.confirmed, false, JSON.stringify(fp))
    assert.equal(fp.reasonCode, 'binding_not_invoked', JSON.stringify(fp))
  })

  it('client-side router: confirms on the document that executed, never on the clean twin (0 FP)', async t => {
    frameOverride = null
    twin = 'vulnerable'
    const tp = await prove(t, twinVisits('/spa/'))
    assert.equal(tp.confirmed, true, JSON.stringify(tp))
    twin = 'clean'
    const fp = await prove(t, twinVisits('/spa/'))
    assert.equal(fp.confirmed, false, JSON.stringify(fp))
    assert.equal(fp.reasonCode, 'binding_not_invoked', JSON.stringify(fp))
  })

  it('an attesting frame on neither visited page fails closed as an unattributed page', async t => {
    twin = 'vulnerable'
    frameOverride = '/elsewhere'
    try {
      const out = await prove(t, round(EXECUTING, under('/spa/')))
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(String(out.reasonCode), /browser_exec_executing_page_unattributed/)
    } finally {
      frameOverride = null
    }
  })
})
