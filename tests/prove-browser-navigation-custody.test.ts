/**
 * Rung-1 (<5s) live `user.newPage()` navigation custody through the REAL `CodingProveHost` sandbox and scoped-browser
 * grant: every URL an armed page navigated to (each `goto` and the document a redirect landed on) reaches the `browser_exec`
 * settlement. A reflected payload the script itself delivered by a later `goto` taints its page
 * (`browser_exec_live_witness_self_tainted`), and a redirect onto a reflecting page is judged on the landed document, so
 * `xss_stored` never confirms on a page whose stored content is escaped (0 FP). Clean-twin positive: a
 * page whose `goto`s stay on the stored-content page still confirms on the vulnerable twin.
 * The loopback "browser" follows `navigate` actions and attests like the C-8 binding: only an executing inline script
 * of the last navigated page presenting the armed nonce counts. A verified callback whose executing-context origin
 * the host never read (no `runtimeOrigin`) is no frame provenance: the vulnerable twin then fails closed.
 */
import assert from 'node:assert/strict'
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
import { realGrant } from './helpers/real-grant.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BINDING = '__kovoAttestExecution'

type Twin = 'vulnerable' | 'clean'
let twin: Twin = 'clean'
/** False = the loopback attestor's source frame exposes no `evaluate`: verified callbacks carry no runtime origin. */
let runtimeOriginRead = true
let origin = ''
const comments = new Map<string, string>()
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** Stored comments render raw on the vulnerable twin and escaped on the clean one; `/search` reflects `q` raw. */
function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (req.method === 'POST' && url.pathname === '/comments') {
    const id = randomUUID()
    comments.set(id, String((JSON.parse(body) as { text?: unknown }).text ?? ''))
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end(JSON.stringify({ id }))
  }
  // `/r/<id>` redirects server-side to a page reflecting the stored comment raw (twin-independent).
  const redirectId = /^\/r\/([^/]+)$/.exec(url.pathname)?.[1]
  if (redirectId !== undefined) {
    const q = encodeURIComponent(comments.get(redirectId) ?? '')
    return void res.writeHead(302, { location: `/search?q=${q}` }).end()
  }
  if (url.pathname === '/search') {
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end(`<html><body>Results for ${url.searchParams.get('q') ?? ''}</body></html>`)
  }
  const id = /^\/comments\/([^/]+)$/.exec(url.pathname)?.[1]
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

/** Binding calls an executing inline `<script>` makes (escaped markup never executes). */
const bindingCalls = (html: string): string[] =>
  [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)].map(m => m[1] ?? '')

/** Loopback browser driver: follows `navigate` actions, renders the last page, counts C-8 binding calls there. */
/** The brokered top-level document GET the WireTap records (`documentLoad` is walked from the requested URL). */
const documentExchange = (
  origin: string,
  pathAndQuery: string,
  status: number,
  location: string | null = null,
) => {
  const e = {
    ...{ method: 'GET', origin, finalOrigin: origin, redirectOrigins: [], pathAndQuery, status },
    ...{ reqHeaders: {}, respHeaders: location === null ? {} : { location } },
  } as unknown as BrokerExchangeResult
  bindDocumentNavigation(
    e,
    { kind: 'top_level_document', method: 'GET' },
    new URL(pathAndQuery, origin),
    location === null ? null : new URL(location, new URL(pathAndQuery, origin)),
  )
  return e
}

function driver(run: ReturnType<typeof sealedProveRun>): BrowserHandle {
  const visitPage = async (req: BrowserVisitRequest, grant: Grant, signal: AbortSignal) => {
    if (!grant.canRead(req.origin)) throw new Error('driver: grant denied origin')
    let at = new URL(req.pathAndQuery, req.origin).href
    for (const a of req.actions ?? []) if (a.type === 'navigate') at = new URL(a.url, at).href
    const start = new URL(req.pathAndQuery, req.origin)
    // Like the WireTap: every top-level document hop (each server 3xx `Location` followed) is a brokered exchange.
    const exchanges = at === start.href ? [] : [documentExchange(req.origin, req.pathAndQuery, 200)]
    let page = await fetch(at, { signal, redirect: 'manual' })
    for (;;) {
      const hop = new URL(at)
      const location = page.headers.get('location')
      exchanges.push(
        documentExchange(req.origin, `${hop.pathname}${hop.search}`, page.status, location),
      )
      if (page.status < 300 || page.status >= 400 || location === null) break
      at = new URL(location, at).href
      page = await fetch(at, { signal, redirect: 'manual' })
    }
    const pageUrl = at
    const html = await page.text()
    // Seal every brokered document hop: the landed document serves `html`, an earlier 2xx hop its own page.
    exchanges.forEach((e, i) => {
      const served =
        i === exchanges.length - 1 ? html : e.status < 300 ? '<html><body></body></html>' : ''
      run.sealDocument(e, req.persona ?? null, served)
    })
    const calls = req.attestationNonce ? bindingCalls(html) : []
    const ok = calls.filter(n => n === req.attestationNonce).length
    const result: BrowserVisitResult = {
      ...QUIESCED_VISIT_OUTCOME,
      origin: req.origin,
      finalUrl: pageUrl,
      title: '',
      status: page.status,
      domSnippet: '',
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
              // The host attestor's executing-context tuple per verified callback (Seam Edge E7).
              callbacks: Array.from({ length: ok }, () => ({
                frameUrl: pageUrl,
                runtimeOrigin: runtimeOriginRead ? req.origin : null,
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
  const { grant } = realGrant(t, {
    origins: [origin],
    personas: [
      { handle: 'alice', tenantRef: 't-a', authKind: 'bearer', secret: 'tokenOfAlice42' },
      { handle: 'bob', tenantRef: 't-a', authKind: 'bearer', secret: 'tokenOfBob42' },
    ],
  })
  const runtime = withRenderedLivePages(
    bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] }),
  )
  return createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'browser-navigation-custody',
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
 * alice stores a benign comment; `control` (bob's clean twin visit) runs BEFORE alice stores the payload (escaped on
 * the clean twin), then `probe` runs. Returns the script.
 */
const plantAround = (control: string, probe: string): string => `
  const n = kovo.mint('browserExecNonce')
  const payload = '<script>${BINDING}("' + n + '")</script>'
  /** One page of bob's that opens each url in turn. */
  const open = async (...urls) => {
    const page = await kovo.user('bob').newPage()
    for (const url of urls) await page.goto(url)
  }
  const benign = (await (await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text: 'plain benign comment' } })).json()).id
  ${control}
  const planted = (await (await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text: payload } })).json()).id
  ${probe}
`

const prove = (t: TestContext, script: string) =>
  host(t).runProofScript({ oracle: 'xss_stored', script })

describe('live page custody records every navigated URL (browser_exec settlement)', () => {
  it('a reflected payload delivered by a later goto never confirms xss_stored on a clean page (0 FP)', async t => {
    twin = 'clean'
    const out = await prove(
      t,
      plantAround(
        `await kovo.control(() => open('/comments/' + benign))`,
        `await kovo.probe(() => open('/comments/' + benign, '/search?q=' + encodeURIComponent(payload)))`,
      ),
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(
      String(out.reasonCode),
      /^browser_exec_live_witness_self_tainted$/,
      JSON.stringify(out),
    )
  })

  it('a payload delivered only by a later goto on the same page taints it (0 FP)', async t => {
    twin = 'clean'
    // Same page template for probe and twin, payload in the second goto only: the start URL alone looked clean.
    const out = await prove(
      t,
      plantAround(
        `await kovo.control(() => open('/search?q=hello'))`,
        `await kovo.probe(() => open('/search?q=hello', '/search?q=' + encodeURIComponent(payload)))`,
      ),
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'browser_exec_live_witness_self_tainted', JSON.stringify(out))
    assert.match(out.hint ?? '', /Taint observed: nonce in URL query/)
  })

  it('a server redirect off the stored page names the landed page, never the start URL (0 FP)', async t => {
    twin = 'clean'
    // Start URL names one page template; the payload executes on the reflecting page the redirect landed on. Only the
    // landed URLs carry a query, so a drift in its shape proves probe and twin were judged there, not on `/r/:id`.
    const out = await prove(
      t,
      plantAround(
        `await kovo.control(() => open('/r/' + benign))`,
        `await kovo.probe(() => open('/r/' + planted))`,
      ),
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'browser_exec_twin_parity_drift', JSON.stringify(out))
    assert.match(out.hint ?? '', /differ in query_shape/, JSON.stringify(out))
  })

  it('clean-twin positive: later gotos that stay on the stored page still confirm the vulnerable twin', async t => {
    const script = plantAround(
      `await kovo.control(() => open('/comments/' + benign))`,
      `await kovo.probe(() => open('/comments/' + benign, '/comments/' + planted))`,
    )
    twin = 'vulnerable'
    const tp = await prove(t, script)
    assert.equal(tp.confirmed, true, JSON.stringify(tp))
    twin = 'clean'
    const fp = await prove(t, script)
    assert.equal(fp.confirmed, false, JSON.stringify(fp))
    assert.equal(fp.reasonCode, 'binding_not_invoked', JSON.stringify(fp))
  })
  it('a verified callback without a host-read executing origin never confirms (fails closed, 0 FP)', async t => {
    twin = 'vulnerable'
    runtimeOriginRead = false
    try {
      const out = await prove(
        t,
        plantAround(
          `await kovo.control(() => open('/comments/' + benign))`,
          `await kovo.probe(() => open('/comments/' + planted))`,
        ),
      )
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(
        String(out.reasonCode),
        /browser_exec_callback_provenance_missing/,
        JSON.stringify(out),
      )
    } finally {
      runtimeOriginRead = true
      twin = 'clean'
    }
  })
})
