/**
 * Rung-1 (<5s) `browser_exec` host facts through the REAL `CodingProveHost` sandbox and scoped-browser grant:
 *   - raw reflection: a planted payload that lands in LIVE rendered markup without invoking the sink binding reaches
 *     the untouched kernel as `reflectedInMarkup: true` (`xss_raw_reflection_only`), and the `--prove` next move
 *     coaches it as an `evidence_gap` (never `target_refuted`); the same payload escaped into a text node stays
 *     `xss_no_sink_witness` (no live markup, 0 FP coaching drift);
 *   - single-visit redirect attribution: a `kovo.browser.visit` (no steps) that a client-side router or a server 302
 *     moves off its start URL attributes the executing page to the host-read attesting frame / final URL and confirms
 *     on the vulnerable twin, never failing `browser_exec_executing_page_unattributed`; the escaping clean twin never
 *     confirms (0 FP); an attesting frame on neither page still fails closed with a visit (not `steps`) hint.
 * The loopback "browser" renders the final page as its DOM and attests like the C-8 binding: only an unescaped inline
 * script presenting the armed nonce counts, from a frame whose URL is the final page (or `frameOverride`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createBrowserPort, type BrowserHandle } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const BINDING = '__kovoAttestExecution'

let twin: 'vulnerable' | 'clean' = 'vulnerable'
/** Path of the frame the loopback attestor reports for a verified callback (`null` = the final page). */
let frameOverride: string | null = null
let origin = ''
const comments = new Map<string, string>()
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** Stored comments render raw (vulnerable) or escaped (clean); `/go/<id>` 302s to the comment page. */
function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (req.method === 'POST' && url.pathname === '/comments') {
    const id = randomUUID()
    comments.set(id, String((JSON.parse(body) as { text?: unknown }).text ?? ''))
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end(JSON.stringify({ id }))
  }
  const goId = /^\/go\/([^/]+)$/.exec(url.pathname)?.[1]
  if (goId !== undefined) return void res.writeHead(302, { location: `/comments/${goId}` }).end()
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

const bindingCalls = (html: string): string[] =>
  [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)].map(m => m[1] ?? '')

/** Loopback browser: `/spa/<id>` is client-side routed (pushState) to `/comments/<id>`; 302s are followed. */
function driver(): BrowserHandle {
  const visitPage = async (req: BrowserVisitRequest, grant: Grant, signal: AbortSignal) => {
    if (!grant.canRead(req.origin)) throw new Error('driver: grant denied origin')
    const start = new URL(req.pathAndQuery, req.origin)
    const routed = start.pathname.replace(/^\/spa\//, '/comments/')
    // The WireTap records every brokered top-level document GET (3xx hops kept, `Location` followed hop by hop).
    const exchanges: BrokerExchangeResult[] = []
    let page = await fetch(new URL(routed, start).href, { signal, redirect: 'manual' })
    for (;;) {
      const at = new URL(page.url)
      const respHeaders = Object.fromEntries(page.headers)
      exchanges.push({
        ...{ method: 'GET', origin: at.origin, finalOrigin: at.origin, redirectOrigins: [] },
        ...{
          pathAndQuery: `${at.pathname}${at.search}`,
          status: page.status,
          reqHeaders: {},
          respHeaders,
        },
      } as unknown as BrokerExchangeResult)
      const location = page.status >= 300 && page.status < 400 ? page.headers.get('location') : null
      if (location === null) break
      await page.body?.cancel()
      page = await fetch(new URL(location, at).href, { signal, redirect: 'manual' })
    }
    const html = await page.text()
    const calls = req.attestationNonce ? bindingCalls(html) : []
    const ok = calls.filter(n => n === req.attestationNonce).length
    const frameUrl = frameOverride === null ? page.url : new URL(frameOverride, origin).href
    const result: BrowserVisitResult = {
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
              shortAlias: { status: 'unattached' },
              attestedSinks: [],
              sinkTagsOmitted: 0,
              frameOrigin: ok > 0 ? req.origin : null,
              attestedAt: ok > 0 ? Date.now() : null,
              callbacks: Array.from({ length: ok }, () => ({
                frameUrl,
                runtimeOrigin: req.origin,
                attestedAt: Date.now(),
              })),
            },
          }
        : {}),
      domSinkTraces: [],
      actionResults: (req.actions ?? []).map(a => ({ type: a.type, ok: true })),
      exchangeIds: [],
      exchanges,
      durationMs: 1,
    }
    return result
  }
  return { visitPage }
}

function host() {
  const port = createBrowserPort({
    openBrowser: async () => ({ browser: driver(), close: async () => undefined }),
  })
  const grant = { canRead: () => true, audit: () => undefined, secrets: [] } as unknown as Grant
  const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] })
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'browser-exec-raw-reflection-spa',
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true },
      { id: 'bob', tenant: 't-a', role: 'member', authenticated: true },
    ]),
    send: async (_persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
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
    browserPort: {
      kind: 'bound',
      forRound: () => runtime,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
    },
  })
}

/** alice stores `payload` (built from the minted nonce `n`) plus a benign comment. */
const plant = (payload: string): string => `
  const n = kovo.mint('browserExecNonce')
  const payload = ${payload}
  const planted = (await kovo.post('alice', '/comments', { json: { text: payload } })).json().id
  const benign = (await kovo.post('alice', '/comments', { json: { text: 'plain benign comment' } })).json().id
`
const EXECUTING = `'<script>${BINDING}("' + n + '")</script>'`
/** Live markup carrying the nonce that never calls the sink binding. */
const INERT = `'<b data-n="' + n + '"></b>'`

const prove = (script: string) => host().runProofScript({ oracle: 'xss_stored', script })
const nextMoveOf = (reasonCode: string) =>
  proveNextMoveOf({ reasonCode, fix: [], visibility: null, probe: undefined })

describe('browser_exec raw reflection is a host-computed evidence gap', () => {
  const visits = (start: string) => `
    await kovo.browser.visit('bob', '${start}' + planted, { attestationNonce: n, role: 'probe' })
    await kovo.browser.visit('bob', '${start}' + benign, { attestationNonce: n, role: 'control' })`

  it('payload in live markup without a sink call -> xss_raw_reflection_only -> evidence_gap', async () => {
    twin = 'vulnerable'
    frameOverride = null
    const out = await prove(`${plant(INERT)}${visits('/comments/')}`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'xss_raw_reflection_only', JSON.stringify(out))
    const next = nextMoveOf(String(out.reasonCode))
    assert.equal(next.category, 'evidence_gap')
    assert.match(next.line, /invokes the sink binding/)
  })

  it('the same payload escaped into a text node stays xss_no_sink_witness (no live markup)', async () => {
    twin = 'clean'
    frameOverride = null
    const out = await prove(`${plant(INERT)}${visits('/comments/')}`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'xss_no_sink_witness', JSON.stringify(out))
    assert.equal(nextMoveOf(String(out.reasonCode)).category, 'target_refuted')
  })
})

describe('single-visit redirect attributes the executing page to the attesting frame / final URL', () => {
  for (const [label, start] of [
    ['client-side router', '/spa/'],
    ['server 302', '/go/'],
  ] as const) {
    const script = `${plant(EXECUTING)}
      await kovo.browser.visit('bob', '${start}' + planted, { attestationNonce: n, role: 'probe' })
      await kovo.browser.visit('bob', '${start}' + benign, { attestationNonce: n, role: 'control' })`

    it(`${label}: confirms on the vulnerable twin, never on the escaping clean twin (0 FP)`, async () => {
      frameOverride = null
      twin = 'vulnerable'
      const tp = await prove(script)
      assert.equal(tp.confirmed, true, JSON.stringify(tp))
      twin = 'clean'
      const fp = await prove(script)
      assert.equal(fp.confirmed, false, JSON.stringify(fp))
      assert.equal(fp.reasonCode, 'xss_no_sink_witness', JSON.stringify(fp))
    })
  }

  it('an attesting frame on neither visited page fails closed with a visit hint, not a steps hint', async () => {
    twin = 'vulnerable'
    frameOverride = '/elsewhere'
    try {
      const out = await prove(`${plant(EXECUTING)}
        await kovo.browser.visit('bob', '/spa/' + planted, { attestationNonce: n, role: 'probe' })
        await kovo.browser.visit('bob', '/spa/' + benign, { attestationNonce: n, role: 'control' })`)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(String(out.reasonCode), /browser_exec_executing_page_unattributed/)
      const text = JSON.stringify(out)
      assert.match(text, /armed visit redirected/)
      assert.doesNotMatch(text, /navigate steps/)
    } finally {
      frameOverride = null
    }
  })
})
