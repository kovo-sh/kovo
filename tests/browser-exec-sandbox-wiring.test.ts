/**
 * Rung-1 (<5s) end-to-end `browser_exec` wiring through the REAL `CodingProveHost` sandbox: a proof script mints a
 * host-tracked `kovo.mint('browserExecNonce')`, plants its handle through a recorded `kovo.post` (host substitution),
 * then arms `kovo.browser.visit` with it as `role: 'probe'` plus a same-page `role: 'control'` clean twin. The visits
 * run over the real scoped-browser grant (`bindScopedBrowserGrant` + `createBrowserPort`) whose attestor counters reach
 * the round through `recordBrowserAttestation`, and the untouched `browser_exec` kernel oracle decides:
 *   - the vulnerable twin (stored HTML rendered raw) confirms;
 *   - the clean twin (HTML-escaped) rejects (0 FP), as do a script-made (forged) nonce and malformed options.
 * The loopback "browser" attests exactly like the scoped browser's C-8 binding: only an executing (unescaped) inline
 * script presenting the armed nonce to the binding counts; any other binding call is a rejected attempt.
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

const BINDING = '__kovoAttestExecution'

type Twin = 'vulnerable' | 'clean'
let twin: Twin = 'vulnerable'
let origin = ''
const comments = new Map<string, string>()
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (req.method === 'POST' && url.pathname === '/comments') {
    const id = randomUUID()
    comments.set(id, String((JSON.parse(body) as { text?: unknown }).text ?? ''))
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end(JSON.stringify({ id }))
  }
  const text = /^\/comments\/([^/]+)$/.exec(url.pathname)?.[1]
  const stored = text === undefined ? undefined : comments.get(text)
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
  [...html.matchAll(/<script>([^<]*)<\/script>/g)].flatMap(m =>
    [...(m[1] ?? '').matchAll(new RegExp(`${BINDING}\\("([^"]*)"\\)`, 'g'))].map(c => c[1] ?? ''),
  )

/** Loopback browser driver: real HTTP render + the C-8 attestor's counting rules. */
/** The brokered top-level document GET the WireTap records (`documentLoad` is walked from the requested URL). */
const documentExchange = (origin: string, pathAndQuery: string, status: number) => {
  const e = {
    ...{ method: 'GET', origin, finalOrigin: origin, redirectOrigins: [], pathAndQuery, status },
    ...{ reqHeaders: {}, respHeaders: {} },
  } as unknown as BrokerExchangeResult
  bindDocumentNavigation(
    e,
    { kind: 'top_level_document', method: 'GET' },
    new URL(pathAndQuery, origin),
    null,
  )
  return e
}

function driver(run: ReturnType<typeof sealedProveRun>): BrowserHandle {
  const visitPage = async (req: BrowserVisitRequest, grant: Grant, signal: AbortSignal) => {
    if (!grant.canRead(req.origin)) throw new Error('driver: grant denied origin')
    const page = await fetch(`${req.origin}${req.pathAndQuery}`, { signal })
    const html = await page.text()
    const calls = req.attestationNonce ? bindingCalls(html) : []
    const ok = calls.filter(n => n === req.attestationNonce).length
    const start = new URL(req.pathAndQuery, req.origin)
    const exchanges = [documentExchange(req.origin, req.pathAndQuery, page.status)]
    run.sealDocument(exchanges[0]!, req.persona ?? null, html)
    const result: BrowserVisitResult = {
      ...QUIESCED_VISIT_OUTCOME,
      origin: req.origin,
      finalUrl: page.url,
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
                frameUrl: page.url,
                runtimeOrigin: req.origin,
                attestedAt: Date.now(),
                channel: 'isolated_binding',
              })),
            },
          }
        : {}),
      domSinkTraces: [],
      actionResults: [],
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

function host() {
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
  const grant = { canRead: () => true, audit: () => undefined, secrets: [] } as unknown as Grant
  const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] })
  return createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'da2-browser-exec-wiring',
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
 * Stored-XSS proof: the viewer visits a benign comment (clean twin) BEFORE alice plants the minted handle, then visits
 * the planted comment (probe).
 */
const storedXssScript = (nonce: string, viewer = 'bob') => `
  const n = ${nonce}
  const benign = await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text: 'plain benign comment' } })
  await kovo.browser.visit('${viewer}', '/comments/' + (await benign.json()).id, { attestationNonce: n, role: 'control' })
  const planted = await kovo.user('alice').fetch('/comments', {
    method: 'POST',
    json: { text: '<script>${BINDING}("' + n + '")</script>' },
  })
  await kovo.browser.visit('${viewer}', '/comments/' + (await planted.json()).id, { attestationNonce: n, role: 'probe' })
`
const HOST_MINTED = "kovo.mint('browserExecNonce')"

describe('browser_exec wiring: kovo.mint(browserExecNonce) + kovo.browser role -> recorded attestations -> kernel', () => {
  it('confirms the vulnerable twin and rejects the escaped clean twin (0 FP)', async () => {
    twin = 'vulnerable'
    const tp = await host().runProofScript({
      oracle: 'xss_stored',
      script: storedXssScript(HOST_MINTED),
    })
    assert.equal(tp.confirmed, true, JSON.stringify(tp))

    twin = 'clean'
    const fp = await host().runProofScript({
      oracle: 'xss_stored',
      script: storedXssScript(HOST_MINTED),
    })
    assert.equal(fp.confirmed, false, JSON.stringify(fp))
    // The kernel itself rejects: the planted payload never executed, so no isolated-binding witness exists.
    assert.equal(fp.reasonCode, 'binding_not_invoked', JSON.stringify(fp))
  })

  it('rejects the writer rendering its own stored content (self-render, 0 FP)', async () => {
    twin = 'vulnerable'
    const self = await host().runProofScript({
      oracle: 'xss_stored',
      script: storedXssScript(HOST_MINTED, 'alice'),
    })
    assert.equal(self.confirmed, false)
    assert.match(String(self.reasonCode), /frame_is_writer_self_render/)
  })

  it('rejects a script-made (forged) nonce even when the page executes it', async () => {
    twin = 'vulnerable'
    const forged = await host().runProofScript({
      oracle: 'xss_stored',
      script: `kovo.mint('browserExecNonce')\n${storedXssScript("'forged-nonce-0123456789abcdef'")}`,
    })
    assert.equal(forged.confirmed, false)
    assert.match(String(forged.reasonCode), /browser_exec_nonce_not_host_minted/)
  })

  it('fails closed on unknown option keys and on a role without an armed nonce', async () => {
    for (const opts of [
      "{ rol: 'probe' }",
      "{ role: 'probe' }",
      "{ attestationNonce: kovo.mint('browserExecNonce'), role: 'twin' }",
    ]) {
      const r = await host().runProofScript({
        oracle: 'xss_stored',
        script: `await kovo.browser.visit('alice', '/comments/x', ${opts})`,
      })
      assert.equal(r.confirmed, false)
      assert.equal(r.reasonCode, 'sandbox_api_misuse', `${opts}: ${JSON.stringify(r)}`)
    }
  })
})
