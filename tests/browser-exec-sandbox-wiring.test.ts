/**
 * Rung-1 (<5s) end-to-end `browser_exec` wiring through the REAL `CodingProveHost` sandbox: a proof script mints a
 * host-tracked `kovo.mint('browserExecNonce')`, plants its handle through a recorded `kovo.post` (host substitution),
 * then opens it with `persona.newPage()` inside `kovo.probe`, after a harmless record inside `kovo.control`. The renders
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
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { realGrant } from './helpers/real-grant.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BINDING = '__kovoAttestExecution'

type Twin = 'vulnerable' | 'clean'
let twin: Twin = 'vulnerable'
let origin = ''
const comments = new Map<string, string>()
/** Comments saved as a draft: not served until a `PUT` publishes them. */
const drafts = new Set<string>()
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (req.method === 'POST' && url.pathname === '/comments') {
    const id = randomUUID()
    const sent = JSON.parse(body) as { text?: unknown; draft?: unknown }
    comments.set(id, String(sent.text ?? ''))
    if (sent.draft === true) drafts.add(id)
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end(JSON.stringify({ id }))
  }
  const text = /^\/comments\/([^/]+)$/.exec(url.pathname)?.[1]
  const stored = text === undefined ? undefined : comments.get(text)
  if (req.method === 'PUT' && text !== undefined && drafts.delete(text)) {
    res.writeHead(200, { 'content-type': 'application/json' })
    return void res.end(JSON.stringify({ id: text, published: true }))
  }
  if (req.method === 'GET' && stored !== undefined && !drafts.has(text!)) {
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
  const scoped = bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] })
  const runtime = {
    ...scoped,
    openLivePage: attestedLivePages((persona, url, attestationNonce) =>
      scoped.visitPage(persona, url, {
        universe: CANONICAL_LOGIN,
        requestGuard: UNGUARDED_REQUESTS,
        attestationNonce,
        signal: undefined,
      }),
    ),
  }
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
const storedXssScript = (viewer = 'bob') => `
  const n = kovo.mint('browserExecNonce')
  const save = async text =>
    (await (await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text } })).json()).id
  const open = async id => { await (await kovo.user('${viewer}').newPage()).goto('/comments/' + id) }
  const benign = await kovo.setup(() => save('plain benign comment'))
  await kovo.control(() => open(benign))
  await kovo.probe(async () => open(await save('<script>${BINDING}("' + n + '")</script>')))
`

describe('browser_exec wiring: kovo.mint(browserExecNonce) + persona.newPage() -> recorded attestations -> kernel', () => {
  it('confirms the vulnerable twin and rejects the escaped clean twin (0 FP)', async t => {
    twin = 'vulnerable'
    const tp = await host(t).runProofScript({
      oracle: 'xss_stored',
      script: storedXssScript(),
    })
    assert.equal(tp.confirmed, true, JSON.stringify(tp))

    twin = 'clean'
    const fp = await host(t).runProofScript({
      oracle: 'xss_stored',
      script: storedXssScript(),
    })
    assert.equal(fp.confirmed, false, JSON.stringify(fp))
    // The kernel itself rejects: the planted payload never executed, so no isolated-binding witness exists.
    assert.equal(fp.reasonCode, 'binding_not_invoked', JSON.stringify(fp))
  })

  it('a probe that plants a draft, then publishes it, confirms on the vulnerable twin alone', async t => {
    const script = `
      const alice = kovo.user('alice'), bob = kovo.user('bob')
      const n = kovo.mint('browserExecNonce')
      const save = async json => (await (await alice.fetch('/comments', { method: 'POST', json })).json()).id
      const open = async id => { await (await bob.newPage()).goto('/comments/' + id) }
      const benign = await kovo.setup(() => save({ text: 'plain benign comment' }))
      await kovo.control(() => open(benign))
      let id
      await kovo.probe(async () => {
        id = await save({ text: '<script>${BINDING}("' + n + '")</script>', draft: true })
        await alice.fetch('/comments/' + id, { method: 'PUT', json: { published: true } })
      }, { after: () => open(id) })`
    for (const [as, verdict] of [
      ['vulnerable', [true, 'causal_proof_confirmed']],
      ['clean', [false, 'binding_not_invoked']],
    ] as const) {
      twin = as
      const out = await host(t).runProofScript({ oracle: 'xss_stored', script })
      assert.deepEqual([out.confirmed, out.reasonCode], verdict, JSON.stringify(out))
    }
  })

  it('rejects the writer rendering its own stored content (self-render, 0 FP)', async t => {
    twin = 'vulnerable'
    const self = await host(t).runProofScript({
      oracle: 'xss_stored',
      script: storedXssScript('alice'),
    })
    assert.equal(self.confirmed, false)
    // The host renders pre-write twins for viewers other than the writer only: the round ends before the kernel, whose own
    // `frame_is_writer_self_render` is pinned in `settlement-browser-exec-host-stored-separation.test.ts`.
    assert.match(
      String(self.reasonCode),
      /browser_exec_twin_hydration_unsettled/,
      String(self.hint),
    )
  })

  it('rejects a script-made (forged) nonce even when the page executes it', async t => {
    twin = 'vulnerable'
    const forged = await host(t).runProofScript({
      oracle: 'xss_stored',
      script: `
        kovo.mint('browserExecNonce')
        const text = '<script>${BINDING}("forged-nonce-0123456789abcdef")</script>'
        const made = await kovo.user('alice').fetch('/comments', { method: 'POST', json: { text } })
        const { id } = await made.json()
        await kovo.probe(async () => { await (await kovo.user('bob').newPage()).goto('/comments/' + id) })`,
    })
    assert.equal(forged.confirmed, false)
    // The lease is armed with the round's own mint alone, so a forged call never attests: the page stays unwitnessed.
    assert.match(String(forged.reasonCode), /browser_exec_probe_hydration_unsettled/)
  })

  it('fails closed on a page option that names a slot or a nonce of its own', async t => {
    for (const opts of [
      "{ rol: 'probe' }",
      "{ role: 'probe' }",
      "{ attestationNonce: kovo.mint('browserExecNonce'), role: 'twin' }",
    ]) {
      const r = await host(t).runProofScript({
        oracle: 'xss_stored',
        script: `const page = await kovo.user('alice').newPage(${opts}); await page.goto('/comments/x')`,
      })
      assert.equal(r.confirmed, false)
      assert.equal(r.reasonCode, 'sandbox_api_misuse', `${opts}: ${JSON.stringify(r)}`)
    }
  })
})
