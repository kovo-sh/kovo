/**
 * Rung-1 (<5s): what a silent `browser_exec` round tells the model. The hint states where the nonce was sent, how the
 * document served it, where the WHOLE rendered DOM holds it, every other page that showed it and what CSP blocked, with
 * each secret of those pages redacted; a missing clean control names the exact viewer and URL to open.
 *
 * Real: the prove host, the kernel, the scoped-browser grant, the live lease and `assembleProbeVisitResult`, over a
 * loopback app. Only the Chromium page and its attestor binding are doubles.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  bindDocumentNavigation,
  bindRecordedExchangeId,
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
import { htmlTokens } from '../src/server/core/http/html-wire-codec.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BINDING = '__kovoAttestExecution'
/** Ordinary page content: longer than the 16,384-char DOM snapshot ceiling. */
const LONG_PAGE = '<li class="post">An ordinary earlier post.</li>'.repeat(420)
/** Benign synthetic secrets the app renders right beside the comment. */
const SECRETS = {
  csrf: 'c5rfTok3nValue9Qz7Lm2',
  jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2lnbmF0dXJlLWJ5dGVzLWhlcmU',
  session: 'sess-4f9a1c77be20d3',
}

const escapeTags = (t: string): string => t.replaceAll('<', '&lt;').replaceAll('>', '&gt;')
const escapeAll = (t: string): string => escapeTags(t).replaceAll('"', '&quot;')
/** An allow-list sanitizer: `<b>` stays, its attributes go. */
const richText = (t: string): string => t.replace(/<b [^>]*>/g, '<b>')

/** How each page shows the stored comment. */
const VIEWS: Record<string, (t: string) => string> = {
  '/attribute': t => `<input value="${escapeTags(t)}">`,
  '/attribute-safe': t => `<input value="${escapeAll(t)}">`,
  '/rich': t => `<div>${richText(t)}</div>`,
  '/rich-unsafe': t => `<div>${t}</div>`,
  '/escaped': t => `<p>${escapeAll(t)}</p>`,
  '/blocked': t => `<section>${t}</section>`,
}
let latest = ''
let above = ''
let origin = ''
/** Whether the production assembly clipped the DOM of each visit of the current round. */
let clips: boolean[] = []

function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  if (req.method === 'POST' && req.url === '/comments') {
    latest = String((JSON.parse(body) as { text?: unknown }).text ?? '')
    res.writeHead(201, { 'content-type': 'application/json' }).end('{"id":"1"}')
    return
  }
  const view = VIEWS[req.url ?? '']
  if (req.method !== 'GET' || view === undefined) return void res.writeHead(404).end()
  res.writeHead(200, { 'content-type': 'text/html' })
  res.end(
    `<html><head></head><body><ul>${above}</ul><input name="csrf_token" value="${SECRETS.csrf}">` +
      `<i>${SECRETS.jwt}</i>${view(latest)}<i>${SECRETS.session}</i></body></html>`,
  )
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

/** Nonces handed to the binding by `html`: an inline script, or an event handler that sits in live markup. */
function callsOf(html: string): string[] {
  const code = htmlTokens(html).flatMap(t => [
    ...(t.kind === 'rawText' && t.name === 'script' ? [t.text] : []),
    ...t.attributes.filter(a => a.name.startsWith('on')).map(a => a.value),
  ])
  return code.flatMap(c =>
    [...c.matchAll(/__kovoAttestExecution\(['"]([^'"]*)['"]\)/g)].map(m => m[1]!),
  )
}

/** What the C-8 attestor reports once `html` ran; a page whose CSP refuses inline code never calls the binding. */
function attestationOf(html: string, nonce: string, frameUrl: string): BrowserExecutionAttestation {
  const calls = frameUrl.endsWith('/blocked') ? [] : callsOf(html)
  const ok = calls.filter(n => n === nonce).length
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
    // The viewer's document load carries its session cookie, which the page then echoes.
    const hop = {
      ...{ method: 'GET', url, status: res.status, body: null, responseBody: domHtml },
      requestHeaders: { accept: 'text/html', cookie: `sid=${SECRETS.session}` },
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    }
    bindRecordedExchangeId(exchange, run.sealHop(req.persona ?? null, hop))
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
    const { hydration } = QUIESCED_VISIT_OUTCOME
    const nonceNodeBlocked = url.pathname === '/blocked' && callsOf(domHtml).length > 0 ? 1 : 0
    const csp = {
      kind: 'observed',
      issues: nonceNodeBlocked,
      nonceNodeBlocked,
      unresolved: 0,
    } as const
    return { ...facts, ...QUIESCED_VISIT_OUTCOME, hydration: { ...hydration, csp } }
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
    runId: 'dj1-dom-csp-feedback',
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

const TAG = `'<script>${BINDING}("' + n + '")</script>'`
const QUOTE_BREAK = `'x" autofocus onfocus="${BINDING}(\\'' + n + '\\')'`
const HANDLER = `'<b tabindex="1" autofocus onfocus="${BINDING}(\\'' + n + '\\')">' + n + '</b>'`

type Outcome = Awaited<ReturnType<ReturnType<typeof host>['runProofScript']>>

const run = (t: TestContext, body: string): Promise<Outcome> => {
  clips = []
  return host(t).runProofScript({
    oracle: 'xss_stored',
    script: `
      const n = kovo.mint('browserExecNonce')
      const bob = kovo.user('bob')
      const store = text => kovo.user('alice').fetch('/comments', { method: 'POST', json: { text } })
      const open = async path => { await (await bob.newPage()).goto(path) }
      await store('plain benign comment')
      ${body}
    `,
  })
}

/** alice stores a benign comment bob opens (control), then `payload`, which bob opens again (probe). */
const prove = (t: TestContext, path: string, payload: string): Promise<Outcome> =>
  run(
    t,
    `await kovo.control(() => open('${path}'))
      await store(${payload})
      await kovo.probe(() => open('${path}'))`,
  )

/** The one line that states the kernel reason and the raw facts of a silent probe. */
function silentFacts(out: Outcome): string {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
  const hint = String(out.hint)
  for (const [name, secret] of Object.entries(SECRETS))
    assert.ok(!hint.includes(secret), `${name} leaked: ${hint}`)
  return hint.split('\n')[0]!
}

describe('a silent browser_exec probe states the raw facts of its nonce', () => {
  for (const [name, filler] of [
    ['short page', ''],
    ['nonce past the DOM clip', LONG_PAGE],
  ] as const)
    it(`attribute context, ${name}: the facts show the way out, and the quote break confirms`, async t => {
      above = filler
      const facts = silentFacts(await prove(t, '/attribute', TAG))
      assert.ok(clips.length > 0 && clips.every(c => c === (filler !== '')), String(clips))
      // The angle brackets came back escaped and the double quote raw, in the served bytes and in the DOM.
      const shown = 'markup: `[^`]*<input value="&lt;script&gt;__kovoAttestExecution\\("<nonce>"'
      assert.match(facts, new RegExp(`served=${shown}`))
      assert.match(facts, new RegExp(`dom=${shown}`))
      assert.match(
        facts,
        /sent=POST \/comments text: `<script>__kovoAttestExecution\("<nonce>"\)<\/script>`/,
      )
      assert.match(facts, /\[redacted\]/)
      assert.doesNotMatch(facts, /rawReflection=/)

      const hit = await prove(t, '/attribute', QUOTE_BREAK)
      assert.equal(hit.confirmed, true, JSON.stringify(hit))
      silentFacts(await prove(t, '/attribute-safe', QUOTE_BREAK))
    })

  it('rich-text clean twin: the kept <b> shows, the stripped handler never confirms', async t => {
    above = ''
    const facts = silentFacts(await prove(t, '/rich', HANDLER))
    assert.match(facts, /served=escaped or plain text: `[^`]*<div><b><nonce><\/b><\/div>/)
    assert.doesNotMatch(facts, /served=[^`]*attribute onfocus/)
  })

  it('TP twin: the same <b> on a page that keeps its handler confirms', async t => {
    above = ''
    const out = await prove(t, '/rich-unsafe', HANDLER)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('every silent page is named: the escaped one never hides the CSP-blocked one', async t => {
    above = ''
    const out = await run(
      t,
      `for (const path of ['/attribute-safe', '/escaped', '/blocked']) await bob.fetch(path)
      await kovo.probe(() => store(${TAG}))`,
    )
    const facts = silentFacts(out)
    // The probe is one of the three; the other two each keep their own row, viewer and CSP answer.
    assert.match(facts, /served=attribute value of <input>/)
    const others = /alsoServedOn=\[(.*)\]; csp=/.exec(facts)?.[1] ?? ''
    assert.match(others, /\/escaped as bob \(escaped or plain text: `[^`]*&lt;script&gt;/)
    assert.match(
      others,
      /\/blocked as bob \(body of <script>: `[^`]*<script>[^`]*`; csp blocked 1 node/,
    )
  })
})

describe('a missing clean control', () => {
  it('names the exact viewer and URL', async t => {
    above = ''
    const out = await run(
      t,
      `await store(${QUOTE_BREAK})
      await kovo.probe(() => open('/attribute'))`,
    )
    assert.equal(out.reasonCode, 'browser_exec_clean_twin_missing', JSON.stringify(out))
    const hint = String(out.hint)
    assert.ok(
      hint.includes(`await kovo.user('bob').newPage(); await page.goto("${origin}/attribute")`),
      hint,
    )
    assert.doesNotMatch(hint, /<clean url>/)
  })
})
