/**
 * Top-level `documentLoad` custody end to end over REAL Chromium: `bindLiveSeamBrowser` -> `bindScopedBrowserGrant` ->
 * `ScopedBrowser.visitPage` -> isolated visit -> WireTap -> real `RequestBroker` -> 127.0.0.1 app. No navigation
 * binding is stubbed: the WireTap reads Chromium's own navigation facts.
 *
 * Regression: the visit result is copied by egress sanitization (`sanitizeBrowserResult` rebuilds every object), so a
 * walk over the visit result's `exchanges` could never see the navigation facts the WireTap bound to exchange identity:
 * every genuine `page.goto` document load projected `documentLoad: undefined`, and every browser_exec clean twin failed
 * `xss_clean_twin_document_unattested`. The visit now walks its live exchanges before sanitization.
 *
 * Positive: a top-level GET 200 document yields a 2xx `documentLoad` the browser_exec kernel accepts as the clean twin's
 * document. Negative (0 FP): a 403 document stays a 403 (kernel rejects); a page fetch plus an iframe load of the
 * requested URL that both answer 200 are never attested as the top-level document. A 302 follow-up is brokered like the
 * first hop, so the load is attested at the page it landed on, and never credited to another page.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { documentLoadOf } from '../src/server/boundary/browser/browser-session-hydration.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { RuntimeBrowserDocumentLoad } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../src/server/core/url/path-shape.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { judgeLegacyBrowserPin } from './helpers/browser-exec-legacy-pin.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const NONCE = 'docLoadSinkN0nce_7fQ2xLm9Rk4Tz8VbW3'
const html = (body: string): string => `<!doctype html><html><body>${body}</body></html>`

/** Loopback app: every route the pins below drive. `/spoof` answers its first document 404, every later hit 200. */
function appHandler(state: { spoofHits: number }) {
  return (req: IncomingMessage, res: ServerResponse): unknown => {
    req.resume()
    const path = req.url ?? '/'
    const send = (status: number, type: string, body: string, extra: Record<string, string> = {}) =>
      res
        .writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...extra })
        .end(body)
    if (path === '/print/3') return send(200, 'text/html', html('<p>print view</p>'))
    if (path === '/go') return res.writeHead(302, { location: '/print/3' }).end()
    if (path === '/denied') return send(403, 'text/html', html('<p>forbidden</p>'))
    if (path === '/spoof') {
      state.spoofHits += 1
      if (state.spoofHits > 1) return send(200, 'text/html', html('<p>stand-in</p>'))
      // The top-level document is a 404; its own fetch AND an iframe load of the same URL then both answer 200.
      return send(
        404,
        'text/html',
        html(
          '<iframe src="/spoof?"></iframe><script>' +
            "fetch('/spoof').then(r => r.text()).then(() => { document.body.dataset.fetched = '1' })" +
            '</script>',
        ),
      )
    }
    return send(404, 'text/plain', 'nope')
  }
}

/** The kernel's clean-twin gate fed with a real visit's `documentLoad` beside a confirming probe on the same page. */
function twinVerdict(
  origin: string,
  pageUrl: string,
  load: RuntimeBrowserDocumentLoad | undefined,
) {
  const pathTemplate = normalizePathTemplate(new URL(pageUrl).pathname)
  const nav = {
    browserContextId: 'bctx',
    persona: 'viewer',
    origin,
    pathTemplate,
    bindingInstalled: true,
  }
  const input = {
    vulnClass: 'xss_reflected',
    runId: 'run_doc_load',
    targetOrigin: origin,
    sinkNonce: { runId: 'run_doc_load', nonce: NONCE },
    probe: {
      ...nav,
      navigationId: 'nav_probe',
      startedAtMs: 1_000,
      endedAtMs: 2_000,
      bindingInvoked: true,
      carriesNonce: true,
      witnesses: [
        {
          nonce: NONCE,
          origin,
          context: 'isolated_binding',
          bindingInvoked: true,
          navigationId: 'nav_probe',
          observedAtMs: 1_500,
        },
      ],
      executingContexts: { tuples: [{ frameUrl: pageUrl, runtimeOrigin: origin }], omitted: 0 },
    },
    cleanTwin: {
      ...nav,
      navigationId: 'nav_twin',
      startedAtMs: 3_000,
      endedAtMs: 4_000,
      bindingInvoked: false,
      carriesNonce: false,
      witnesses: [],
      documentLoad: load ? { finalUrl: load.finalUrl, status: load.status } : null,
    },
  }
  // P2-2B-3: judged by the causal microkernel through the corpus pin translator (the host producer's sealed request).
  return judgeLegacyBrowserPin(input)
}

describe('ScopedBrowser documentLoad custody (real Chromium, loopback app)', () => {
  const state = { spoofHits: 0 }
  const server = createServer(appHandler(state))
  const recorded: BrokerExchangeResult[] = []
  const sealedIds = new Map<BrokerExchangeResult, string>()
  let nextId = 0
  /** The run recorder's sealed id of the one recorded exchange matching `(method, pathAndQuery, status)`. */
  const sealedIdOf = (method: string, pathAndQuery: string, status: number): string => {
    const hits = recorded.filter(
      e => e.method === method && e.pathAndQuery === pathAndQuery && e.status === status,
    )
    assert.equal(hits.length, 1, `${method} ${pathAndQuery} ${status}`)
    const id = sealedIds.get(hits[0]!)
    assert.ok(id)
    return id
  }
  let origin = ''
  let scoped: ScopedBrowser | null = null
  let runtime: ScopedBrowserRuntime | null = null
  let gap: string | null = null

  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
      return
    }
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    const grant = makeLabGrant(origin, { tier: 2 }) as unknown as Grant
    // The production composition: the run's recorder sees every raw (identity-live) brokered exchange.
    runtime = bindLiveSeamBrowser(scoped, grant, [origin], ex => {
      recorded.push(ex)
      // Run-unique like the production recorder: never reused across visits.
      const id = `ex_${++nextId}`
      sealedIds.set(ex, id)
      return id
    })
  })
  after(async () => {
    await scoped?.close()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const visit = async (path: string) => {
    if (!runtime) throw new Error('runtime unbound')
    recorded.length = 0
    return runtime.visitPage('anonymous', `${origin}${path}`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      timeoutMs: 15_000,
      signal: undefined,
    })
  }

  test('a genuine top-level GET 200 document attests a 2xx documentLoad the kernel accepts', async t => {
    if (gap) return t.skip(gap)
    const page = `${origin}/print/3`
    const r = await visit('/print/3')
    assert.deepEqual(r.documentLoad, {
      url: page,
      finalUrl: page,
      status: 200,
      // The hop cites the sealed WireTap exchange the run recorder minted for the served document.
      hops: [{ url: page, status: 200, exchangeId: sealedIdOf('GET', '/print/3', 200) }],
    })
    const v = twinVerdict(origin, page, r.documentLoad)
    assert.deepEqual(v, { confirmed: true })
  })

  test('a 302 follow-up is brokered: the load is attested at the page it landed on', async t => {
    if (gap) return t.skip(gap)
    const landed = `${origin}/print/3`
    const r = await visit('/go')
    assert.equal(r.finalUrl, landed, 'Chromium rendered the redirect target')
    assert.deepEqual(
      recorded.map(e => [e.method, e.pathAndQuery, e.status]),
      [
        ['GET', '/go', 302],
        ['GET', '/print/3', 200],
      ],
    )
    assert.deepEqual(r.documentLoad, {
      url: `${origin}/go`,
      finalUrl: landed,
      status: 200,
      hops: [
        { url: `${origin}/go`, status: 302, exchangeId: sealedIdOf('GET', '/go', 302) },
        { url: landed, status: 200, exchangeId: sealedIdOf('GET', '/print/3', 200) },
      ],
    })
    assert.deepEqual(twinVerdict(origin, landed, r.documentLoad), { confirmed: true })
    // 0 FP: the load is no evidence about any page but the one it landed on.
    assert.deepEqual(twinVerdict(origin, `${origin}/print/4/other`, r.documentLoad), {
      confirmed: false,
      reasonCode: 'unarmed:twin_navigation_off_document',
    })
  })

  test('a 403 top-level document never attests a 2xx load: the clean twin is rejected (0 FP)', async t => {
    if (gap) return t.skip(gap)
    const r = await visit('/denied')
    assert.equal(r.documentLoad?.status, 403)
    const v = twinVerdict(origin, `${origin}/denied`, r.documentLoad)
    assert.deepEqual(v, { confirmed: false, reasonCode: 'clean_twin_unserved' })
  })

  test('a 200 page fetch and iframe load of the requested URL never stand in for its 404 document (0 FP)', async t => {
    if (gap) return t.skip(gap)
    state.spoofHits = 0
    const url = new URL(`${origin}/spoof`)
    const r = await visit('/spoof')
    assert.equal(r.documentLoad?.status, 404)
    assert.deepEqual(r.documentLoad?.hops, [
      { url: url.href, status: 404, exchangeId: sealedIdOf('GET', '/spoof', 404) },
    ])
    // The cited id is the document's own: never a same-URL 200 stand-in's.
    const standInIds = recorded.filter(e => e.status === 200).map(e => sealedIds.get(e))
    assert.ok(!standInIds.includes(r.documentLoad?.hops[0]?.exchangeId))
    assert.equal(twinVerdict(origin, url.href, r.documentLoad).reasonCode, 'clean_twin_unserved')
    // Chromium really issued the stand-ins: 200 exchanges to the very same URL reached the broker.
    const sameUrl = recorded.filter(e => e.origin === url.origin && e.pathAndQuery === '/spoof')
    assert.equal(
      sameUrl.filter(e => e.status === 200).length >= 1,
      true,
      JSON.stringify(sameUrl.map(e => e.status)),
    )
    // Without the top-level document, neither the fetch nor the iframe hop is an attested navigation.
    const standIns = recorded.filter(e => e.status !== 404)
    assert.equal(
      documentLoadOf(standIns, { method: 'GET', url }, s => s),
      undefined,
    )
  })
})
