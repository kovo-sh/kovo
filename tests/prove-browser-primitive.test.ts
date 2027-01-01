/**
 * C41 W0-D: browser pages and visits end to end over the real grant binder + bounded lease pool + `BrowserPort`
 * against a real `127.0.0.1` loopback target. The browser handle is a deterministic lightweight driver (real HTTP to
 * the loopback server, structural same-origin hydration) so the test needs no Chromium and stays well under 5s.
 *
 * Defensive QA verification only: benign loopback GETs against a host-owned fixture; the "secret" is a fixture canary.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'

import { createBrowserPort, type BrowserHandle } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
  BrowserXhrRecord,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { mergeRunSecretsWithCustody } from '../src/server/boundary/custody/principal.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SESSION_CANARY = `sess_${randomBytes(12).toString('hex')}`

let server: Server
let origin = ''
let slowStarted = 0
let slowAborted = 0

before(async () => {
  server = createServer((req, res) => {
    const cookie = req.headers.cookie ?? ''
    if (req.url === '/app') {
      res.writeHead(200, {
        'content-type': 'text/html',
        'set-cookie': `sid=${SESSION_CANARY}; HttpOnly`,
      })
      res.end(
        '<html><head><title>Loading</title></head><body><div id="root" data-hydrate="/api/profile"></div></body></html>',
      )
      return
    }
    if (req.url === '/api/profile') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ title: 'Dashboard', echo: cookie }))
      return
    }
    if (req.url === '/slow') {
      slowStarted += 1
      res.on('close', () => {
        slowAborted += 1
      })
      return
    }
    res.writeHead(404).end()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

interface DriverStats {
  inFlight: number
  maxInFlight: number
  closes: number
  signals: AbortSignal[]
}

/** Deterministic browser driver: real loopback HTTP, structural `data-hydrate` XHR, grant-gated like `ScopedBrowser`. */
function driver(stats: DriverStats): BrowserHandle {
  const visitPage = async (
    req: BrowserVisitRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrowserVisitResult> => {
    if (!grant.canRead(req.origin)) throw new Error('driver: grant denied origin')
    stats.signals.push(signal)
    stats.inFlight += 1
    stats.maxInFlight = Math.max(stats.maxInFlight, stats.inFlight)
    try {
      const headers = { cookie: `sid=${SESSION_CANARY}` }
      const page = await fetch(`${req.origin}${req.pathAndQuery}`, { signal, headers })
      const html = await page.text()
      let title = /<title>([^<]*)<\/title>/.exec(html)?.[1] ?? ''
      let dom = 'Loading'
      const xhrRequests: BrowserXhrRecord[] = []
      const hydrate = /data-hydrate="([^"]+)"/.exec(html)?.[1]
      if (hydrate && grant.canRead(new URL(hydrate, req.origin).origin)) {
        const url = new URL(hydrate, req.origin).href
        const xhr = await fetch(url, { signal, headers })
        const body = await xhr.text()
        title = (JSON.parse(body) as { title: string }).title
        dom = `<h1>${title}</h1>`
        const mediaType = 'application/json'
        xhrRequests.push({
          method: 'GET',
          url,
          origin: req.origin,
          resourceType: 'fetch',
          status: xhr.status,
          mediaType,
          bodyPreview: body,
        })
        xhrRequests.push({
          method: 'GET',
          url: 'http://127.0.0.1:1/t',
          origin: 'http://127.0.0.1:1',
          resourceType: 'fetch',
          status: null,
        })
      }
      return {
        ...QUIESCED_VISIT_OUTCOME,
        origin: req.origin,
        finalUrl: page.url,
        title,
        status: page.status,
        domSnippet: dom,
        links: [],
        forms: [],
        xhrRequests,
        blockedOrigins: [],
        consoleMessages: [{ type: 'warning', text: `session ${SESSION_CANARY}` }],
        postMessageListeners: {
          count: 0,
          hasOnMessage: false,
          handlers: [],
          observedEvents: 0,
          canaryHandledWithoutOriginCheck: false,
        },
        cookieNames: ['sid'],
        localStorageKeys: [],
        sessionStorageKeys: [],
        canaryCheck: { token: null, triggered: false, detail: null },
        ...(req.attestationNonce
          ? {
              attestation: {
                nonce: req.attestationNonce,
                bindingName: 'b',
                verified: true,
                callbackCount: 1,
                rejectedAttempts: 0,
                armedNonceRefused: 0,
                shortAlias: { status: 'unattached' },
                binding: { kind: 'attached' },
                priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
                attestedSinks: [],
                sinkTagsOmitted: 0,
                frameOrigin: req.origin,
                attestedAt: 1,
              },
            }
          : {}),
        domSinkTraces: [],
        actionResults: (req.actions ?? []).map(a => ({ type: a.type, ok: true })),
        exchangeIds: [],
        exchanges: [],
        documentLoad: null,
        durationMs: 1,
      }
    } finally {
      stats.inFlight -= 1
    }
  }
  return { visitPage } as BrowserHandle
}

function harness(t: TestContext, maxConcurrent = 2, signal?: AbortSignal) {
  const stats: DriverStats = { inFlight: 0, maxInFlight: 0, closes: 0, signals: [] }
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: driver(stats),
      close: async () => {
        stats.closes += 1
      },
    }),
  })
  const { grant, secrets } = realGrant(t, { origins: [origin] })
  // The run learned this session while it went on.
  mergeRunSecretsWithCustody(secrets, [{ value: SESSION_CANARY, placeholder: '[redacted:sid]' }])
  const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin], maxConcurrent })
  const counters = new Map<string, number>()
  const visit = (path: string, opts: { readonly attest?: boolean } = {}) =>
    runtime.visitPage('alice', `${origin}${path}`, {
      ...opts,
      requestGuard: UNGUARDED_REQUESTS,
      signal,
    })
  const host = codingHost(counters, withRenderedLivePages(runtime))
  return { visit, runtime, stats, counters, host }
}

/** The real prove host over `browserPort` (absent: no browser bound to the run). */
function codingHost(counters: Map<string, number>, browserPort?: ProveBrowserPort) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'sl2-browser-wiring',
    targetOrigin: origin,
    personas: [
      { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
    ],
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    ...(browserPort
      ? {
          browserPort: {
            kind: 'bound',
            forRound: () => browserPort,
            crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
            crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
          } as const,
        }
      : {}),
  })
}

describe('browser pages and visits over the ScopedBrowser grant binder', () => {
  test('rendered visit sees hydrated DOM a raw GET cannot; telemetry + wire capture; zero credential leakage', async t => {
    const raw = await (await fetch(`${origin}/app`)).text()
    assert.match(raw, /<title>Loading<\/title>/)
    const { visit, stats, counters, host } = harness(t)
    const result = await visit('/app', { attest: true })
    assert.equal(result.title, 'Dashboard')
    assert.match(result.domText, /Dashboard/)
    assert.equal(result.c8Attested, true)
    assert.equal(result.exchanges.length, 1, 'cross-origin XHR records are dropped')
    assert.equal(result.exchangesOmitted, 1, 'and counted, never silently')
    assert.equal(stats.closes, 1, 'lease torn down after the visit')

    const page = await host.runExploreScript({
      script: `const page = await kovo.user('alice').newPage()
        const res = await page.goto('/app')
        return { title: await page.title(), dom: await page.content(), headers: res.headers() }`,
    })
    assert.equal(page.ok, true, JSON.stringify(page.error))
    assert.match(JSON.stringify(page.returnValue), /<h1>Dashboard<\/h1>/)
    assert.ok((counters.get('coding_prove.live_page.opened') ?? 0) > 0)
    const serialized = JSON.stringify({ result, page })
    assert.ok(!serialized.includes(SESSION_CANARY), 'session canary must never reach the script')
    assert.ok(!/set-cookie|"cookie"|authorization/i.test(serialized), 'no header material')
    assert.equal(stats.closes, 2, 'lease torn down after the page load')
  })

  test('session maps interactive steps; a script locator is validated fail-closed', async t => {
    const { runtime, host, stats } = harness(t)
    const result = await runtime.runSession(
      'alice',
      `${origin}/app`,
      [
        { kind: 'fill', selector: '#q', value: 'benign' },
        { kind: 'click', selector: '#go' },
        { kind: 'waitForSelector', selector: '#done', timeoutMs: 500 },
      ],
      { requestGuard: UNGUARDED_REQUESTS, signal: undefined },
    )
    assert.deepEqual(
      result.steps.map(s => s.kind),
      ['fill', 'click', 'waitForSelector'],
    )
    const loads = stats.signals.length
    for (const act of ['page.locator(42).click()', "page.locator('#q').fill({ value: 'x' })"]) {
      const out = await host.runExploreScript({
        script: `const page = await kovo.user('alice').newPage(); await ${act}`,
      })
      assert.equal(out.ok, false, `${act}: ${JSON.stringify(out)}`)
      assert.equal(
        out.error?.reasonCode,
        'sandbox_api_misuse',
        `${act}: ${JSON.stringify(out.error)}`,
      )
    }
    assert.equal(stats.signals.length, loads, 'a refused action never reaches the browser')
  })

  test('origin and persona denial fail closed before anything loads', async t => {
    const { runtime, stats, counters, host } = harness(t)
    const refusal = async (persona: string, url: string) => {
      const out = await host.runExploreScript({
        script: `const id = ${persona}; await (await kovo.user(id).newPage()).goto(${JSON.stringify(url)})`,
      })
      assert.equal(out.ok, false, JSON.stringify(out))
      return out.error?.reasonCode
    }
    assert.equal(await refusal("'alice'", 'http://127.0.0.1:1/app'), 'browser_origin_denied')
    assert.equal(
      await refusal("'alice'", `http://u:p@${origin.slice(7)}/app`),
      'browser_origin_denied',
    )
    const opened = counters.get('coding_prove.live_page.opened')
    assert.equal(await refusal("['mal', 'lory'].join('')", '/app'), 'sandbox_api_misuse')
    assert.equal(counters.get('coding_prove.live_page.opened'), opened, 'no page opened for it')
    await assert.rejects(
      runtime.visitPage('alice', 'http://127.0.0.1:1/app', {
        requestGuard: UNGUARDED_REQUESTS,
        signal: undefined,
      }),
      /off-scope origin/,
    )
    assert.equal(stats.signals.length, 0)
    assert.equal(stats.closes, 0)
    assert.equal(counters.get('coding_prove.browser.origin_denied'), 2)
  })

  test('AbortSignal cancellation tears the lease down and frees the pool slot', async t => {
    const round = new AbortController()
    const { visit, stats } = harness(t, 1, round.signal)
    const pending = visit('/slow')
    const queued = visit('/app')
    while (slowStarted === 0) await new Promise(r => setImmediate(r))
    round.abort(new Error('round cancelled'))
    await assert.rejects(pending)
    await assert.rejects(queued, /round cancelled/, 'queued waiter leaves the FIFO on abort')
    assert.equal(stats.signals[0]?.aborted, true)
    assert.equal(stats.closes, 1)
    while (slowAborted === 0) await new Promise(r => setImmediate(r))
    const fresh = harness(t, 1)
    assert.equal((await fresh.visit('/app')).title, 'Dashboard')
  })

  test('timeout tears down; hardware-bounded FIFO pool never exceeds its width', async t => {
    const { visit, runtime, stats } = harness(t, 1)
    await assert.rejects(
      runtime.visitPage('alice', `${origin}/slow`, {
        requestGuard: UNGUARDED_REQUESTS,
        timeoutMs: 100,
        signal: undefined,
      }),
    )
    assert.equal(stats.closes, 1)
    const results = await Promise.all([1, 2, 3].map(() => visit('/app')))
    assert.ok(results.every(r => r.title === 'Dashboard'))
    assert.equal(stats.maxInFlight, 1)
    assert.equal(stats.closes, 4)
  })

  test('user.newPage() is wired onto the real CodingProveHost sandbox (explore + --prove), fail-closed without a port', async t => {
    const counters = new Map<string, number>()
    const { runtime } = harness(t)
    const host = (browserPort?: ProveBrowserPort) => codingHost(counters, browserPort)
    const wired = host(withRenderedLivePages(runtime))
    const explore = await wired.runExploreScript({
      script: `const page = await kovo.user('alice').newPage()
        const res = await page.goto('/app')
        return { title: await page.title(), status: res.status(), realm: res instanceof Object }`,
    })
    assert.equal(explore.ok, true, JSON.stringify(explore.error))
    assert.deepEqual(explore.returnValue, { title: 'Dashboard', status: 200, realm: true })
    assert.equal(counters.get('coding_prove.live_page.opened'), 1)
    assert.ok(!JSON.stringify(explore).includes(SESSION_CANARY))

    const denied = await wired.runExploreScript({
      script:
        "const id = ['mal', 'lory'].join(''); await (await kovo.user(id).newPage()).goto('/app')",
    })
    assert.equal(denied.ok, false, JSON.stringify(denied))
    assert.equal(denied.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(denied.error))
    assert.equal(counters.get('coding_prove.live_page.opened'), 1, 'no page opened for it')

    const unbound = host()
    const off = await unbound.runExploreScript({
      script: "await (await kovo.user('alice').newPage()).goto('/app')",
    })
    assert.equal(off.ok, false)
    assert.equal(off.error?.reasonCode, 'browser_unavailable')
    assert.equal(counters.get('coding_prove.browser.unavailable'), 1)

    const prove = await unbound.runProofScript({
      oracle: 'tenancy_canary',
      script:
        "const page = await kovo.user('alice').newPage(); await page.goto('/app'); await page.locator('#go').click()",
    })
    assert.equal(prove.confirmed, false)
    assert.equal(prove.reasonCode, 'browser_unavailable')
    assert.equal(prove.errorClass, 'script_error')
    assert.match(prove.hint ?? '', /^browser_unavailable:/)
  })
})
