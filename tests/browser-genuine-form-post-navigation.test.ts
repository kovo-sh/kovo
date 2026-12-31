/**
 * Genuine Chromium `<form method="post">` navigation + WireTap top-level document navigation custody.
 *
 * Rung 1 (no Chromium): the WireTap binds Chromium's navigation fact (`isNavigationRequest()` + `resourceType ===
 * 'document'` + main frame) to each brokered exchange, and `documentLoadOf` walks ONLY those exchanges: a page XHR /
 * fetch POST or an iframe navigation to the declared URL never stands in for the top-level document, hop 0 carries the
 * declared method, a 307 / 308 keeps the method, and any other 3xx is followed as a GET.
 *
 * Rung 2 (real Chromium, loopback origins fulfilled by a real `RequestBroker` over a stub outer-edge wire transport): `runFormPostNavigateAction`
 * submits a real form from the declared-origin document. Chromium (not the WireTap) frames the request: its `Origin` is
 * the submitting document, its body is form-urlencoded, and its jar applies `SameSite` (a cross-site POST carries only
 * the `SameSite=None` cookie; a same-site POST carries all three). Chromium attaches `Sec-Fetch-*` below the
 * interception point, so the WireTap never sees nor forges them (the broker owns fetch metadata).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { after, before, describe, test } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { runFormPostNavigateAction } from '../src/server/boundary/browser/scoped-browser-nav-actions.ts'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type { PlaywrightPage } from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  HOP_LEASE_ONLY,
  installWireTap,
  interceptBrowserRequest,
} from '../src/server/boundary/browser/wire-tap.ts'
import { answeredExchangeOf } from '../src/server/boundary/browser/wire-tap-delivery.ts'
import type {
  WireTapContext,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import {
  bindRootDocumentPage,
  documentLoadOf,
  tappedNavigationOf,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../src/server/boundary/transport/request-admission.ts'
import type {
  BrokerExchangeResult,
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const PORT = 13_917
/** Two loopback hosts on one port are distinct sites: `localhost` → `127.0.0.1` is a cross-site form POST. */
const SITE_A = `http://localhost:${PORT}`
const SITE_B = `http://127.0.0.1:${PORT}`
const noScrub = (text: string) => text

interface BrokerCall {
  readonly method: string
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
}

/**
 * Real `RequestBroker` over a stub outer-edge wire transport: `calls` is what reached the wire (method, URL, headers,
 * body as the broker sent them). `/r307`, `/r308`, `/r302` redirect to `/next`; everything else is a 200 HTML page.
 */
function wireBroker(calls: BrokerCall[]): RequestBroker {
  const transport = async (
    url: URL,
    _addr: PublicAddress,
    _signal: AbortSignal,
    options?: { method?: string; headers?: Record<string, string>; body?: string | Buffer },
  ): Promise<RawHttpResponse> => {
    calls.push({
      method: options?.method ?? 'GET',
      url: url.href,
      headers: { ...options?.headers },
      body: options?.body?.toString() ?? null,
    })
    const redirect = /^\/r(30[278])$/.exec(url.pathname)?.[1]
    const body = '<html><body>ok</body></html>'
    return {
      status: redirect ? Number(redirect) : 200,
      headers: { 'content-type': 'text/html', ...(redirect ? { location: '/next' } : {}) },
      body,
      bodyBytes: Buffer.byteLength(body),
    }
  }
  return new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transport,
  })
}

function siteFor(
  pageOrigin: string,
  calls: BrokerCall[],
  exchanges: BrokerExchangeResult[],
): WireTapSite {
  const allowed = new Set([SITE_A, SITE_B])
  // Operator-approved Tier-3 grant: the form POSTs are the approved state changes under test.
  const grant: Grant = {
    tier: 3,
    maxRpsPerOrigin: 1000,
    canRead: (o: string) => allowed.has(o),
    isStateChangeApproved: () => STATE_CHANGE_APPROVED,
    audit: () => undefined,
  }
  return {
    broker: wireBroker(calls),
    grant,
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin,
    persona: undefined,
    brokerScope: { runId: `run-${randomUUID()}` },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(20_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    onRecord: (_rec, ev) => {
      const exchange = answeredExchangeOf(ev)
      if (exchange) exchanges.push(exchange)
    },
  }
}

interface FakeRequest {
  readonly url: string
  readonly method: string
  readonly resourceType: string
  readonly navigation: boolean
  readonly mainFrame: boolean
  readonly body?: string
}

/** The fake root page's main frame (identity-bound); any other frame object is a popup / iframe frame. */
const ROOT_FRAME = { name: 'root-main-frame' }
bindRootDocumentPage({ mainFrame: () => ROOT_FRAME })
const frameOf = (mainFrame: boolean): object => (mainFrame ? ROOT_FRAME : {})

function fakeRoute(r: FakeRequest): WireTapRoute {
  return {
    request: () => ({
      url: () => r.url,
      method: () => r.method,
      headers: (): Record<string, string> =>
        r.body ? { 'content-type': 'application/x-www-form-urlencoded' } : {},
      postData: () => r.body ?? null,
      resourceType: () => r.resourceType,
      isNavigationRequest: () => r.navigation,
      frame: () => frameOf(r.mainFrame),
    }),
    abort: async () => undefined,
    fulfill: async () => undefined,
  }
}

const noopContext: WireTapContext = {
  route: async () => undefined,
}

/** Drive fake requests through the REAL WireTap in order; returns the exchanges its record sink received. */
async function tap(requests: readonly FakeRequest[]): Promise<BrokerExchangeResult[]> {
  const exchanges: BrokerExchangeResult[] = []
  const calls: BrokerCall[] = []
  const site = siteFor(SITE_B, calls, exchanges)
  for (const r of requests)
    await interceptBrowserRequest(fakeRoute(r), noopContext, wireTapDeps, site)
  assert.equal(exchanges.length, requests.length, 'every fake request was brokered')
  // Exactly one wire hop per tapped request, carrying its method + body (the broker never follows a 3xx itself).
  assert.deepEqual(
    calls.map(c => [c.method, c.url, c.body]),
    requests.map(r => [r.method, r.url, r.body ?? null]),
  )
  return exchanges
}

const nav = (url: string, method: string, body?: string): FakeRequest => ({
  url,
  method,
  resourceType: 'document',
  navigation: true,
  mainFrame: true,
  ...(body !== undefined ? { body } : {}),
})

describe('WireTap top-level document navigation custody (no Chromium)', () => {
  test('navigation fact: only main-frame document navigations are top-level', () => {
    const req = (resourceType: string, navigation: boolean, mainFrame: boolean) => ({
      resourceType: () => resourceType,
      isNavigationRequest: () => navigation,
      frame: () => frameOf(mainFrame),
    })
    assert.deepEqual(tappedNavigationOf(req('document', true, true), 'post'), {
      kind: 'top_level_document',
      method: 'POST',
    })
    assert.equal(
      tappedNavigationOf(req('document', true, false), 'GET').kind,
      'not_top_level_document',
    )
    assert.equal(tappedNavigationOf(req('xhr', false, true), 'POST').kind, 'not_top_level_document')
    assert.equal(
      tappedNavigationOf(req('document', false, true), 'GET').kind,
      'not_top_level_document',
    )
  })

  test('page XHR / fetch POST to the declared URL never stands in for the document load', async () => {
    const url = `${SITE_B}/submit`
    const exchanges = await tap([
      { url, method: 'POST', resourceType: 'xhr', navigation: false, mainFrame: true, body: 'a=1' },
      {
        url,
        method: 'POST',
        resourceType: 'fetch',
        navigation: false,
        mainFrame: true,
        body: 'a=1',
      },
      { url, method: 'GET', resourceType: 'fetch', navigation: false, mainFrame: true },
    ])
    assert.equal(
      documentLoadOf(exchanges, { method: 'POST', url: new URL(url) }, noScrub),
      undefined,
    )
    assert.equal(
      documentLoadOf(exchanges, { method: 'GET', url: new URL(url) }, noScrub),
      undefined,
    )
  })

  test('an iframe document navigation is not a top-level hop', async () => {
    const url = `${SITE_B}/frame`
    const exchanges = await tap([{ ...nav(url, 'GET'), mainFrame: false }])
    assert.equal(
      documentLoadOf(exchanges, { method: 'GET', url: new URL(url) }, noScrub),
      undefined,
    )
  })

  test('hop 0 carries exactly the declared method', async () => {
    const url = `${SITE_B}/submit`
    const exchanges = await tap([nav(url, 'POST', 'a=1')])
    assert.equal(
      documentLoadOf(exchanges, { method: 'GET', url: new URL(url) }, noScrub),
      undefined,
    )
    assert.deepEqual(documentLoadOf(exchanges, { method: 'POST', url: new URL(url) }, noScrub), {
      url,
      finalUrl: url,
      status: 200,
      hops: [{ url, status: 200 }],
    })
  })

  test('307 / 308 keep POST on the next hop; 302 is followed as GET only', async () => {
    for (const code of [307, 308]) {
      const start = `${SITE_B}/r${code}`
      const exchanges = await tap([nav(start, 'POST', 'a=1'), nav(`${SITE_B}/next`, 'POST', 'a=1')])
      const load = documentLoadOf(exchanges, { method: 'POST', url: new URL(start) }, noScrub)
      assert.deepEqual(load?.hops, [
        { url: start, status: code },
        { url: `${SITE_B}/next`, status: 200 },
      ])
    }
    const start = `${SITE_B}/r302`
    // A POST to the 302 target (a spoofed re-POST) is not the followed hop: the walk stops at the redirect.
    const spoofed = await tap([nav(start, 'POST', 'a=1'), nav(`${SITE_B}/next`, 'POST', 'a=1')])
    assert.deepEqual(
      documentLoadOf(spoofed, { method: 'POST', url: new URL(start) }, noScrub)?.hops,
      [{ url: start, status: 302 }],
    )
    const followed = await tap([nav(start, 'POST', 'a=1'), nav(`${SITE_B}/next`, 'GET')])
    assert.deepEqual(
      documentLoadOf(followed, { method: 'POST', url: new URL(start) }, noScrub)?.hops,
      [
        { url: start, status: 302 },
        { url: `${SITE_B}/next`, status: 200 },
      ],
    )
  })
})

interface SeenRequest {
  readonly method: string
  readonly url: string
  readonly resourceType: string
  readonly navigation: boolean
  readonly headers: Readonly<Record<string, string>>
  readonly postData: string | null
}

interface RealContext extends WireTapContext {
  addCookies(
    cookies: Array<{
      name: string
      value: string
      domain: string
      path: string
      sameSite: 'Strict' | 'Lax' | 'None'
      secure: boolean
    }>,
  ): Promise<void>
  newPage(): Promise<PlaywrightPage>
  close(): Promise<void>
}

interface RealBrowser {
  newContext(): Promise<RealContext>
  close(): Promise<void>
}

const cookieNames = (h: Readonly<Record<string, string>>): string[] =>
  (h.cookie ?? '')
    .split(';')
    .map(c => c.trim().split('=')[0] ?? '')
    .filter(Boolean)
    .sort()

describe('genuine Chromium form POST navigation (real Chromium)', () => {
  let browser: RealBrowser | null = null
  let gap: string | null = null
  before(async () => {
    try {
      browser = await launchPlaywrightChromium<RealBrowser>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })
  after(async () => {
    await browser?.close()
  })

  /** One real context behind the real WireTap; `seen` is what Chromium itself sent at the interception seam. */
  async function open(pageOrigin: string) {
    const b = browser
    if (!b) throw new Error('chromium unavailable')
    const ctx = await b.newContext()
    await ctx.addCookies(
      (['Strict', 'Lax', 'None'] as const).map(sameSite => ({
        name: `ss_${sameSite.toLowerCase()}`,
        value: '1',
        domain: '127.0.0.1',
        path: '/',
        sameSite,
        secure: sameSite === 'None',
      })),
    )
    const seen: SeenRequest[] = []
    const calls: BrokerCall[] = []
    const exchanges: BrokerExchangeResult[] = []
    const seam: WireTapContext = {
      route: (url, handler) =>
        ctx.route(url, route => {
          const r = route.request()
          seen.push({
            method: r.method(),
            url: r.url(),
            resourceType: r.resourceType(),
            navigation: r.isNavigationRequest(),
            headers: r.headers(),
            postData: r.postData(),
          })
          return handler(route)
        }),
    }
    const site = siteFor(pageOrigin, calls, exchanges)
    await installWireTap(seam, wireTapDeps, () => site)
    const page = await ctx.newPage()
    bindRootDocumentPage(page)
    await page.goto(`${pageOrigin}/start`, { waitUntil: 'domcontentloaded', timeout: 10_000 })
    return { ctx, page, seen, calls, exchanges }
  }

  test('cross-site form POST: genuine Origin, form body, SameSite=None cookie only; a top-level hop', async t => {
    if (gap) return t.skip(gap)
    const { ctx, page, seen, calls, exchanges } = await open(SITE_A)
    try {
      const target = `${SITE_B}/submit`
      const outcome = await runFormPostNavigateAction(
        page,
        {
          type: 'form_post_navigate',
          url: target,
          fields: { title: 'kovo canary', submit: 'x' },
          declaredOrigin: SITE_A,
        },
        10_000,
        [],
      )
      assert.equal(outcome.ok, true, outcome.detail ?? 'no detail')
      assert.equal(page.url(), target)
      const post = seen.find(s => s.method === 'POST' && s.url === target)
      assert.ok(post, 'Chromium issued the POST itself')
      assert.equal(post.resourceType, 'document')
      assert.equal(post.navigation, true)
      assert.equal(post.headers.origin, SITE_A, 'Origin is the submitting document')
      assert.equal(post.headers['content-type'], 'application/x-www-form-urlencoded')
      assert.equal(post.postData, 'title=kovo+canary&submit=x')
      assert.deepEqual(
        cookieNames(post.headers),
        ['ss_none'],
        'Lax / Strict never ride a cross-site POST',
      )
      // The WireTap forwards Chromium's framing untouched (never rewritten) and forges no fetch metadata.
      const sent = calls.find(c => c.method === 'POST' && c.url === target)
      assert.ok(sent)
      assert.equal(sent.body, 'title=kovo+canary&submit=x')
      assert.equal(sent.headers.origin, SITE_A)
      assert.equal(
        Object.keys(sent.headers).some(k => k.toLowerCase().startsWith('sec-fetch-')),
        false,
      )
      assert.equal('cookie' in sent.headers, false, 'the broker owns credential custody')
      assert.deepEqual(
        documentLoadOf(exchanges, { method: 'POST', url: new URL(target) }, noScrub)?.hops,
        [{ url: target, status: 200 }],
      )
    } finally {
      await ctx.close()
    }
  })

  test('same-site form POST carries every SameSite cookie; a page fetch POST is no document load', async t => {
    if (gap) return t.skip(gap)
    const { ctx, page, seen, exchanges } = await open(SITE_B)
    try {
      const target = `${SITE_B}/submit`
      const outcome = await runFormPostNavigateAction(
        page,
        { type: 'form_post_navigate', url: target, fields: { a: '1' }, declaredOrigin: SITE_B },
        10_000,
        [],
      )
      assert.equal(outcome.ok, true, outcome.detail ?? 'no detail')
      const post = seen.find(s => s.method === 'POST' && s.url === target)
      assert.equal(post?.headers.origin, SITE_B)
      assert.deepEqual(cookieNames(post?.headers ?? {}), ['ss_lax', 'ss_none', 'ss_strict'])

      const spoof = `${SITE_B}/spoof`
      await page.evaluate(u => fetch(u, { method: 'POST', body: 'a=1' }).then(r => r.status), spoof)
      const xhr = seen.find(s => s.url === spoof)
      assert.equal(xhr?.navigation, false)
      assert.ok(
        exchanges.some(e => e.method === 'POST' && e.pathAndQuery === '/spoof'),
        'fetch was brokered',
      )
      assert.equal(
        documentLoadOf(exchanges, { method: 'POST', url: new URL(spoof) }, noScrub),
        undefined,
      )
    } finally {
      await ctx.close()
    }
  })

  test('a document off the declared origin never submits', async t => {
    if (gap) return t.skip(gap)
    const { ctx, page, calls } = await open(SITE_B)
    try {
      const outcome = await runFormPostNavigateAction(
        page,
        {
          type: 'form_post_navigate',
          url: `${SITE_B}/submit`,
          fields: { a: '1' },
          declaredOrigin: SITE_A,
        },
        10_000,
        [],
      )
      assert.equal(outcome.ok, false)
      assert.equal(
        calls.some(c => c.method === 'POST'),
        false,
      )
    } finally {
      await ctx.close()
    }
  })
})
