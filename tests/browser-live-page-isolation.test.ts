/**
 * Gaps 2A/2B W0 (`W0-B-WireTap`): the live-page isolation + WireTap navigation-ledger foundations, hermetic (no
 * Chromium, no network, well under 5s). The forked per-arm jar is pinned end to end over real Chromium in
 * `scoped-browser-live-page.test.ts`.
 *
 *  2B-1  every host-produced response before a navigation is counted: policy aborts, off-grant (CDN) denials, broker
 *        timeouts / body-ceiling truncations, synthetic `about:` / `data:` / `blob:` fulfills and script `page.route`
 *        installs / aborts; a refused root navigation carries `hostInterventionsBeforeNav > 0`.
 *  2B-2  per-document raw user activation: an input verb stamps `user_activated` (before it runs); a fresh committed
 *        root document starts `unactivated`; a same-document navigation keeps the stamp.
 *        Input on a popup of the lease stamps the root document too (a popup can drive `opener.location`).
 *  2B-3  root-frame identity: only the bound root page's main frame is a top-level navigation; a `window.open()`
 *        popup's main frame and a child `<iframe>` never are (and never record a root navigation attempt).
 *  2B-4  `onDenied` receives the FULL `DeniedRequest` (URL with userinfo, frame fact, reason), never an origin string.
 *  2B-5  the grant binder propagates the run's real `runId` into the live page lease (never `null`).
 *  W1    Gap 2B W1 cutover: a `sealed` entry lease answers exactly its first root `GET` of the sealed URL with the sealed
 *        bytes (framing fields stripped) and binds `entryExchangeRef`; every other request reaches the WireTap; a
 *        `navigate` lease never serves anything itself; the lease custody keeps EVERY refused request (popups and
 *        iframes as `not_top_level_document`) with the ledger's stamps, while only root attempts reach the run event
 *        sink; a popup's frame-less initial navigation is never a top-level document; the grant binder threads the
 *        entry into the lease and the lease's host-only `navCustody` back out. End to end over real Chromium (forked
 *        jars, zero outbound non-loopback packets): `tests/header-contract-js-redirect.test.ts`.
 */
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import { NO_LIVE_LEASE } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import type { PlaywrightLiveRoute as Route } from '../src/server/boundary/browser/launch.ts'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  LiveFailureLatch,
  livePageLocators,
  type LocatorClickDispatch,
  runScriptRoute,
  type LivePageGuards,
} from '../src/server/boundary/browser/scoped-browser-live-locator.ts'
import type {
  LivePageRequest,
  LivePageSession,
  ScopedLivePage,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapContext,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import {
  bindRootDocumentPage,
  tappedNavigationOf,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import {
  deniesOrigin,
  WireTapNavLedger,
  type DeniedRequest,
  type RootNavAttempt,
} from '../src/server/boundary/browser/wire-tap-nav-ledger.ts'
import { brokerFailureDetailOf } from '../src/server/boundary/transport/broker-denial.ts'
import { BrowserResponseTruncated } from '../src/server/boundary/browser/wire-tap-page-response.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { unexpectedHandleLivePage, PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'
import { openLiveEntryCustody } from '../src/server/boundary/browser/scoped-browser-live-page-entry.ts'
import type { LiveNavCustody } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const APP = 'https://app.example'
/** No CDP navigation-request log (every root attempt `unattested`) and no submit responses. */
const UNATTESTED = (): 'unattested' => 'unattested'
const NO_SUBMITS = () => []
const CDN = 'https://cdn.example'
const EVIL = 'https://evil.example'

/** The root page's main frame (identity-bound, as `openIsolatedLivePage` binds `context.newPage()`). */
const ROOT_FRAME = { frame: 'root' }
bindRootDocumentPage({ mainFrame: () => ROOT_FRAME })
const POPUP_FRAME = { frame: 'popup-main' }
const IFRAME = { frame: 'child-iframe' }

type BrokerReply = 'ok' | 'timeout' | 'truncated' | { readonly redirect: string }

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/**
 * Real `RequestBroker` over a stub outer-edge wire transport: `timeout` throws at the wire, `truncated` serves one byte
 * past the reader's `maxBodyBytes` (a reader-attested cut), a redirect answers `302` with its `Location`.
 */
function wireBroker(reply: (path: string) => BrokerReply): RequestBroker {
  const transport = async (
    url: URL,
    _addr: PublicAddress,
    _signal: AbortSignal,
    options?: { maxBodyBytes?: number },
  ): Promise<RawHttpResponse> => {
    const r = reply(`${url.pathname}${url.search}`)
    if (r === 'timeout') throw new Error('upstream timed out')
    if (r === 'truncated') {
      const limit = options?.maxBodyBytes ?? 0
      const body = 'x'.repeat(limit)
      return {
        status: 200,
        headers: { 'content-type': 'text/javascript' },
        body,
        bodyBytes: limit + 1,
        bodyTruncated: true,
      }
    }
    const body = '<html><body>ok</body></html>'
    const headers = { 'content-type': 'text/html', ...(r === 'ok' ? {} : { location: r.redirect }) }
    return { status: r === 'ok' ? 200 : 302, headers, body, bodyBytes: Buffer.byteLength(body) }
  }
  return new SealedRunBroker({ resolve: async () => [publicAddr], transport })
}

function ledgerSite(reply: (path: string) => BrokerReply, tier: 1 | 2 = 2) {
  const attempts: RootNavAttempt[] = []
  const denied: DeniedRequest[] = []
  const ledger = new WireTapNavLedger(a => void attempts.push(a), UNATTESTED)
  const grant: Grant = {
    origin: APP,
    tier,
    maxRpsPerOrigin: 1000,
    canRead: (o: string) => o === APP,
    audit: () => undefined,
  }
  const site: WireTapSite = {
    broker: wireBroker(reply),
    grant,
    tier,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: undefined,
    brokerScope: { runId: `run-${randomUUID()}` },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: UNGUARDED_REQUESTS,
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: d => {
      denied.push(d)
      ledger.recordDenied(d)
    },
    onRecord: () => undefined,
  }
  return { site, ledger, attempts, denied }
}

interface FakeReq {
  readonly url: string
  readonly method?: string
  readonly resourceType: string
  readonly frame?: object
}

function fakeRoute(r: FakeReq): { route: WireTapRoute; out: string[] } {
  const out: string[] = []
  const navigation = r.resourceType === 'document'
  const route: WireTapRoute = {
    request: () => ({
      url: () => r.url,
      method: () => r.method ?? 'GET',
      headers: () => ({}),
      postData: () => null,
      resourceType: () => r.resourceType,
      isNavigationRequest: () => navigation,
      frame: () => r.frame ?? ROOT_FRAME,
    }),
    abort: async code => void out.push(`abort:${code ?? ''}`),
    fulfill: async res => void out.push(`fulfill:${res.status ?? 200}`),
  }
  return { route, out }
}

const noopContext: WireTapContext = {
  route: async () => undefined,
}

async function tap(site: WireTapSite, r: FakeReq): Promise<string[]> {
  const { route, out } = fakeRoute(r)
  await interceptBrowserRequest(route, noopContext, wireTapDeps, site)
  return out
}

/** Guards over a recording ledger (the live page builds the same per-page shape). */
function guardsOver(ledger: WireTapNavLedger): LivePageGuards {
  return {
    scrub: text => text,
    screenValue: () => undefined,
    screenSelector: () => undefined,
    requestCustody: { kind: 'uncustodied', reason: 'test_guards' },
    screenUrl: raw => new URL(raw),
    screenFiles: () => [],
    activate: () => ledger.stampUserActivation(),
    intervene: kind => ledger.recordIntervention(kind),
    latch: new LiveFailureLatch(),
  }
}

describe('W0-B WireTap live-page isolation foundations', () => {
  test('2B-1: every host-produced response is counted before a refused root navigation', async () => {
    const { site, ledger, attempts, denied } = ledgerSite(path =>
      path === '/slow' ? 'timeout' : path === '/huge.js' ? 'truncated' : 'ok',
    )
    assert.deepEqual(await tap(site, { url: 'about:blank', resourceType: 'other' }), [
      'fulfill:200',
    ])
    await tap(site, { url: 'data:text/plain,x', resourceType: 'image', frame: IFRAME })
    await tap(site, { url: `blob:${APP}/0f1e`, resourceType: 'fetch' })
    assert.deepEqual(await tap(site, { url: `${CDN}/lib.js`, resourceType: 'script' }), [
      'abort:blockedbyclient',
    ])
    await tap(site, { url: `${APP}/slow`, resourceType: 'fetch' })
    await tap(site, { url: `${APP}/huge.js`, resourceType: 'script' })
    // A script `page.route` install and the abort its handler issues.
    const g = guardsOver(ledger)
    g.intervene('script_route_installed')
    const aborted: string[] = []
    await runScriptRoute(
      {
        request: () => ({}),
        abort: async () => void aborted.push('abort'),
        fallback: async () => assert.fail('the handler aborted'),
      } as unknown as Route,
      route => route.abort(),
      g,
    )
    assert.deepEqual(aborted, ['abort'])
    assert.equal(attempts.length, 0, 'no root navigation attempted yet')

    // The root page navigates off grant: refused, and recorded as a root navigation attempt.
    assert.deepEqual(await tap(site, { url: `${EVIL}/land?x=1#f`, resourceType: 'document' }), [
      'abort:blockedbyclient',
    ])
    assert.equal(attempts.length, 1)
    const attempt = attempts[0]!
    assert.equal(attempt.hostInterventionsBeforeNav, 8)
    assert.deepEqual(attempt.interventionsByKind, {
      synthetic_fulfill: 3,
      policy: 1,
      broker_failed: 2,
      script_route_installed: 1,
      script_route_aborted: 1,
    })
    assert.equal(attempt.denied.url, `${EVIL}/land?x=1#f`)
    assert.equal(attempt.denied.navigation.kind, 'top_level_document')
    const reason = attempt.denied.reason
    assert.deepEqual([reason.kind, reason.kind === 'policy' && reason.offGrant], ['policy', true])
    const cdn = denied.find(d => d.origin === CDN)!
    assert.deepEqual(
      [cdn.reason.kind, cdn.reason.kind === 'policy' && cdn.reason.offGrant],
      ['policy', true],
    )
    assert.deepEqual(
      denied.filter(d => d.reason.kind === 'broker_failed').map(d => d.reason),
      [
        {
          kind: 'broker_failed',
          code: 'network_error',
          detail: 'Error: upstream timed out',
        },
        {
          kind: 'broker_failed',
          code: 'response_body_ceiling',
          detail: brokerFailureDetailOf(
            new BrowserResponseTruncated('script', APP, BROKER_RESPONSE_BODY_HARD_MAX_BYTES + 1),
          ),
        },
      ],
    )
    assert.deepEqual(
      denied.filter(deniesOrigin).map(d => d.origin),
      [CDN, EVIL],
      'only scope refusals block an origin (never a timeout or a synthetic fulfill)',
    )
  })

  test('2B-1: an in-grant policy abort is counted (offGrant: false)', async () => {
    const { site, denied } = ledgerSite(() => 'ok', 1)
    await tap(site, { url: `${APP}/api/item/7`, method: 'DELETE', resourceType: 'fetch' })
    assert.equal(denied.length, 1)
    const reason = denied[0]!.reason
    assert.equal(reason.kind, 'policy')
    assert.equal(reason.kind === 'policy' && reason.offGrant, false)
  })

  test('2B-2: input stamps user_activated; a fresh committed root document starts unactivated', async () => {
    const attempts: RootNavAttempt[] = []
    const ledger = new WireTapNavLedger(a => void attempts.push(a), UNATTESTED)
    const deny = (frame: object) =>
      ledger.recordDenied({
        url: `${EVIL}/x`,
        origin: EVIL,
        userinfo: false,
        navigation: tappedNavigationOf(
          { resourceType: () => 'document', isNavigationRequest: () => true, frame: () => frame },
          'GET',
        ),
        reason: { kind: 'redirect_refused' },
      })
    const playwrightClick: LocatorClickDispatch = (loc, options) => loc.click(options)
    const order: string[] = []
    const fakeLocator = {
      click: async () => {
        order.push('click')
        deny(ROOT_FRAME)
      },
    }
    const page = { locator: () => fakeLocator } as never
    await livePageLocators(page, guardsOver(ledger), playwrightClick).locator('#go').click()
    assert.deepEqual(order, ['click'])
    assert.equal(attempts[0]!.activation, 'user_activated', 'stamped before the verb ran')
    assert.equal(attempts[0]!.documentSeq, 0)
    // Same-document navigation (pushState / hash): Chromium fires framenavigated, no root document was brokered.
    ledger.noteRootFrameNavigated()
    deny(ROOT_FRAME)
    assert.equal(attempts[1]!.activation, 'user_activated')
    // A brokered root document response then the main-frame commit: a fresh, unactivated document.
    ledger.noteRootDocumentResponse()
    ledger.noteRootFrameNavigated()
    deny(ROOT_FRAME)
    assert.deepEqual([attempts[2]!.documentSeq, attempts[2]!.activation], [1, 'unactivated'])
    // A popup's input activates the root document too (the popup can drive its opener).
    const popupFake = { locator: () => ({ click: async () => undefined }) } as never
    await livePageLocators(popupFake, guardsOver(ledger), playwrightClick).locator('#p').click()
    deny(ROOT_FRAME)
    assert.equal(attempts[3]!.activation, 'user_activated')
  })

  test('2B-3: popups and iframes are never root navigations (mainFrame identity)', async () => {
    const nav = (frame: object) =>
      tappedNavigationOf(
        { resourceType: () => 'document', isNavigationRequest: () => true, frame: () => frame },
        'get',
      )
    assert.deepEqual(nav(ROOT_FRAME), { kind: 'top_level_document', method: 'GET' })
    assert.equal(nav(POPUP_FRAME).kind, 'not_top_level_document')
    assert.equal(nav(IFRAME).kind, 'not_top_level_document')
    // A structural page without `mainFrame` binds nothing (fail closed): no frame of it is ever top-level.
    const structural = { frame: 'structural-fake' }
    bindRootDocumentPage({ frame: () => structural })
    assert.equal(nav(structural).kind, 'not_top_level_document')

    const { site, attempts, denied } = ledgerSite(() => 'ok')
    await tap(site, { url: `${EVIL}/popup`, resourceType: 'document', frame: POPUP_FRAME })
    await tap(site, { url: `${EVIL}/frame`, resourceType: 'document', frame: IFRAME })
    assert.equal(denied.length, 2, 'both refusals are counted host interventions')
    assert.equal(attempts.length, 0, 'neither is a root navigation attempt')
  })

  test('2B-4: a refused root redirect hands onDenied the full DeniedRequest (userinfo retained)', async () => {
    const target = `${EVIL}/after?next=1`.replace('https://', 'https://u:pw@')
    const { site, attempts } = ledgerSite(() => ({ redirect: target }))
    await tap(site, { url: `${APP}/go`, resourceType: 'document' })
    assert.equal(attempts.length, 1)
    const { denied } = attempts[0]!
    assert.equal(denied.url, target)
    assert.equal(denied.userinfo, true)
    assert.equal(denied.origin, EVIL)
    assert.equal(denied.navigation.kind, 'top_level_document')
    assert.deepEqual(denied.reason, { kind: 'redirect_refused' })
    assert.equal(deniesOrigin(denied), true)
  })

  test('2B-5: the grant binder propagates the real runId into the live page lease', async () => {
    const seen: LivePageRequest[] = []
    const page = { close: async () => undefined } as unknown as ScopedLivePage
    const navCustody = openLiveEntryCustody(
      'lp_test',
      { kind: 'navigate' },
      () => undefined,
      NO_SUBMITS,
      () => NO_LIVE_LEASE,
      () => false,
    ).custody
    const port = createBrowserPort({
      openBrowser: async () => ({
        browser: {
          openLivePage: async (req: LivePageRequest): Promise<LivePageSession> => {
            seen.push(req)
            return { page, navCustody, closed: new Promise<void>(() => undefined) }
          },
          visitPage: unexpectedHandleLivePage as never,
        },
        close: async () => undefined,
      }),
    })
    const grant = {
      canRead: (o: string) => o === APP,
      audit: () => undefined,
      scopePolicy: { mode: 'staging_isolated', targetOrigins: [APP], runId: 'run-live-42' },
      secrets: [],
    } as unknown as Grant
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
    const entry = { kind: 'sealed', document: SEALED } as const
    const live = await runtime.openLivePage('anonymous', {
      signal: new AbortController().signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces: () => [],
      entry,
      jar: { jar: 'lease' },
      ...PLAIN_LIVE_PAGE,
    })
    await live.close()
    assert.equal(seen.length, 1)
    assert.equal(seen[0]!.runId, 'run-live-42')
    assert.equal(seen[0]!.entry, entry, 'the entry reaches the lease verbatim')
    assert.equal(
      live.navCustody,
      navCustody,
      "the lease's host-only custody is handed back to the host",
    )
  })
})

const SEALED = {
  exchangeRef: 'ex-sealed-variant',
  url: `${APP}/continue?next=x#frag`,
  status: 200,
  headers: [
    ['content-type', 'text/html'],
    ['content-length', '999'],
    ['transfer-encoding', 'chunked'],
    ['set-cookie', 'a=1'],
    ['set-cookie', 'b=2'],
  ] as const,
  body: '<p>sealed</p>',
}

/** One request through an entry custody's router; `next` stands in for the WireTap. */
async function routeThrough(
  custody: ReturnType<typeof openLiveEntryCustody>,
  r: FakeReq,
): Promise<{ out: string[]; served: Record<string, unknown> | null }> {
  const { route, out } = fakeRoute(r)
  let served: Record<string, unknown> | null = null
  const recording: WireTapRoute = {
    ...route,
    fulfill: async res => {
      served = res as Record<string, unknown>
      return route.fulfill(res)
    },
  }
  await custody.route(recording, () => void out.push('wiretap'))
  return { out, served }
}

describe('Gap 2B W1 live arm lease custody (sealed entry + refused-request record)', () => {
  test('W1: a sealed lease serves only its first root GET of the sealed URL, with the sealed bytes', async () => {
    let notes = 0
    const lease = openLiveEntryCustody(
      'lp_a',
      { kind: 'sealed', document: SEALED },
      () => notes++,
      NO_SUBMITS,
      () => NO_LIVE_LEASE,
      () => false,
    )
    const doc = { url: `${APP}/continue?next=x`, resourceType: 'document' }
    // A subresource, a child-frame document and a POST to the URL never are the entry.
    for (const r of [
      { url: `${APP}/continue?next=x`, resourceType: 'script' },
      { ...doc, frame: IFRAME },
      { ...doc, method: 'POST' },
    ])
      assert.deepEqual((await routeThrough(lease, r)).out, ['wiretap'])
    assert.equal(lease.custody.entryExchangeRef(), null)
    const first = await routeThrough(lease, doc)
    assert.deepEqual(first.out, ['fulfill:200'])
    assert.deepEqual(first.served, {
      status: 200,
      headers: { 'content-type': 'text/html', 'set-cookie': 'a=1\nb=2' },
      body: '<p>sealed</p>',
    })
    assert.equal(lease.custody.entryExchangeRef(), 'ex-sealed-variant')
    assert.equal(notes, 1, 'the served entry is the root document the ledger sequences')
    // Served once: a reload of the same URL is a live (brokered) navigation.
    assert.deepEqual((await routeThrough(lease, doc)).out, ['wiretap'])
    assert.equal(notes, 1)
  })

  test('W1: a navigate lease never answers a request itself and binds no sealed entry', async () => {
    const lease = openLiveEntryCustody(
      'lp_b',
      { kind: 'navigate' },
      () => assert.fail('no entry'),
      NO_SUBMITS,
      () => NO_LIVE_LEASE,
      () => false,
    )
    const out = await routeThrough(lease, {
      url: `${APP}/continue?next=x`,
      resourceType: 'document',
    })
    assert.deepEqual(out.out, ['wiretap'])
    assert.equal(lease.custody.entryExchangeRef(), null)
  })

  test('W1: custody keeps every refused request with ledger stamps; only root attempts reach the run sink', async () => {
    const base = ledgerSite(() => 'ok')
    const { ledger, attempts } = base
    const lease = openLiveEntryCustody(
      'lp_c',
      { kind: 'navigate' },
      () => undefined,
      NO_SUBMITS,
      () => NO_LIVE_LEASE,
      () => false,
    )
    const custody: LiveNavCustody = lease.custody
    // The live page's own `onDenied` order: stamp into custody first, then count the denial on the ledger.
    const site: WireTapSite = {
      ...base.site,
      onDenied: d => {
        lease.recordAttempt(ledger.attemptOf(d))
        ledger.recordDenied(d)
      },
    }
    await tap(site, { url: `${EVIL}/popup`, resourceType: 'document', frame: POPUP_FRAME })
    await tap(site, { url: `${EVIL}/frame`, resourceType: 'document', frame: IFRAME })
    await tap(site, { url: `${EVIL}/landing`, resourceType: 'document' })
    const record = custody.rootNavAttempts()
    assert.deepEqual(
      record.map(a => [a.denied.url, a.denied.navigation.kind, a.hostInterventionsBeforeNav]),
      [
        [`${EVIL}/popup`, 'not_top_level_document', 0],
        [`${EVIL}/frame`, 'not_top_level_document', 1],
        [`${EVIL}/landing`, 'top_level_document', 2],
      ],
    )
    assert.deepEqual(
      attempts.map(a => a.denied.url),
      [`${EVIL}/landing`],
      'the run event sink sees root attempts only',
    )
    assert.equal(custody.jarRef, 'lp_c')
    custody.recordAction('["page","click",[]]')
    assert.deepEqual(custody.actions(), ['["page","click",[]]'])
  })

  test("W1: a popup's frame-less initial navigation is never a top-level document (no throw)", () => {
    const frameless = {
      resourceType: () => 'document',
      isNavigationRequest: () => true,
      frame: (): object => {
        throw new Error('Frame for this navigation request is not available')
      },
    }
    assert.deepEqual(tappedNavigationOf(frameless, 'GET'), { kind: 'not_top_level_document' })
  })
})
