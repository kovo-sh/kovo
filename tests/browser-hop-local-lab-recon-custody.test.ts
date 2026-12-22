/**
 * P1 candidate proof: a `kovo.browser` page subrequest of a shared `S_0` explore round reaches `broker.executeHttp`
 * without the round's host-stamped `hopCustody`, so the local-lab recon guard (`localLabCustodyRefusal`) sees
 * `undefined` and auto-approves a destructive page XHR (`via: 'local_lab'`) that the same DELETE through `kovo.http`
 * in that round is refused as `local_lab_recon_refused`. Drives the real `ScopedBrowser` visit + wire tap over a fake
 * Playwright page and a recording broker; hermetic, `$0`, <1s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { HOP_LEASE_ONLY, type WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import { authorizeStateChange } from '../src/server/boundary/transport/approval-judge.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'

const TARGET = 'http://127.0.0.1:13611'

/** A broker that records every request the wire tap hands it (the `executeHttp` admission input). */
function recordingBroker(seen: BrokerHttpRequest[]): RequestBroker {
  return {
    executeHttp: async (req: BrokerHttpRequest) => {
      seen.push(req)
      return {
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: null,
        status: 200,
        mediaType: 'text/html',
        reqHeaders: {},
        respHeaders: { 'content-type': 'text/html' },
        setCookies: [],
        bodyPreview: '',
        body: '<html></html>',
        bodySha256: '0'.repeat(64),
        bodyBytes: 13,
        bodyTruncated: false,
        durationMs: 1,
        observation: { source: 'loopback-fixture' },
      } as unknown as BrokerExchangeResult
    },
    sessionCookiesForBrowser: () => [],
    getRegisteredSecrets: () => [],
    getStorage: () => undefined,
  } as unknown as RequestBroker
}

function routeOf(url: string, method: string, resourceType: string, nav: boolean): WireTapRoute {
  return {
    request: () => ({
      url: () => url,
      method: () => method,
      headers: () => ({}),
      postData: () => null,
      resourceType: () => resourceType,
      isNavigationRequest: () => nav,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => undefined,
    fulfill: async () => undefined,
  } as unknown as WireTapRoute
}

/** A page whose load fires the document, then the app's XHR `DELETE` of a seeded row (the clicked delete button). */
function deletingPage(): PlaywrightBrowserLike {
  let tap: ((route: WireTapRoute) => Promise<void>) | null = null
  const page = {
    setInputFiles: async () => undefined,
    on: () => undefined,
    goto: async (url: string) => {
      await tap!(routeOf(url, 'GET', 'document', true))
      await tap!(routeOf(`${TARGET}/api/items/seeded-1`, 'DELETE', 'xhr', false))
      return { status: () => 200 }
    },
    waitForTimeout: async () => undefined,
    waitForLoadState: async () => undefined,
    url: () => `${TARGET}/items`,
    title: async () => 'items',
    evaluate: async () =>
      ({
        domHtml: '<html></html>',
        links: [],
        forms: [],
        cookieNames: [],
        localStorageKeys: [],
        sessionStorageKeys: [],
        postMessageListeners: {
          count: 0,
          hasOnMessage: false,
          handlers: [],
          observedEvents: 0,
          canaryHandledWithoutOriginCheck: false,
        },
      }) as never,
    close: async () => undefined,
  }
  return {
    newContext: async () => ({
      addInitScript: async () => undefined,
      addCookies: async () => undefined,
      route: async (_p: string, handler: (route: WireTapRoute) => Promise<void>) => {
        tap = handler
      },
      routeWebSocket: async () => undefined,
      newPage: async () => page,
      close: async () => undefined,
    }),
    isConnected: () => true,
    close: async () => undefined,
  } as unknown as PlaywrightBrowserLike
}

describe('kovo.browser page hops carry their shared explore round custody', () => {
  test('a shared S_0 explore round page XHR DELETE is refused as local_lab_recon_refused', async t => {
    const seen: BrokerHttpRequest[] = []
    const scoped = new ScopedBrowser(recordingBroker(seen), {
      launchBrowser: async () => deletingPage(),
    })
    t.after(() => scoped.close())
    const grant: Grant = {
      canRead: o => o === TARGET,
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
    }
    // A shared explore round holds no lease: every page hop enters on a broker hop lease (`roundHopAdmission`).
    await scoped.visitPage(
      {
        requestGuard: UNGUARDED_REQUESTS,
        origin: TARGET,
        pathAndQuery: '/items',
        runId: 'run-browser-recon-custody',
        quiesceOf: HOP_LEASE_ONLY,
      },
      grant,
      AbortSignal.timeout(4_000),
    )
    const del = seen.find(r => r.method === 'DELETE')
    assert.ok(del, `the page DELETE reached the broker: ${JSON.stringify(seen.map(r => r.method))}`)

    // Clean twin: the guard refuses this exact write when the hop is stamped `shared_explore` (the `kovo.http` path).
    const stamped = authorizeStateChange({
      origin: del.origin,
      method: del.method,
      pathAndQuery: del.pathAndQuery,
      context: { hopCustody: 'shared_explore' },
      localLabAutoApproval: true,
    })
    assert.equal(stamped.via, 'local_lab_recon_refused')

    // The broker's local-lab judge over the custody the wire tap actually forwarded (`toAdmissionRequest`).
    const verdict = authorizeStateChange({
      origin: del.origin,
      method: del.method,
      pathAndQuery: del.pathAndQuery,
      context: { hopCustody: del.hopCustody },
      localLabAutoApproval: true,
    })
    assert.equal(
      del.hopCustody,
      'shared_explore',
      'the browser hop carries the round custody, never none',
    )
    assert.equal(verdict.approved, false)
    assert.equal(verdict.via, 'local_lab_recon_refused')
  })
})
