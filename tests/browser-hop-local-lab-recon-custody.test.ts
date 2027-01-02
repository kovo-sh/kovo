/**
 * P1 candidate proof: a `kovo.browser` page subrequest of a shared `S_0` explore round reaches `broker.executeHttp`
 * without the round's host-stamped `hopCustody`, so the local-lab recon guard (`localLabCustodyRefusal`) sees
 * `undefined` and auto-approves a destructive page XHR (`via: 'local_lab'`) that the same DELETE through `user.fetch`
 * in that round is refused as `local_lab_recon_refused`. Drives the real `ScopedBrowser` visit + wire tap over a fake
 * Playwright page (the allowed headless-driver edge) and a real `RequestBroker` dialing a `127.0.0.1` loopback target
 * that counts the methods reaching it; hermetic, `$0`, <1s.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { HOP_LEASE_ONLY, type WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { authorizeStateChange } from '../src/server/boundary/transport/approval-judge.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  STATE_CHANGE_APPROVED,
  tier3ApprovalRequired,
} from '../src/server/boundary/transport/request-admission.ts'
import type { StateChangeApprovalContext } from '../src/server/boundary/transport/approval-judge-state-change.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

/** A `127.0.0.1` loopback target recording `METHOD path` of every request that actually reaches its socket. */
async function startTarget(t: TestContext, hits: string[]): Promise<string> {
  const server = createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`)
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<html></html>')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(r => server.close(() => r()))
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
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
function deletingPage(TARGET: string): PlaywrightBrowserLike {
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
  }
}

describe('kovo.browser page hops carry their shared explore round custody', () => {
  test('a shared S_0 explore round page XHR DELETE is refused as local_lab_recon_refused', async t => {
    const hits: string[] = []
    const TARGET = await startTarget(t, hits)
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })
    const scoped = new ScopedBrowser(broker, { launchBrowser: async () => deletingPage(TARGET) })
    t.after(() => scoped.close())
    // The broker's Tier-3 judge (as `execution-grants.ts` wires it): the shared local-lab judge over the exact
    // approval context the real broker forwards for the hop (`toAdmissionRequest`).
    const judged: Array<{
      method: string
      context: StateChangeApprovalContext | undefined
      via: string
    }> = []
    const grant: Grant = {
      canRead: o => o === TARGET,
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: (origin, method, pathAndQuery, context) => {
        const verdict = authorizeStateChange({
          origin,
          method,
          pathAndQuery,
          context,
          localLabAutoApproval: true,
        })
        judged.push({ method, context, via: verdict.via })
        return verdict.approved
          ? STATE_CHANGE_APPROVED
          : tier3ApprovalRequired(origin, method, pathAndQuery, context)
      },
    }
    // A shared explore round holds no lease: every page hop enters on a broker hop lease (`roundHopAdmission`).
    await scoped.visitPage(
      {
        universe: CANONICAL_LOGIN,
        requestGuard: UNGUARDED_REQUESTS,
        origin: TARGET,
        pathAndQuery: '/items',
        runId: 'run-browser-recon-custody',
        quiesceOf: HOP_LEASE_ONLY,
      },
      grant,
      AbortSignal.timeout(4_000),
    )
    assert.deepEqual(
      hits,
      ['GET /items'],
      'the document reached the target; the page DELETE never did',
    )
    const del = judged.find(j => j.method === 'DELETE')
    assert.ok(del, `the page DELETE reached the broker judge: ${JSON.stringify(judged)}`)
    assert.equal(
      del.context?.hopCustody,
      'shared_explore',
      'the browser hop carries the round custody, never none',
    )
    assert.equal(del.via, 'local_lab_recon_refused')

    // Clean twin: the guard refuses this exact write when the hop is stamped `shared_explore` (the `user.fetch` path).
    const stamped = authorizeStateChange({
      origin: requireCanonicalOrigin(TARGET),
      method: 'DELETE',
      pathAndQuery: '/api/items/seeded-1',
      context: { hopCustody: 'shared_explore' },
      localLabAutoApproval: true,
    })
    assert.equal(stamped.via, 'local_lab_recon_refused')
  })
})
