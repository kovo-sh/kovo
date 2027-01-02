/**
 * A single page visit belongs to the scan of its grant. When the app renews a cookie the page's script may read, the
 * open page gets the new value; before, the copy looked in the store of no scan and found nothing. Real grant, broker,
 * visit and wire tap; the upstream and the browser context are recorders.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  PlaywrightBrowserLike,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import { operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import type { PublicAddress, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { realGrant } from './helpers/real-grant.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** A lab's address, so a page may write there; no request leaves this process. */
const APP = 'http://127.0.0.1:4100'
const APP_ADDRESS: PublicAddress = { address: '127.0.0.1', family: 4 }
const OLD = 'old-anti-forgery-value'
const RENEWED = 'renewed-anti-forgery-value'
const SERVER_ONLY = 'server-only-session-value'

// @ts-expect-error -- a visit that does not say which scan it belongs to (`null`: none) does not compile.
const scanless: BrowserVisitRequest = {
  origin: APP,
  pathAndQuery: '/',
  requestGuard: UNGUARDED_REQUESTS,
}
void scanless

interface ContextCookie {
  readonly name: string
  readonly value: string
}

/** What one page's browser context holds, and what its requests were answered with. */
interface OpenedContext {
  readonly cookies: Map<string, string>
  /** Every value the host ever wrote into the context. */
  readonly written: string[]
  readonly served: string[]
  readonly refused: string[]
}

const SNAPSHOT = {
  ...{ domHtml: '<html></html>', links: [], forms: [], cookieNames: [] },
  ...{ localStorageKeys: [], sessionStorageKeys: [], sinkTraces: [] },
  postMessageListeners: {
    ...{ count: 0, hasOnMessage: false, handlers: [], observedEvents: 0 },
    canaryHandledWithoutOriginCheck: false,
  },
  ...{ canaryTriggered: false, canaryDetail: null, selectorResult: null, fetchResult: null },
}

interface PageLoad {
  readonly path: string
  readonly type: string
  readonly method?: string
}

/** A browser whose page loads its document and then `loads`, each through the host's own route handler. */
function recordingBrowser(
  loads: readonly PageLoad[],
  opened: OpenedContext[],
): PlaywrightBrowserLike {
  return {
    close: async () => undefined,
    isConnected: () => true,
    newContext: async options => {
      const own: OpenedContext = { cookies: new Map(), written: [], served: [], refused: [] }
      opened.push(own)
      const write = (cookies: readonly ContextCookie[]): void => {
        for (const { name, value } of cookies) {
          own.cookies.set(name, value)
          own.written.push(value)
        }
      }
      const { storageState } = options as {
        storageState?: { readonly cookies: readonly ContextCookie[] }
      }
      write(storageState?.cookies ?? [])
      let handler: (route: WireTapRoute) => Promise<void> | void = () => assert.fail('no handler')
      const load = (url: string, resourceType: string, method = 'GET') =>
        handler({
          request: () => ({
            url: () => url,
            method: () => method,
            headers: () => ({}),
            postData: () => null,
            resourceType: () => resourceType,
            isNavigationRequest: () => resourceType === 'document',
            frame: () => ({ parentFrame: () => null }),
          }),
          abort: async () => void own.refused.push(new URL(url).pathname),
          fulfill: async () => void own.served.push(new URL(url).pathname),
        })
      const page = {
        goto: async (url: string) => {
          await load(url, 'document')
          for (const { path, type, method } of loads) await load(APP + path, type, method)
          return { status: () => 200 }
        },
        url: () => `${APP}/page`,
        title: async () => 'fixture',
        waitForTimeout: async () => undefined,
        waitForLoadState: async () => undefined,
        on: () => undefined,
        close: async () => undefined,
        evaluate: async (fn: () => unknown) =>
          fn.toString().includes('MutationObserver') ? undefined : SNAPSHOT,
      }
      return {
        addInitScript: async () => undefined,
        addCookies: async (cookies: readonly ContextCookie[]) => write(cookies),
        clearCookies: async ({ name }: { name: string }) => void own.cookies.delete(name),
        route: async (_pattern: string, h: typeof handler) => void (handler = h),
        routeWebSocket: async () => undefined,
        newPage: async () => page,
        close: async () => undefined,
      } as never
    },
  }
}

/** One host browser and broker that several scans share; the app renews its cookies at `/renew`. */
function sharedHost(t: TestContext, loads: readonly PageLoad[]) {
  const opened: OpenedContext[] = []
  const sent: string[] = []
  const held = Promise.withResolvers<AbortSignal>()
  const transport = async (
    url: URL,
    _address: PublicAddress,
    signal: AbortSignal,
  ): Promise<RawHttpResponse> => {
    sent.push(url.pathname)
    // The app has received this one and never answers it.
    if (url.pathname === '/held') {
      held.resolve(signal)
      await new Promise((_, reject) =>
        signal.addEventListener('abort', () => reject(signal.reason), { once: true }),
      )
    }
    const script = url.pathname.endsWith('.js')
    const body = script ? 'start()' : '<html></html>'
    const headers: RawHttpResponse['headers'] = {
      'content-type': script ? 'application/javascript' : 'text/html',
      ...(script ? { 'cache-control': 'public, max-age=31536000, immutable' } : {}),
      ...(url.pathname === '/renew'
        ? {
            'set-cookie': [
              `XSRF-TOKEN=${RENEWED}; Path=/; Secure`,
              `sid=${SERVER_ONLY}; Path=/; Secure; HttpOnly`,
            ],
          }
        : {}),
    }
    return { status: 200, headers, body, bodyBytes: Buffer.byteLength(body) }
  }
  const broker = new SealedRunBroker({ resolve: async () => [APP_ADDRESS], transport })
  const browser = new ScopedBrowser(broker, {
    launchBrowser: async () => recordingBrowser(loads, opened),
  })
  t.after(async () => {
    await browser.close()
    await broker.closeTransport()
  })
  /** A new scan of the same app with the same account, and its page visits. */
  const scan = () => {
    const { grant, run } = realGrant(t, {
      ...{ origins: [APP], maxRpsPerOrigin: 1_000 },
      personas: [{ handle: 'alice', authKind: 'cookie', secret: `XSRF-TOKEN=${OLD}` }],
    })
    const runtime = bindScopedBrowserGrant({
      port: createBrowserPort({
        openBrowser: async () => ({ browser, close: async () => undefined }),
      }),
      ...{ grant, allowedOrigins: [APP], maxConcurrent: 1 },
    })
    const visit = async (
      path: string,
      { persona = 'alice', signal }: { persona?: string; signal?: AbortSignal } = {},
    ): Promise<OpenedContext> => {
      await runtime.visitPage(persona, APP + path, {
        universe: CANONICAL_LOGIN,
        requestGuard: UNGUARDED_REQUESTS,
        signal,
      })
      return opened.at(-1)!
    }
    return { runId: run.id, visit }
  }
  return { scan, sent, held: held.promise }
}

describe('a page visit belongs to the scan of its grant', () => {
  test('a renewed cookie reaches the open page, an HttpOnly one never does', async t => {
    const page = await sharedHost(t, [{ path: '/renew', type: 'fetch' }])
      .scan()
      .visit('/page')
    assert.deepEqual(page.served, ['/page', '/renew'])
    assert.equal(page.cookies.get('XSRF-TOKEN'), RENEWED)
    assert.ok(!page.cookies.has('sid'))
    assert.ok(!page.written.includes(SERVER_ONLY))
  })

  test('a visit of another scan sees nothing of the renewed cookie', async t => {
    const { scan } = sharedHost(t, [])
    const [first, other] = [scan(), scan()]
    await first.visit('/renew')
    const beside = await other.visit('/page')
    assert.deepEqual(beside.served, ['/page'])
    assert.ok(!beside.written.includes(RENEWED))
    // The same scan's next page does start with it.
    assert.equal((await first.visit('/page')).cookies.get('XSRF-TOKEN'), RENEWED)
  })

  test('its requests are listed under its scan until the scan ends', async t => {
    const { scan } = sharedHost(t, [{ path: '/renew', type: 'fetch' }])
    const [first, other] = [scan(), scan()]
    await first.visit('/page')
    const listed = (runId: string) =>
      operationLedgerForRun(runId)
        .snapshot()
        .rows.map(row => row.opKey)
    assert.ok(listed(first.runId).includes('GET /renew'))
    assert.deepEqual(listed(other.runId), [])
    await disposeRunScope(first.runId)
    assert.deepEqual(listed(first.runId), [])
  })

  test('a write the app has received outlives its visit, and ends with its scan', async t => {
    const { scan, held } = sharedHost(t, [{ path: '/held', type: 'fetch', method: 'POST' }])
    const { runId, visit } = scan()
    const script = new AbortController()
    const ended = assert.rejects(
      visit('/page', { persona: 'anonymous', signal: script.signal }),
      /the script ended/,
    )
    const write = await Promise.race([held, ended.then(() => assert.fail('the write never left'))])
    script.abort(new Error('the script ended'))
    await ended
    assert.equal(write.aborted, false)
    await disposeRunScope(runId)
    assert.equal(write.aborted, true)
  })

  test('an unchanging script is fetched once for a scan, and again for another', async t => {
    const { scan, sent } = sharedHost(t, [{ path: '/app.js', type: 'script' }])
    const [first, other] = [scan(), scan()]
    const fetched = () => sent.filter(path => path === '/app.js').length
    await first.visit('/page')
    assert.deepEqual((await first.visit('/page')).served, ['/page', '/app.js'])
    assert.equal(fetched(), 1)
    await other.visit('/page')
    assert.equal(fetched(), 2)
  })
})
