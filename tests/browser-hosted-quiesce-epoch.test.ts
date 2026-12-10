/**
 * C47-MWPI W1-S2b (SE-06) Rung-1 guards (< 5s, no Docker / Chromium):
 *   - hosted `send` admits every wire hop (broker, prove, followed redirects) at the run's shared origin quiesce
 *     barrier (`broker.quiesce.hosted_admitted`) and refuses nothing after a clean run;
 *   - the WireTap clears a cookie the broker jar just deleted from the mirrored Playwright context;
 *   - a persona auth-epoch rotation on the run-keyed custody feed retires pooled contexts (idle: closed; leased:
 *     `clearCookies()` now, retired on release) and the next visit mints a context under the new epoch key;
 *   - `seededPoolKey` carries the auth epoch after `::seed:` so stale-seed retirement covers auth rotation.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { after, describe, test } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { seededPoolKey } from '../src/server/boundary/browser/session-seed.ts'
import {
  interceptBrowserRequest,
  jarDeletedMirrorCookieNames,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { personaAuthHealthFeed } from '../src/server/boundary/transport/persona-auth-custody.ts'
import type {
  BrokerExchangeResult,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

describe('SE-06 hosted quiesce admission', () => {
  test('every hosted wire hop is admitted at the shared run barrier (hosted_admitted)', async () => {
    const srv = createServer((req, res) => {
      req.resume()
      if (req.url === '/hop') res.writeHead(302, { location: '/landed' }).end()
      else res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
    const address = srv.address()
    assert.ok(address && typeof address === 'object')
    const rt = createKovoScanRuntime({
      target: `http://127.0.0.1:${address.port}`,
      browserMode: { kind: 'unavailable', reason: 'rung-1 hermetic' },
    })
    disposers.push(() => rt.dispose())

    await rt.broker.send('anonymous', { method: 'GET', url: '/read' })
    await rt.broker.send('anonymous', { method: 'POST', url: '/write', body: '{}' })
    await rt.broker.send('anonymous', { method: 'GET', url: '/hop' })
    const counters = rt.counters()
    assert.equal(counters['broker.quiesce.hosted_admitted'], 4, 'read + mutation + 2 redirect hops')
    assert.equal(counters['broker.quiesce.hosted_refused'], undefined)
    assert.equal(counters['broker.exchanges'], 4)
  })
})

function cookieExchange(setCookies: BrokerExchangeResult['setCookies']): BrokerExchangeResult {
  return {
    origin: 'https://app.fixture.test',
    finalOrigin: 'https://app.fixture.test',
    redirectOrigins: [],
    method: 'POST',
    pathAndQuery: '/logout-preview',
    personaHandle: 'member',
    status: 200,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    setCookies,
    bodyPreview: '{}',
    body: '{}',
    bodySha256: '',
    bodyBytes: 2,
    bodyTruncated: false,
    durationMs: 1,
  } as unknown as BrokerExchangeResult
}

describe('SE-06 WireTap jar-deleted cookie sync', () => {
  test('pure: only non-HttpOnly names the jar no longer mirrors are cleared', () => {
    const touched = [
      { name: 'xsrf', httpOnly: false },
      { name: 'theme', httpOnly: false },
      { name: 'sid', httpOnly: true },
      { name: 'xsrf', httpOnly: false },
    ]
    assert.deepEqual(jarDeletedMirrorCookieNames(touched, [{ name: 'theme' }]), ['xsrf'])
  })

  test('a jar-rotating exchange clears the deleted cookie on the mirrored context', async () => {
    const origin = 'https://app.fixture.test'
    const cleared: Array<{ name: string } | undefined> = []
    const added: string[] = []
    const context = {
      addInitScript: async () => undefined,
      route: async () => undefined,
      addCookies: async (cookies: Array<{ name: string }>) =>
        void added.push(...cookies.map(c => c.name)),
      clearCookies: async (filter?: { name: string }) => void cleared.push(filter),
    }
    const broker = {
      executeHttp: async () =>
        cookieExchange([
          { name: 'xsrf', secure: true, httpOnly: false, sameSite: null },
          { name: 'theme', secure: true, httpOnly: false, sameSite: null },
        ]),
      sessionCookiesForBrowser: () => [
        {
          name: 'theme',
          value: 'dark-mode',
          domain: 'app.fixture.test',
          path: '/',
          secure: true,
          httpOnly: false,
          sameSite: 'Lax',
        },
      ],
    } as unknown as RequestBroker
    const site: WireTapSite = {
      broker,
      grant: makeLabGrant(origin, { tier: 2, allowLocalLab: false }),
      tier: 2,
      allowLocalLab: false,
      assetScope: undefined,
      pageOrigin: origin,
      persona: 'member',
      brokerScope: { runId: 'se06-run' },
      secrets: [],
      timeoutMs: 2_000,
      signal: AbortSignal.timeout(4_000),
      xhrBodyBudget: { chars: 0 },
      harvestMode: 'safe_interactive',
      onDenied: () => undefined,
      onRecord: () => undefined,
    }
    let fulfilled = 0
    const route: WireTapRoute = {
      request: () => ({
        url: () => `${origin}/api/prefs`,
        method: () => 'POST',
        headers: () => ({ 'content-type': 'application/json' }),
        postData: () => '{"theme":"dark"}',
        resourceType: () => 'fetch',
      }),
      abort: async () => assert.fail('the exchange must be fulfilled, not aborted'),
      fulfill: async () => void (fulfilled += 1),
    }
    await interceptBrowserRequest(route, context, wireTapDeps, site)
    assert.equal(fulfilled, 1)
    assert.deepEqual(cleared, [{ name: 'xsrf' }], 'jar-deleted cookie cleared from the page')
    assert.deepEqual(added, ['theme'], 'live jar cookie still mirrored')
  })
})

describe('SE-06 pooled auth epoch rotation', () => {
  test('seededPoolKey: auth epoch rides after ::seed: so stale-seed retirement covers it', () => {
    const base = 'run-1::persona:member::https://app.fixture.test'
    const k0 = seededPoolKey(base, null, 'https://app.fixture.test', 0).key
    const k1 = seededPoolKey(base, null, 'https://app.fixture.test', 1).key
    assert.notEqual(k0, k1)
    const prefix = (key: string) => key.slice(0, key.lastIndexOf('::seed:') + '::seed:'.length)
    assert.equal(prefix(k0), prefix(k1))
    assert.match(k1, /:auth:1$/)
  })

  test('a custody heal retires idle + leased contexts and the next visit uses the new epoch', async t => {
    const ORIGIN = 'https://app.fixture.test'
    const runId = 'se06-pool-run'
    const contexts: FakeContext[] = []
    let onEvaluate: (() => void) | null = null
    class FakePage {
      on(): void {}
      async goto(): Promise<{ status(): number }> {
        return { status: () => 200 }
      }
      async waitForTimeout(): Promise<void> {}
      async waitForLoadState(): Promise<void> {}
      url(): string {
        return `${ORIGIN}/app`
      }
      async title(): Promise<string> {
        return 'fixture'
      }
      async evaluate<T>(): Promise<T> {
        onEvaluate?.()
        return {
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
        } as T
      }
      async close(): Promise<void> {}
    }
    class FakeContext {
      closed = false
      clears = 0
      async addInitScript(): Promise<void> {}
      async route(): Promise<void> {}
      async newPage(): Promise<FakePage> {
        return new FakePage()
      }
      async clearCookies(): Promise<void> {
        this.clears += 1
      }
      async close(): Promise<void> {
        this.closed = true
      }
    }
    const fakeBrowser = {
      isConnected: () => true,
      on: () => undefined,
      off: () => undefined,
      newContext: async () => {
        const context = new FakeContext()
        contexts.push(context)
        return context
      },
      close: async () => undefined,
    }
    const scoped = new ScopedBrowser(
      {
        sessionCookiesForBrowser: () => [],
        getRegisteredSecrets: () => [],
        getStorage: () => undefined,
      } as unknown as RequestBroker,
      {
        captureWebSockets: false,
        launchBrowser: async () => fakeBrowser as unknown as PlaywrightBrowserLike,
      },
    )
    t.after(() => scoped.close())
    const grant = makeLabGrant(ORIGIN, { tier: 2, allowLocalLab: false })
    const visit = () =>
      scoped.visitPages(
        [
          {
            origin: ORIGIN,
            pathAndQuery: '/app',
            runId,
            persona: 'member',
            waitForNetworkIdle: false,
          },
        ],
        grant,
        AbortSignal.timeout(4_000),
      )
    const heal = (generation: number) =>
      personaAuthHealthFeed.publish(runId, {
        kind: 'healed',
        persona: 'member',
        generation,
        via: 'remint',
      })

    await visit()
    assert.equal(contexts.length, 1)
    heal(1)
    await new Promise<void>(resolve => setImmediate(resolve))
    assert.equal(contexts[0]!.closed, true, 'idle context minted under epoch 0 is retired')

    // Rotation while leased: cookies cleared at once, context retired when the lease releases.
    onEvaluate = () => {
      onEvaluate = null
      heal(2)
    }
    await visit()
    assert.equal(contexts.length, 2, 'epoch-1 visit minted a fresh context')
    assert.equal(contexts[1]!.clears, 1, 'leased context cleared its mirrored cookies on rotation')
    await new Promise<void>(resolve => setImmediate(resolve))
    assert.equal(contexts[1]!.closed, true, 'leased context retired on release')
    heal(2)
    await visit()
    assert.equal(
      contexts.length,
      3,
      'epoch-2 visit minted a fresh context; a replayed generation is ignored',
    )

    await scoped.releaseRun(runId)
    const epochs = (scoped as unknown as { runAuthEpochs: Map<string, unknown> }).runAuthEpochs
    assert.equal(epochs.size, 0, 'releaseRun drops the run subscription (R7)')
  })
})
