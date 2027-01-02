/**
 * Regression: an isolated visit creates its per-visit loopback proxy before Chromium launches. A launch
 * rejection (missing binary, timeout, resource limit) must still close that proxy listener — otherwise every failed
 * launch leaks a listening socket plus captured proxy policy state for the lifetime of the process.
 *
 * The same holds for an armed visit whose Chromium stops answering: every teardown step, the popup watch's included, is
 * given up at its ceiling, so the visit settles and its proxy is released.
 */
import assert from 'node:assert/strict'
import { connect } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { runIsolatedVisit } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type {
  PlaywrightBrowserLike,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { BROWSER_TEARDOWN_STEP_DEADLINE_MS } from '../src/server/run-safety-budgets.ts'
import { FakeCdpBrowserPage } from './helpers/scoped-browser-port-fake.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { realGrant } from './helpers/real-grant.ts'

const TARGET = 'https://target.example'

function makeGrant(t: TestContext): Grant {
  return realGrant(t, { environment: 'public', origins: [TARGET] }).grant
}

/** Real ScopedBrowser host over a faked launcher; records every real loopback proxy it creates. */
function makeRecordingHost(
  broker: RequestBroker,
  launchBrowser: () => Promise<PlaywrightBrowserLike>,
) {
  const scoped = new ScopedBrowser(broker, { launchBrowser })
  const base = (scoped as unknown as { isolatedHost(): IsolatedBrowserHost }).isolatedHost()
  const proxies: Array<{ proxy: EgressLoopbackProxy; closeCalls: number }> = []
  const host: IsolatedBrowserHost = {
    ...base,
    createVisitLoopbackProxy: async params => {
      const proxy = await base.createVisitLoopbackProxy(params)
      const entry = { proxy, closeCalls: 0 }
      proxies.push(entry)
      return {
        ...proxy,
        proxyConfig: proxy.proxyConfig,
        registerContextPolicy: policy => proxy.registerContextPolicy(policy),
        updatePolicy: patch => proxy.updatePolicy(patch),
        close: async () => {
          entry.closeCalls += 1
          await proxy.close()
        },
      }
    },
  }
  return { scoped, host, proxies }
}

/** A Playwright-shaped stand-in: named members are explicit, every other method resolves to `undefined`. */
function permissive(members: Record<string, unknown>): unknown {
  return new Proxy(members, {
    get(target, prop) {
      if (prop === 'then') return undefined
      if (typeof prop === 'string' && prop in target) return target[prop]
      return async () => undefined
    },
  })
}

/** Chromium that stops answering once its page navigates: the navigation times out and no close call ever settles. */
function wedgedChromium(navigationError: Error, onWedgedCall: (call: string) => void) {
  const wedged = (call: string) => () => {
    onWedgedCall(call)
    return new Promise<never>(() => undefined)
  }
  const fake = new FakeCdpBrowserPage({ url: `${TARGET}/app`, securityOrigin: TARGET })
  const page = permissive({
    ...fake.page(),
    goto: async () => {
      throw navigationError
    },
    close: wedged('page.close'),
  }) as PlaywrightPage
  const browserSession = permissive({ on: () => undefined, detach: wedged('popup watch detach') })
  const context = permissive({
    newPage: async () => page,
    on: () => undefined,
    browser: () => ({ newBrowserCDPSession: async () => browserSession }),
    close: wedged('context.close'),
  })
  const browser: PlaywrightBrowserLike = {
    isConnected: () => true,
    close: async () => undefined,
    newContext: async () => context as never,
  }
  return browser
}

async function portAcceptsConnections(port: number): Promise<boolean> {
  return await new Promise(resolve => {
    const socket = connect({ host: '127.0.0.1', port })
    socket.once('connect', () => {
      socket.destroy()
      resolve(true)
    })
    socket.once('error', () => resolve(false))
  })
}

async function assertProxyReleased(proxies: ReturnType<typeof makeRecordingHost>['proxies']) {
  assert.equal(proxies.length, 1, 'exactly one loopback proxy is created before launch')
  const [entry] = proxies
  assert.ok(entry)
  assert.equal(
    entry.closeCalls,
    1,
    'loopback proxy is closed exactly once when the visit fails',
  )
  assert.equal(
    await portAcceptsConnections(entry.proxy.port),
    false,
    'proxy listener socket is released',
  )
}

describe('scoped browser loopback proxy cleanup on a failed visit', () => {
  test('runIsolatedVisit closes the loopback proxy and rethrows the launch error', async t => {
    const broker = new RequestBroker()
    t.after(() => broker.closeTransport())
    const launchError = new Error('chromium launch failed: executable missing')
    const { scoped, host, proxies } = makeRecordingHost(broker, async () => {
      throw launchError
    })
    t.after(() => scoped.close())
    await assert.rejects(
      runIsolatedVisit(
        host,
        { requestGuard: UNGUARDED_REQUESTS, origin: TARGET, pathAndQuery: '/app' },
        makeGrant(t),
        AbortSignal.timeout(4_000),
      ),
      err => err === launchError,
    )
    await assertProxyReleased(proxies)
  })

  test('an armed visit on a Chromium that stopped answering settles and closes its proxy', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const broker = new RequestBroker()
    t.after(() => broker.closeTransport())
    const navigationError = new Error('page.goto: Timeout exceeded')
    const calls: string[] = []
    const chromium = wedgedChromium(navigationError, call => {
      calls.push(call)
      // Each close call stays unanswered until its own teardown step reaches the ceiling.
      setImmediate(() => t.mock.timers.tick(BROWSER_TEARDOWN_STEP_DEADLINE_MS))
    })
    const { scoped, host, proxies } = makeRecordingHost(broker, async () => chromium)
    t.after(() => scoped.close())
    await assert.rejects(
      runIsolatedVisit(
        host,
        {
          requestGuard: UNGUARDED_REQUESTS,
          origin: TARGET,
          pathAndQuery: '/app',
          attestationNonce: 'wedged-teardown-nonce-5c1e8b',
        },
        makeGrant(t),
        new AbortController().signal,
      ),
      err => err === navigationError,
    )
    assert.deepEqual(calls, ['popup watch detach', 'page.close', 'context.close'])
    await assertProxyReleased(proxies)
  })
})
