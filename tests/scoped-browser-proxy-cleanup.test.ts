/**
 * Regression: an isolated visit / session creates its per-visit loopback proxy before Chromium launches. A launch
 * rejection (missing binary, timeout, resource limit) must still close that proxy listener — otherwise every failed
 * launch leaks a listening socket plus captured proxy policy state for the lifetime of the process.
 */
import assert from 'node:assert/strict'
import { connect } from 'node:net'
import { describe, test } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { runIsolatedVisit } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { runIsolatedSession } from '../src/server/boundary/browser/scoped-browser-isolated-session.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'

const TARGET = 'https://target.example'

function makeBroker(): RequestBroker {
  return {
    sessionCookiesForBrowser: () => [],
    getRegisteredSecrets: () => [],
    getStorage: () => undefined,
  } as unknown as RequestBroker
}

function makeGrant(): Grant {
  return {
    canRead: (origin: string) => origin === TARGET,
    audit: () => undefined,
    allowLocalLab: false,
    tier: 3,
  } as Grant
}

/** Real ScopedBrowser host whose launcher always rejects; records every real loopback proxy it creates. */
function makeFailingLaunchHost() {
  const launchError = new Error('chromium launch failed: executable missing')
  const scoped = new ScopedBrowser(makeBroker(), {
    launchBrowser: async () => {
      throw launchError
    },
  })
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
  return { scoped, host, proxies, launchError }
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

async function assertProxyReleased(proxies: ReturnType<typeof makeFailingLaunchHost>['proxies']) {
  assert.equal(proxies.length, 1, 'exactly one loopback proxy is created before launch')
  const [entry] = proxies
  assert.ok(entry)
  assert.equal(
    entry.closeCalls,
    1,
    'loopback proxy is closed exactly once when Chromium launch rejects',
  )
  assert.equal(
    await portAcceptsConnections(entry.proxy.port),
    false,
    'proxy listener socket is released',
  )
}

describe('scoped browser loopback proxy cleanup on launch failure', () => {
  test('runIsolatedVisit closes the loopback proxy and rethrows the launch error', async t => {
    const { scoped, host, proxies, launchError } = makeFailingLaunchHost()
    t.after(() => scoped.close())
    await assert.rejects(
      runIsolatedVisit(
        host,
        { origin: TARGET, pathAndQuery: '/app' },
        makeGrant(),
        AbortSignal.timeout(4_000),
      ),
      err => err === launchError,
    )
    await assertProxyReleased(proxies)
  })

  test('runIsolatedSession closes the loopback proxy and rethrows the launch error', async t => {
    const { scoped, host, proxies, launchError } = makeFailingLaunchHost()
    t.after(() => scoped.close())
    await assert.rejects(
      runIsolatedSession(
        host,
        [{ id: 's1', role: 'probe', origin: TARGET, pathAndQuery: '/app' }],
        makeGrant(),
        AbortSignal.timeout(4_000),
      ),
      err => err === launchError,
    )
    await assertProxyReleased(proxies)
  })
})
