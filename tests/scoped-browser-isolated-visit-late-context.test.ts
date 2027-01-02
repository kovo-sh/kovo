/**
 * `systemic-d1c14f27d1` (row ad41959a0): an abort that lands while `runIsolatedVisit` is still waiting on Chromium for
 * its context or page used to run the visit teardown before the resource existed, so the late context leaked one
 * pooled-Chromium context per aborted visit. Through `acquireUnderSignal` the late resource is closed exactly once, the
 * real loopback proxy listener is released, and the visit rejects with the caller's abort reason. Real `ScopedBrowser`
 * host + `RequestBroker`; only the Chromium launch outer edge (`launchBrowser`) is faked (no Chromium).
 */
import assert from 'node:assert/strict'
import { connect } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { setImmediate as tick } from 'node:timers/promises'

import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { realGrant } from './helpers/real-grant.ts'

const TARGET = 'https://target.localhost'

interface Ledger {
  /** Loopback proxy ports the real host handed Chromium (`proxy.server` of each new context). */
  proxyPorts: number[]
  contextsOpened: number
  contextsClosed: number
  pagesOpened: number
  pagesClosed: number
}

/** A structural object whose every unknown member is an async no-op (never a thenable). */
function permissive<T extends object>(known: T): T {
  return new Proxy(known, {
    get: (target, key) => {
      if (key in target) return target[key as keyof T]
      if (key === 'then') return undefined
      return async () => undefined
    },
  })
}

/** Chromium hands the resource back only after the visit teardown already ran (the leak window under test). */
async function late<T>(controller: AbortController, value: T): Promise<T> {
  controller.abort(new Error('visit aborted'))
  for (let i = 0; i < 5; i++) await tick()
  return value
}

/** Outer-edge Chromium fake (the `launchBrowser` boundary): it answers late at `lateAt` and records its proxy. */
function lateChromium(
  lateAt: 'context' | 'page',
  controller: AbortController,
  ledger: Ledger,
): PlaywrightBrowserLike {
  const page = permissive({
    close: async () => void ledger.pagesClosed++,
    on: () => undefined,
  })
  const context = permissive({
    close: async () => void ledger.contextsClosed++,
    on: () => undefined,
    newPage: async () => {
      ledger.pagesOpened++
      return lateAt === 'page' ? await late(controller, page) : page
    },
  })
  return {
    isConnected: () => true,
    close: async () => undefined,
    newContext: async options => {
      ledger.contextsOpened++
      const proxy = (options as { proxy: { server: string } }).proxy
      ledger.proxyPorts.push(Number(new URL(proxy.server).port))
      const opened = context as never
      return lateAt === 'context' ? await late(controller, opened) : opened
    },
  }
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

const GRANT = (t: TestContext) => realGrant(t, { origins: [TARGET] }).grant

async function visitAbortedAt(t: TestContext, lateAt: 'context' | 'page'): Promise<Ledger> {
  const ledger: Ledger = {
    proxyPorts: [],
    contextsOpened: 0,
    contextsClosed: 0,
    pagesOpened: 0,
    pagesClosed: 0,
  }
  const controller = new AbortController()
  const broker = new RequestBroker()
  const scoped = new ScopedBrowser(broker, {
    launchBrowser: async () => lateChromium(lateAt, controller, ledger),
  })
  try {
    await assert.rejects(
      scoped.visitPage(
        {
          runId: null,
          universe: CANONICAL_LOGIN,
          requestGuard: UNGUARDED_REQUESTS,
          origin: TARGET,
          pathAndQuery: '/app',
        },
        GRANT(t),
        controller.signal,
      ),
      /visit aborted/,
      'the visit rejects with the caller abort reason',
    )
  } finally {
    await scoped.close()
    broker.closeTransport()
  }
  return ledger
}

/** The visit's one real loopback proxy listener is released (its port no longer accepts connections). */
async function assertProxyReleased(ledger: Ledger): Promise<void> {
  assert.equal(ledger.proxyPorts.length, 1, 'exactly one loopback proxy reached Chromium')
  const [port] = ledger.proxyPorts
  assert.ok(port !== undefined && port > 0)
  assert.equal(await portAcceptsConnections(port), false, 'the loopback proxy listener is released')
}

describe('runIsolatedVisit: a resource that arrives after the abort is closed (ad41959a0)', () => {
  test('a late context is closed exactly once and the loopback proxy is released', async t => {
    const ledger = await visitAbortedAt(t, 'context')
    assert.equal(ledger.contextsOpened, 1)
    assert.equal(ledger.contextsClosed, 1, 'the late context is closed exactly once')
    assert.equal(ledger.pagesOpened, 0, 'an aborted visit never opens a page')
    await assertProxyReleased(ledger)
  })

  test('a late page is closed exactly once, with its context and the proxy', async t => {
    const ledger = await visitAbortedAt(t, 'page')
    assert.equal(ledger.pagesOpened, 1)
    assert.equal(ledger.pagesClosed, 1, 'the late page is closed exactly once')
    assert.equal(ledger.contextsClosed, 1, 'the context is closed exactly once')
    await assertProxyReleased(ledger)
  })
})
