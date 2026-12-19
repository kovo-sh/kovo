/**
 * `systemic-d1c14f27d1` (row ad41959a0): an abort that lands while `runIsolatedVisit` is still waiting on Chromium for
 * its context or page used to run the visit teardown before the resource existed, so the late context leaked one
 * pooled-Chromium context per aborted visit. Through `acquireUnderSignal` the late resource is closed exactly once, the
 * loopback proxy exactly once, and the visit rejects with the caller's abort reason. Hermetic fakes (no Chromium).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { setImmediate as tick } from 'node:timers/promises'

import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { runIsolatedVisit } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'

const TARGET = 'https://target.example'

interface Ledger {
  proxiesClosed: number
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

function abortingHost(
  lateAt: 'context' | 'page',
  controller: AbortController,
  ledger: Ledger,
): { host: IsolatedBrowserHost; scoped: ScopedBrowser } {
  const broker = {
    sessionCookiesForBrowser: () => [],
    getRegisteredSecrets: () => [],
    getStorage: () => undefined,
  } as unknown as RequestBroker
  const scoped = new ScopedBrowser(broker, {
    launchBrowser: async () => {
      throw new Error('the fake host never launches Chromium')
    },
  })
  const base = (scoped as unknown as { isolatedHost(): IsolatedBrowserHost }).isolatedHost()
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
  const host: IsolatedBrowserHost = {
    ...base,
    createVisitLoopbackProxy: async () =>
      ({
        proxyConfig: { server: 'http://127.0.0.1:9', username: 'u', password: 'p' },
        close: async () => void ledger.proxiesClosed++,
      }) as unknown as Awaited<ReturnType<IsolatedBrowserHost['createVisitLoopbackProxy']>>,
    newContext: async () => {
      ledger.contextsOpened++
      const opened = context as unknown as Awaited<ReturnType<IsolatedBrowserHost['newContext']>>
      return lateAt === 'context' ? await late(controller, opened) : opened
    },
  }
  return { host, scoped }
}

const GRANT = {
  canRead: (origin: string) => origin === TARGET,
  audit: () => undefined,
  allowLocalLab: false,
  tier: 3,
} as Grant

async function visitAbortedAt(lateAt: 'context' | 'page'): Promise<Ledger> {
  const ledger: Ledger = {
    proxiesClosed: 0,
    contextsOpened: 0,
    contextsClosed: 0,
    pagesOpened: 0,
    pagesClosed: 0,
  }
  const controller = new AbortController()
  const { host, scoped } = abortingHost(lateAt, controller, ledger)
  try {
    await assert.rejects(
      runIsolatedVisit(
        host,
        { requestGuard: UNGUARDED_REQUESTS, origin: TARGET, pathAndQuery: '/app' },
        GRANT,
        controller.signal,
      ),
      /visit aborted/,
      'the visit rejects with the caller abort reason',
    )
  } finally {
    await scoped.close()
  }
  return ledger
}

describe('runIsolatedVisit: a resource that arrives after the abort is closed (ad41959a0)', () => {
  test('a late context is closed exactly once and the loopback proxy exactly once', async () => {
    const ledger = await visitAbortedAt('context')
    assert.equal(ledger.contextsOpened, 1)
    assert.equal(ledger.contextsClosed, 1, 'the late context is closed exactly once')
    assert.equal(ledger.proxiesClosed, 1, 'the loopback proxy is closed exactly once')
    assert.equal(ledger.pagesOpened, 0, 'an aborted visit never opens a page')
  })

  test('a late page is closed exactly once, with its context and the proxy', async () => {
    const ledger = await visitAbortedAt('page')
    assert.equal(ledger.pagesOpened, 1)
    assert.equal(ledger.pagesClosed, 1, 'the late page is closed exactly once')
    assert.equal(ledger.contextsClosed, 1, 'the context is closed exactly once')
    assert.equal(ledger.proxiesClosed, 1, 'the loopback proxy is closed exactly once')
  })
})
