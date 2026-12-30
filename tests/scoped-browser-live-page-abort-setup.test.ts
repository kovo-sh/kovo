/**
 * `systemic-50857feb46`: an abort that lands while `openIsolatedLivePage` is still setting up (the loopback proxy, the
 * hardened context, the context guards) never opens a page, never leaks the proxy / context / arm jar, and rejects with
 * the caller's abort reason. Hermetic fakes (no Chromium, no network), well under 5s.
 */
import { createSubresourcePinStore } from '../src/server/boundary/browser/passive-subresource-gate.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import assert from 'node:assert/strict'
import { setImmediate as tick } from 'node:timers/promises'
import { describe, test } from 'node:test'

import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { openIsolatedLivePage } from '../src/server/boundary/browser/scoped-browser-live-page.ts'
import type { LivePageRequest } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'

const APP = 'https://app.example'

interface Ledger {
  proxyClosed: number
  jarsReleased: number
  contextsOpened: number
  contextsClosed: number
  pagesOpened: number
}

type Stage = 'proxy' | 'context' | 'context-late' | 'guards'

/** A host whose setup step `abortAt` aborts the lease signal mid-`await` (the race under test). */
function abortingHost(
  abortAt: Stage,
  controller: AbortController,
  ledger: Ledger,
): IsolatedBrowserHost {
  const context = {
    on: () => undefined,
    clearCookies: async () => undefined,
    close: async () => void ledger.contextsClosed++,
    newPage: async () => {
      ledger.pagesOpened++
      throw new Error('an aborted lease must never open its root page')
    },
    addInitScript: async () => {
      if (abortAt === 'guards') controller.abort(new Error('lease aborted'))
    },
    exposeBinding: async () => undefined,
    route: async () => undefined,
    routeWebSocket: async () => undefined,
  }
  return {
    broker: {
      getStorage: () => undefined,
      getRegisteredSecrets: () => [],
      resolveJarKey: () => ({ runId: 'run-abort' }),
      releaseRoundSessionJar: () => void ledger.jarsReleased++,
    },
    options: {},
    helpers: { hasDestructiveInput: () => false },
    assetScopeFor: () => undefined,
    subresourcePins: createSubresourcePinStore(),
    createVisitLoopbackProxy: async () => {
      if (abortAt === 'proxy') controller.abort(new Error('lease aborted'))
      return {
        proxyConfig: { server: 'http://127.0.0.1:9', username: 'u', password: 'p' },
        close: async () => void ledger.proxyClosed++,
      }
    },
    newContext: async () => {
      ledger.contextsOpened++
      if (abortAt === 'context' || abortAt === 'context-late') {
        controller.abort(new Error('lease aborted'))
        // `context-late`: the teardown runs to completion before Chromium hands the context back.
        if (abortAt === 'context-late') for (let i = 0; i < 5; i++) await tick()
      }
      return context
    },
  } as unknown as IsolatedBrowserHost
}

const REQ: LivePageRequest = {
  persona: null,
  runId: 'run-abort',
  universe: CANONICAL_LOGIN,
  quiesceOf: HOP_LEASE_ONLY,
  requestGuard: UNGUARDED_REQUESTS,
  dialogNonces: () => [],
  onExchange: null,
  scrub: text => text,
  entry: { kind: 'navigate' },
  jar: { jar: 'lease' },
  ...PLAIN_LIVE_PAGE,
}

const GRANT = {
  canRead: (o: string) => o === APP,
  audit: () => undefined,
  scopePolicy: { mode: 'staging_isolated', targetOrigins: [APP], runId: 'run-abort' },
  secrets: [],
} as unknown as Grant

async function openAbortedAt(abortAt: Stage): Promise<Ledger> {
  const ledger: Ledger = {
    proxyClosed: 0,
    jarsReleased: 0,
    contextsOpened: 0,
    contextsClosed: 0,
    pagesOpened: 0,
  }
  const controller = new AbortController()
  await assert.rejects(
    openIsolatedLivePage(abortingHost(abortAt, controller, ledger), REQ, GRANT, controller.signal),
    /lease aborted/,
    'the lease rejects with the caller abort reason',
  )
  assert.equal(ledger.pagesOpened, 0, 'an aborted lease never opens its root page')
  assert.equal(ledger.proxyClosed, 1, 'the loopback proxy is closed exactly once')
  assert.equal(ledger.jarsReleased, 1, "the arm's lease jar is released exactly once")
  assert.equal(
    ledger.contextsClosed,
    ledger.contextsOpened,
    'every opened context is closed exactly once',
  )
  return ledger
}

describe('openIsolatedLivePage: abort during setup (systemic-50857feb46)', () => {
  test('an already-aborted signal fails fast before any setup', async () => {
    const ledger: Ledger = {
      proxyClosed: 0,
      jarsReleased: 0,
      contextsOpened: 0,
      contextsClosed: 0,
      pagesOpened: 0,
    }
    const controller = new AbortController()
    controller.abort(new Error('lease aborted'))
    await assert.rejects(
      openIsolatedLivePage(
        abortingHost('proxy', controller, ledger),
        REQ,
        GRANT,
        controller.signal,
      ),
      /lease aborted/,
    )
    assert.deepEqual(ledger, {
      proxyClosed: 0,
      jarsReleased: 0,
      contextsOpened: 0,
      contextsClosed: 0,
      pagesOpened: 0,
    })
  })

  test('an abort during the proxy setup `await` closes the proxy and never opens a context', async () => {
    const ledger = await openAbortedAt('proxy')
    assert.equal(ledger.contextsOpened, 0)
  })

  test('an abort during `newContext` closes the context once', async () => {
    const ledger = await openAbortedAt('context')
    assert.equal(ledger.contextsOpened, 1)
  })

  test('a context that resolves after the teardown finished is closed by its opener', async () => {
    const ledger = await openAbortedAt('context-late')
    assert.equal(ledger.contextsOpened, 1)
  })

  test('an abort during the context guards never reaches `newPage`', async () => {
    const ledger = await openAbortedAt('guards')
    assert.equal(ledger.contextsOpened, 1)
  })
})
