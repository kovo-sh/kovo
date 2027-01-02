/**
 * Regression (post-merge review pmr-89bc5d855afe): the isolated visit must bound the C-8 callback settle by the
 * visit deadline. A wedged host frame-tree read leaves an origin read in flight forever; the settle drain only stops
 * when its signal aborts, so the visit has to hand `settle` its own deadline (caller signal + timeout).
 *
 * Real `ScopedBrowser` host, real `RequestBroker` and the real C-8 attestor; only the Chromium outer edge is faked
 * (`launchBrowser` -> `FakeCdpBrowserPage`, whose host CDP `Page.getFrameTree` read is held open).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../src/server/boundary/browser/scoped-browser-attestor.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type {
  PlaywrightBrowserLike,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { FakeCdpBrowserPage } from './helpers/scoped-browser-port-fake.ts'
import { realGrant } from './helpers/real-grant.ts'

const TARGET = 'https://target.localhost'
const NONCE = 'settle-deadline-nonce-7f3a9c'

function makeGrant(t: TestContext): Grant {
  return realGrant(t, { origins: [TARGET] }).grant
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

/**
 * Chromium outer edge: the page is a `FakeCdpBrowserPage`. On navigation the page calls the C-8 binding while the host
 * frame-tree read is held forever (the wedged origin read), then the caller gives up. A closed page rejects every
 * evaluate, as Playwright does once the target is gone.
 */
function wedgedChromium(fake: FakeCdpBrowserPage, caller: AbortController): PlaywrightBrowserLike {
  const real = fake.page()
  let closed = false
  const page = permissive({
    ...real,
    close: async () => {
      closed = true
    },
    evaluate: async (fn: never, arg?: unknown) => {
      if (closed) throw new Error('Target page, context or browser has been closed')
      return await real.evaluate(fn, arg)
    },
    goto: async () => {
      fake.holdFrameTree()
      fake.run('main', `${KOVO_EXECUTION_ATTESTATION_BINDING}(${JSON.stringify(NONCE)})`)
      setTimeout(() => caller.abort(new Error('caller gave up mid-settle')), 20)
      return null
    },
  }) as PlaywrightPage
  const context = permissive({ newPage: async () => page, on: () => undefined })
  return {
    isConnected: () => true,
    close: async () => undefined,
    newContext: async () => context as never,
  }
}

describe('isolated visit bounds the callback settle by its deadline', () => {
  test('a wedged host frame-tree read never holds the visit past the caller abort', async t => {
    const fake = new FakeCdpBrowserPage({ url: `${TARGET}/app`, securityOrigin: TARGET })
    const caller = new AbortController()
    const broker = new RequestBroker()
    t.after(() => broker.closeTransport())
    const scoped = new ScopedBrowser(broker, {
      launchBrowser: async () => wedgedChromium(fake, caller),
    })
    t.after(() => scoped.close())
    await assert.rejects(
      scoped.visitPage(
        {
          runId: null,
          universe: CANONICAL_LOGIN,
          requestGuard: UNGUARDED_REQUESTS,
          origin: TARGET,
          pathAndQuery: '/app',
          waitAfterLoadMs: 0,
          attestationNonce: NONCE,
        },
        makeGrant(t),
        caller.signal,
      ),
    )
    assert.equal(caller.signal.aborted, true, 'the visit ended only once the caller gave up')
    assert.ok(
      fake.sent.includes('Page.getFrameTree'),
      'the attested call left a host frame-tree read in flight (never answered)',
    )
  })
})
