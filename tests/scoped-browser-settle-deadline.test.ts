/**
 * Regression (post-merge review pmr-89bc5d855afe): the isolated visit must bound the C-8 short-alias settle by the
 * visit deadline. A wedged host frame-tree read leaves an origin read in flight forever; the settle drain only stops
 * when its signal aborts, so the visit has to hand `settleShortBinding` its own deadline (caller signal + timeout).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { runIsolatedVisit } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type {
  IsolatedBrowserHost,
  ShortAliasHostExecutionAttestor,
} from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'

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

function fakeChromium() {
  const page = permissive({
    on: () => undefined,
    goto: async () => null,
    waitForTimeout: async () => undefined,
    evaluate: async () => {
      throw new Error('page closed')
    },
  })
  const context = permissive({ newPage: async () => page, on: () => undefined })
  return permissive({ newContext: async () => context, contexts: () => [context] })
}

describe('isolated visit bounds the short-alias settle by its deadline', () => {
  test('settleShortBinding receives the visit deadline, which aborts with the caller signal', async t => {
    const scoped = new ScopedBrowser(makeBroker(), {
      launchBrowser: async () => fakeChromium() as never,
    })
    t.after(() => scoped.close())
    const base = (scoped as unknown as { isolatedHost(): IsolatedBrowserHost }).isolatedHost()
    const caller = new AbortController()
    const settleSignals: AbortSignal[] = []
    const host: IsolatedBrowserHost = {
      ...base,
      helpers: {
        ...base.helpers,
        createHostExecutionAttestor: options => {
          const real = base.helpers.createHostExecutionAttestor(options)
          const spy: ShortAliasHostExecutionAttestor = {
            ...real,
            attachToPage: async () => true,
            // A wedged origin-read drain: it ends only when the deadline it was handed aborts.
            settleShortBinding: async (_page, signal) => {
              settleSignals.push(signal)
              caller.abort(new Error('caller gave up mid-settle'))
              if (!signal.aborted) {
                await new Promise(resolve =>
                  signal.addEventListener('abort', resolve, { once: true }),
                )
              }
            },
          }
          return spy
        },
      },
    }
    await assert.rejects(
      runIsolatedVisit(
        host,
        {
          requestGuard: UNGUARDED_REQUESTS,
          origin: TARGET,
          pathAndQuery: '/app',
          waitAfterLoadMs: 0,
        },
        makeGrant(),
        caller.signal,
      ),
    )
    assert.equal(settleSignals.length, 1, 'the visit reaches the C-8 settle exactly once')
    const [signal] = settleSignals
    assert.ok(signal instanceof AbortSignal, 'settle is handed the visit deadline')
    assert.equal(
      signal.aborted,
      true,
      'the deadline aborted with the caller signal and ended the drain',
    )
  })
})
