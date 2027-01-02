/**
 * Abort-safe browser resource custody (`browser-resource-custody.ts`, `systemic-d1c14f27d1` + addendum b91d56d4b):
 * `acquireUnderSignal` disposes a resource that arrives after its signal aborted and adopts one that arrives under a
 * live signal; `disposeBounded` settles a wedged or failing teardown step within the registered ceiling, never
 * silently; and the three cross-site origin sites (`openCrossSiteLiveOrigin`, `ScopedBrowser.openCrossSiteOrigin`,
 * `kovoCrossSiteApi`) never leak an origin opened under an abort / close / parked routes call. Hermetic (no Chromium;
 * the cross-site origin server runs on loopback only).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { setImmediate as tick } from 'node:timers/promises'

import {
  acquireUnderSignal,
  disposeBounded,
} from '../src/server/boundary/browser/browser-resource-custody.ts'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { PlaywrightBrowser } from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { BROWSER_TEARDOWN_STEP_DEADLINE_MS } from '../src/server/run-safety-budgets.ts'
import {
  kovoCrossSiteApi,
  type KovoCrossSiteDeps,
} from '../src/server/verify/coding-prove/prove-cross-site.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TARGET = 'http://127.0.0.1:9'

/** Collect the process warnings emitted while `run` executes. */
async function warningsDuring(run: () => Promise<void>): Promise<string[]> {
  const seen: string[] = []
  const onWarning = (w: Error & { code?: string }): void => void seen.push(w.code ?? w.name)
  process.on('warning', onWarning)
  try {
    await run()
    // `process.emitWarning` dispatches on the next tick.
    await tick()
  } finally {
    process.off('warning', onWarning)
  }
  return seen
}

describe('acquireUnderSignal', () => {
  test('a resource that arrives after the abort is disposed once, never adopted, and the call rejects', async () => {
    const controller = new AbortController()
    const ledger = { adopted: 0, disposed: 0 }
    await assert.rejects(
      acquireUnderSignal(controller.signal, {
        acquire: async () => {
          controller.abort(new Error('owner aborted'))
          return 'ctx'
        },
        adopt: () => void ledger.adopted++,
        dispose: async () => void ledger.disposed++,
      }),
      /owner aborted/,
    )
    assert.deepEqual(ledger, { adopted: 0, disposed: 1 })
  })

  test('an already-aborted signal opens nothing', async () => {
    const controller = new AbortController()
    controller.abort(new Error('owner aborted'))
    let opened = 0
    await assert.rejects(
      acquireUnderSignal(controller.signal, {
        acquire: async () => void opened++,
        adopt: () => assert.fail('never adopted'),
        dispose: async () => assert.fail('never disposed'),
      }),
      /owner aborted/,
    )
    assert.equal(opened, 0)
  })

  test('a resource under a live signal is adopted before the call returns', async () => {
    let adopted: string | null = null
    const resource = await acquireUnderSignal(new AbortController().signal, {
      acquire: async () => 'page',
      adopt: r => {
        adopted = r
      },
      dispose: async () => assert.fail('never disposed'),
    })
    assert.equal(resource, 'page')
    assert.equal(adopted, 'page')
  })
})

describe('disposeBounded', () => {
  test('a wedged step is abandoned at the registered ceiling with a timeout warning', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const warnings = await warningsDuring(async () => {
      const settled = disposeBounded('wedged context', () => new Promise<never>(() => undefined))
      t.mock.timers.tick(BROWSER_TEARDOWN_STEP_DEADLINE_MS)
      await settled
    })
    assert.deepEqual(warnings, ['KOVO_BROWSER_TEARDOWN_TIMEOUT'])
  })

  test('a failing step (sync or async) warns and never rejects', async () => {
    const warnings = await warningsDuring(async () => {
      await disposeBounded('rejecting proxy', async () => {
        throw new Error('close failed')
      })
      await disposeBounded('throwing proxy', () => {
        throw new Error('close threw')
      })
    })
    assert.deepEqual(warnings, ['KOVO_BROWSER_TEARDOWN_FAILED', 'KOVO_BROWSER_TEARDOWN_FAILED'])
  })
})

const GRANT = (t: TestContext) => realGrant(t, { origins: [TARGET] }).grant

describe('cross-site origin sites (addendum b91d56d4b)', () => {
  test('openCrossSiteLiveOrigin: a browser that launches after the abort is closed, never returned', async t => {
    const controller = new AbortController()
    let browserCloses = 0
    const browser = { close: async () => void browserCloses++ } as unknown as PlaywrightBrowser
    await assert.rejects(
      openCrossSiteLiveOrigin(
        {
          targetOrigin: TARGET,
          universe: CANONICAL_LOGIN,
          cookieSource: { kind: 'persona_baseline' },
          upstreams: new Map(),
          custody: { kind: 'read_only' },
          signal: controller.signal,
        },
        GRANT(t),
        new RequestBroker(),
        async () => {
          controller.abort(new Error('origin aborted'))
          for (let i = 0; i < 5; i++) await tick()
          return browser
        },
      ),
      /origin aborted/,
    )
    assert.equal(browserCloses, 1, 'the late browser is closed exactly once')
  })

  test('ScopedBrowser.openCrossSiteOrigin: close() during the open aborts it and settles', async t => {
    const scoped = new ScopedBrowser({} as RequestBroker, {
      launchBrowser: async () => {
        throw new Error('the pooled Chromium is never launched')
      },
    })
    const opening = scoped.openCrossSiteOrigin(
      {
        targetOrigin: TARGET,
        universe: CANONICAL_LOGIN,
        cookieSource: { kind: 'persona_baseline' },
        upstreams: new Map(),
        custody: { kind: 'read_only' },
        signal: new AbortController().signal,
      },
      GRANT(t),
    )
    await scoped.close()
    await assert.rejects(opening, /ScopedBrowser was closed/)
  })

  test('kovoCrossSiteApi: the origin closer is registered before a parked routes function settles', async () => {
    let originCloses = 0
    const closers: Array<() => Promise<void>> = []
    const crossSite = kovoCrossSiteApi({
      gate: <T>(op: () => Promise<T>) => op(),
      callScript: () => new Promise<never>(() => undefined),
      onCounter: undefined,
      port: {
        kind: 'bound',
        open: async () => ({
          kind: 'open',
          origin: 'http://kovo-xs-0.invalid',
          targetOrigin: TARGET,
          setRoutes: () => undefined,
          requests: () => [],
          onRequest: () => () => undefined,
          newPage: async () => assert.fail('no page is opened'),
          close: async () => void originCloses++,
        }),
      },
      targetOrigin: TARGET,
      allowedOrigins: [],
      hasPersona: () => false,
      custody: {
        resolveUrl: (u: string) => u,
        resolveText: (t: string) => t,
        resolveMatcher: (t: string) => ({ hostMatcher: t }),
      },
      mask: (t: string) => t,
      secrets: {},
      signal: new AbortController().signal,
      emitCounter: () => undefined,
      onOriginOpened: (close: () => Promise<void>) => void closers.push(close),
      onPageOpened: () => undefined,
    } as unknown as KovoCrossSiteDeps)
    void crossSite(() => ({}))
    for (let i = 0; i < 5; i++) await tick()
    assert.equal(closers.length, 1, 'the round owns the closer while the routes call is parked')
    await closers[0]!()
    assert.equal(originCloses, 1, 'the round teardown closes the origin')
  })
})
