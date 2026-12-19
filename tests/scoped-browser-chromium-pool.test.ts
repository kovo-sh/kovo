/**
 * Warm per-run Chromium pool (`PooledChromium`): one lazily launched process per `ScopedBrowser`, a fresh hardened
 * context per caller, crash eviction + relaunch, and idempotent teardown that reaps a launch still in flight.
 * Real-Chromium isolation / per-context proxy routing lives in `tests/ui/scoped-browser-chromium-pool.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { PooledChromium } from '../src/server/boundary/browser/scoped-browser-chromium-pool.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { scopedContextOptions } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type {
  PlaywrightBrowserLike,
  PlaywrightContext,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'

interface FakeProcess extends PlaywrightBrowserLike {
  readonly id: number
  readonly contextOptions: Array<Record<string, unknown> | undefined>
  connected: boolean
  closeCalls: number
  failNextNewContext: boolean
}

function fakeLauncher() {
  const launched: FakeProcess[] = []
  const launch = async (): Promise<PlaywrightBrowserLike> => {
    const proc: FakeProcess = {
      id: launched.length + 1,
      contextOptions: [],
      connected: true,
      closeCalls: 0,
      failNextNewContext: false,
      isConnected: () => proc.connected,
      newContext: async options => {
        if (!proc.connected || proc.failNextNewContext) {
          proc.failNextNewContext = false
          throw new Error('Target page, context or browser has been closed')
        }
        proc.contextOptions.push(options)
        return { owner: proc.id, options } as unknown as PlaywrightContext
      },
      close: async () => {
        proc.closeCalls += 1
        proc.connected = false
      },
    }
    launched.push(proc)
    return proc
  }
  return { launched, launch }
}

const proxyOf = (port: number) => ({
  server: `http://127.0.0.1:${port}`,
  username: `u${port}`,
  password: 'p',
})
const optionsFor = (port: number) => scopedContextOptions(proxyOf(port), 'Kovo/3 test')
const ownerOf = (context: PlaywrightContext) => (context as unknown as { owner: number }).owner

describe('PooledChromium', () => {
  test('lazy: constructing launches nothing; concurrent contexts share ONE launch, each with its own proxy', async () => {
    const { launched, launch } = fakeLauncher()
    const pool = new PooledChromium(launch)
    assert.equal(launched.length, 0, 'no Chromium before the first context')
    const contexts = await Promise.all(
      [1001, 1002, 1003].map(port => pool.newContext(optionsFor(port))),
    )
    const sequential = await pool.newContext(optionsFor(1004))
    assert.equal(launched.length, 1, 'one warm process serves every context')
    assert.deepEqual([...contexts, sequential].map(ownerOf), [1, 1, 1, 1])
    const proxies = launched[0]?.contextOptions.map(o => (o?.proxy as { server: string }).server)
    assert.deepEqual(
      proxies?.toSorted(),
      ['1001', '1002', '1003', '1004'].map(p => `http://127.0.0.1:${p}`),
      'every context carries its own loopback proxy',
    )
    for (const options of launched[0]?.contextOptions ?? []) {
      assert.equal(options?.bypassCSP, false)
      assert.equal(options?.serviceWorkers, 'block')
      assert.equal(options?.ignoreHTTPSErrors, false)
    }
    await pool.close()
    assert.equal(launched[0]?.closeCalls, 1)
  })

  test('crash: a disconnected process is evicted, reaped and replaced on the next context', async () => {
    const { launched, launch } = fakeLauncher()
    const pool = new PooledChromium(launch)
    await pool.newContext(optionsFor(2001))
    const first = launched[0]
    assert.ok(first)
    first.connected = false // simulated crash / OOM kill
    const next = await pool.newContext(optionsFor(2002))
    assert.equal(launched.length, 2, 'a fresh process replaced the crashed one')
    assert.equal(ownerOf(next), 2)
    assert.equal(first.closeCalls, 1, 'the dead process handle is reaped')
    await pool.close()
    assert.equal(launched[1]?.closeCalls, 1)
  })

  test('a process dying between acquire and newContext is replaced once; a live-browser failure fails closed', async () => {
    const { launched, launch } = fakeLauncher()
    const pool = new PooledChromium(launch)
    await pool.newContext(optionsFor(3001))
    const first = launched[0]
    assert.ok(first)
    // Live browser rejects: propagated unchanged, the process stays pooled (other visits keep their contexts).
    first.failNextNewContext = true
    await assert.rejects(pool.newContext(optionsFor(3002)), /has been closed/)
    assert.equal(launched.length, 1)
    assert.equal(first.closeCalls, 0)
    // Disconnect races the acquire: `isConnected()` was true at acquire, false once newContext fails.
    const original = first.newContext
    first.newContext = async () => {
      first.connected = false
      return await original()
    }
    const recovered = await pool.newContext(optionsFor(3003))
    assert.equal(ownerOf(recovered), 2)
    assert.equal(launched.length, 2)
    await pool.close()
  })

  test('a failed launch is not cached; hardened-option refusals never touch the process', async () => {
    let attempts = 0
    const { launched, launch } = fakeLauncher()
    const pool = new PooledChromium(async () => {
      attempts += 1
      if (attempts === 1) throw new Error('chromium launch failed: executable missing')
      return await launch()
    })
    await assert.rejects(pool.newContext(optionsFor(4001)), /executable missing/)
    await pool.newContext(optionsFor(4002))
    assert.equal(attempts, 2, 'the next context retried a fresh launch')
    await assert.rejects(
      pool.newContext({ ...optionsFor(4003), bypassCSP: true }),
      /Refusing to create a browser context/,
    )
    assert.equal(launched[0]?.connected, true)
    await pool.close()
  })

  test('close is idempotent, reaps a launch still in flight, and refuses later contexts', async () => {
    const { launched, launch } = fakeLauncher()
    let release!: () => void
    const gate = new Promise<void>(resolve => {
      release = resolve
    })
    const pool = new PooledChromium(async () => {
      await gate
      return await launch()
    })
    const pending = pool.newContext(optionsFor(5001))
    const closing = Promise.all([pool.close(), pool.close()])
    release()
    await closing
    await assert.rejects(pending, /pool was closed/)
    assert.equal(launched.length, 1)
    assert.equal(launched[0]?.closeCalls, 1, 'the raced launch is closed exactly once')
    await assert.rejects(pool.newContext(optionsFor(5002)), /pool was closed/)
  })
})

describe('ScopedBrowser owns one pooled Chromium', () => {
  test('every host context reuses one launch; close() tears the process down once', async () => {
    const { launched, launch } = fakeLauncher()
    const scoped = new ScopedBrowser({} as RequestBroker, { launchBrowser: launch })
    const host = (scoped as unknown as { isolatedHost(): IsolatedBrowserHost }).isolatedHost()
    await Promise.all([host.newContext(optionsFor(6001)), host.newContext(optionsFor(6002))])
    await host.newContext(optionsFor(6003))
    assert.equal(launched.length, 1)
    await scoped.close()
    await scoped.close()
    assert.equal(launched[0]?.closeCalls, 1)
    await assert.rejects(host.newContext(optionsFor(6004)), /pool was closed/)
  })
})
