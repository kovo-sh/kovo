/**
 * DJ-BROWSER S1: pooled Chromium custody. One warm `PooledChromium` per `ScopedBrowser` serves every isolated context
 * (fresh hardened context per call); `releaseRun(runId)` evicts only that run's passive subresource pins; the pool's
 * `close()` settles within `BROWSER_TEARDOWN_STEP_DEADLINE_MS` even when Chromium wedges; and one instance-wide context
 * semaphore (`resolveMaxPooledBrowserContexts`) bounds isolated visits, live pages and cross-site sessions alike, with a
 * queued caller's abort cancelling its wait without leaking a slot.
 */
import assert from 'node:assert/strict'
import { afterEach, beforeEach, describe, mock, test } from 'node:test'
import {
  ContextSlotSemaphore,
  PooledChromium,
} from '../src/server/boundary/browser/scoped-browser-chromium-pool.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { scopedContextOptions } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type {
  BrowserVisitRequest,
  PlaywrightBrowserLike,
  PlaywrightContext,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { LivePageRequest } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type { CrossSiteLiveOriginRequest } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  BROWSER_TEARDOWN_STEP_DEADLINE_MS,
  MAX_POOLED_BROWSER_CONTEXTS_HARD,
  resolveMaxPooledBrowserContexts,
} from '../src/server/run-safety-budgets.ts'

const ENV_KEY = 'KOVO_MAX_POOLED_BROWSER_CONTEXTS'

interface FakeProcess extends PlaywrightBrowserLike {
  readonly contexts: PlaywrightContext[]
  closeCalls: number
}

function fakeLauncher(opts: { wedgeClose?: boolean } = {}) {
  const launched: FakeProcess[] = []
  const launch = async (): Promise<PlaywrightBrowserLike> => {
    const proc: FakeProcess = {
      contexts: [],
      closeCalls: 0,
      isConnected: () => true,
      newContext: async options => {
        const context = { options } as unknown as PlaywrightContext
        proc.contexts.push(context)
        return context
      },
      close: () => {
        proc.closeCalls += 1
        return opts.wedgeClose ? new Promise<void>(() => undefined) : Promise.resolve()
      },
    }
    launched.push(proc)
    return proc
  }
  return { launched, launch }
}

const optionsFor = (port: number) =>
  scopedContextOptions(
    { server: `http://127.0.0.1:${port}`, username: 'u', password: 'p' },
    'Kovo/3 test',
  )

const grantFor = (runId: string | null): Grant =>
  ({
    canRead: () => true,
    audit: () => undefined,
    ...(runId !== null ? { scopePolicy: { mode: 'prod_readonly', targetOrigins: [], runId } } : {}),
  }) as unknown as Grant

const pin = {
  status: 200,
  headers: undefined,
  contentType: 'text/javascript',
  bytes: Buffer.from('x'),
  sha256: 'h',
}

describe('resolveMaxPooledBrowserContexts', () => {
  test('2 per core by default, env override, clamped to [1, MAX_POOLED_BROWSER_CONTEXTS_HARD]', () => {
    assert.equal(resolveMaxPooledBrowserContexts(4, {}), 8)
    assert.equal(
      resolveMaxPooledBrowserContexts(0, {}),
      2,
      'a non-positive core count counts as one core',
    )
    assert.equal(resolveMaxPooledBrowserContexts(128, {}), MAX_POOLED_BROWSER_CONTEXTS_HARD)
    assert.equal(resolveMaxPooledBrowserContexts(4, { [ENV_KEY]: '3' }), 3)
    assert.equal(
      resolveMaxPooledBrowserContexts(4, { [ENV_KEY]: '999' }),
      MAX_POOLED_BROWSER_CONTEXTS_HARD,
    )
    assert.equal(
      resolveMaxPooledBrowserContexts(4, { [ENV_KEY]: 'nope' }),
      8,
      'a malformed override is ignored',
    )
  })
})

describe('ScopedBrowser pooled custody', () => {
  test('every isolated context is a fresh BrowserContext on ONE warm pooled process', async () => {
    const { launched, launch } = fakeLauncher()
    const scoped = new ScopedBrowser({} as RequestBroker, { launchBrowser: launch })
    const host = (scoped as unknown as { isolatedHost(): IsolatedBrowserHost }).isolatedHost()
    const contexts = await Promise.all(
      [7001, 7002, 7003].map(port => host.newContext(optionsFor(port))),
    )
    assert.equal(launched.length, 1, 'one warm process serves every context')
    assert.equal(new Set(contexts).size, 3, 'each call gets its own isolated BrowserContext')
    assert.ok(
      contexts.every(c => launched[0]?.contexts.includes(c)),
      'every context lives on the pooled process',
    )
    await scoped.close()
    assert.equal(launched[0]?.closeCalls, 1)
  })

  test("releaseRun(runId) evicts only that run's subresource pins", () => {
    const scoped = new ScopedBrowser({} as RequestBroker, { launchBrowser: fakeLauncher().launch })
    // The pins the isolated visit reads are the instance store the host hands it.
    const store = (scoped as unknown as { isolatedHost(): IsolatedBrowserHost }).isolatedHost()
      .subresourcePins
    const subresourcePinsFor = store.valueFor.bind(store)
    const [a, b, runless] = [grantFor('djb-run-a'), grantFor('djb-run-b'), grantFor(null)]
    for (const grant of [a, b, runless])
      subresourcePinsFor(grant, undefined).entries.set('https://cdn/x.js', pin)
    const keptB = subresourcePinsFor(b, undefined)
    const keptRunless = subresourcePinsFor(runless, undefined)
    scoped.releaseRun('djb-run-a')
    assert.equal(subresourcePinsFor(a, undefined).entries.size, 0, 'run a pins evicted')
    assert.equal(subresourcePinsFor(b, undefined), keptB, 'run b untouched')
    assert.equal(keptB.entries.size, 1)
    assert.equal(
      subresourcePinsFor(runless, undefined),
      keptRunless,
      'run-less pins stay grant-collected',
    )
    // A grant without scopePolicy keys on the visit's own runId.
    const visitScoped = grantFor(null)
    subresourcePinsFor(visitScoped, 'djb-run-c').entries.set('https://cdn/y.js', pin)
    scoped.releaseRun('djb-run-c')
    assert.equal(subresourcePinsFor(visitScoped, 'djb-run-c').entries.size, 0)
    scoped.releaseRun('djb-run-b')
  })
})

describe('PooledChromium.close is bounded', () => {
  beforeEach(() => mock.timers.enable({ apis: ['setTimeout'] }))
  afterEach(() => mock.timers.reset())

  test('a wedged Chromium close settles at BROWSER_TEARDOWN_STEP_DEADLINE_MS with a timeout warning', async () => {
    const { launched, launch } = fakeLauncher({ wedgeClose: true })
    const pool = new PooledChromium(launch)
    await pool.newContext(optionsFor(7101))
    const warnings: string[] = []
    const onWarning = (w: Error & { code?: string }) => void warnings.push(String(w.code))
    process.on('warning', onWarning)
    try {
      let settled = false
      const closing = pool.close().then(() => {
        settled = true
      })
      await new Promise(resolve => setImmediate(resolve))
      assert.equal(settled, false, 'still waiting on the wedged close')
      mock.timers.tick(BROWSER_TEARDOWN_STEP_DEADLINE_MS)
      await closing
      await pool.close() // idempotent: the same bounded teardown
      await new Promise(resolve => setImmediate(resolve))
      assert.equal(launched[0]?.closeCalls, 1)
      assert.ok(
        warnings.includes('KOVO_BROWSER_TEARDOWN_TIMEOUT'),
        `warnings: ${warnings.join(',')}`,
      )
      await assert.rejects(pool.newContext(optionsFor(7102)), /pool was closed/)
    } finally {
      process.off('warning', onWarning)
    }
  })
})

describe('ContextSlotSemaphore', () => {
  test('FIFO hand-off, idempotent release, abort removes a waiter without leaking its slot', async () => {
    const slots = new ContextSlotSemaphore(2)
    const live = new AbortController().signal
    const r1 = await slots.acquire(live)
    const r2 = await slots.acquire(live)
    const order: string[] = []
    const aborted = new AbortController()
    const w1 = slots.acquire(aborted.signal)
    const w2 = slots.acquire(live).then(release => (order.push('w2'), release))
    assert.equal(slots.waiting, 2)
    aborted.abort(new Error('djb abort'))
    await assert.rejects(w1, /djb abort/)
    assert.equal(slots.waiting, 1, 'the aborted waiter left the queue')
    r1()
    r1() // idempotent: no double hand-off
    const r3 = await w2
    assert.deepEqual(order, ['w2'])
    assert.equal(slots.inUse, 2)
    r2()
    r3()
    assert.equal(slots.inUse, 0)
    await assert.rejects(slots.acquire(AbortSignal.abort(new Error('pre-aborted'))), /pre-aborted/)
    assert.throws(() => new ContextSlotSemaphore(0), RangeError)
  })
})

describe('ScopedBrowser global context semaphore', () => {
  let prior: string | undefined
  beforeEach(() => {
    prior = process.env[ENV_KEY]
    process.env[ENV_KEY] = '1'
  })
  afterEach(() => {
    if (prior === undefined) delete process.env[ENV_KEY]
    else process.env[ENV_KEY] = prior
  })

  test('isolated visits, live pages and cross-site origins all queue on the one instance-wide slot', async () => {
    const { launched, launch } = fakeLauncher()
    const scoped = new ScopedBrowser({} as RequestBroker, { launchBrowser: launch })
    const held = await scoped.acquireContextSlot(new AbortController().signal)
    const grant = grantFor('djb-run-sem')
    const [visitAbort, liveAbort, crossAbort] = [
      new AbortController(),
      new AbortController(),
      new AbortController(),
    ]
    const visit = scoped.visitPage({} as BrowserVisitRequest, grant, visitAbort.signal)
    const live = scoped.openLivePage({} as LivePageRequest, grant, liveAbort.signal)
    const cross = scoped.openCrossSiteOrigin(
      { signal: crossAbort.signal } as CrossSiteLiveOriginRequest,
      grant,
    )
    await new Promise(resolve => setImmediate(resolve))
    const slots = (scoped as unknown as { contextSlots: ContextSlotSemaphore }).contextSlots
    assert.equal(slots.capacity, 1)
    assert.equal(slots.waiting, 3, 'every context kind waits on the same global slot')
    visitAbort.abort(new Error('visit cancelled'))
    liveAbort.abort(new Error('live cancelled'))
    crossAbort.abort(new Error('cross cancelled'))
    await assert.rejects(visit, /visit cancelled/)
    await assert.rejects(live, /live cancelled/)
    await assert.rejects(cross, /cross cancelled/)
    assert.equal(slots.waiting, 0)
    assert.equal(launched.length, 0, 'a queued caller opens nothing')
    held()
    assert.equal(slots.inUse, 0, 'no cancelled waiter leaked the slot')
    const again = await scoped.acquireContextSlot(new AbortController().signal)
    again()
  })

  test('close() aborts a queued visit', async () => {
    const scoped = new ScopedBrowser({} as RequestBroker, { launchBrowser: fakeLauncher().launch })
    const held = await scoped.acquireContextSlot(new AbortController().signal)
    const visit = scoped.visitPage(
      {} as BrowserVisitRequest,
      grantFor('djb-run-close'),
      new AbortController().signal,
    )
    await new Promise(resolve => setImmediate(resolve))
    await scoped.close()
    await assert.rejects(visit, /closed during an in-flight visit/)
    held()
  })
})
