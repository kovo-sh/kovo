/**
 * Rung-1 pooled-browser lifecycle guards (BRW-01..05), driven through the real `ScopedBrowser.visitPages` /
 * `close` / `releaseRun` paths with a fake Chromium and the real loopback pool proxy (< 5s, no Docker / browser):
 *   - BRW-01 a failed context instrumentation closes the context, unregisters its proxy binding, counts the close;
 *   - BRW-02 `close()` rejects new work, awaits in-flight launches / creations, and discards stale-generation contexts;
 *   - BRW-03 post-`goto` page calls settle at the visit deadline and a renderer crash fails the visit immediately;
 *   - BRW-04 a page that cannot blank on lease release is retired, never recycled;
 *   - BRW-05 `releaseRun` retires contexts that were still being created for that run.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { raceDeadline } from '../src/server/boundary/browser/scoped-browser-deadline.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import type {
  EgressLoopbackProxy,
  LoopbackProxyContextBinding,
} from '../src/server/boundary/egress/gateway-types.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.fixture.test'
const grant = makeLabGrant(ORIGIN, { tier: 2, allowLocalLab: false })

function makeBroker(): RequestBroker {
  return {
    sessionCookiesForBrowser: () => [],
    getRegisteredSecrets: () => [],
    getStorage: () => undefined,
  } as unknown as RequestBroker
}

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void
  const promise = new Promise<void>(r => {
    resolve = r
  })
  return { promise, resolve }
}

interface FakeHooks {
  /** Index (0-based) of the `addInitScript` call that rejects. */
  failInitScriptAt?: number
  /** Held open until resolved; `onNewContextEnter` fires before waiting. */
  newContextGate?: Promise<void>
  onNewContextEnter?: () => void
  /** Every `page.evaluate` stays pending forever (wedged renderer). */
  evaluateHangs?: boolean
  onEvaluateEnter?: (page: FakePage) => void
  /** `goto('about:blank')` rejects (lease-release blank navigation fails). */
  blankNavFails?: boolean
}

class FakePage {
  closed = false
  urlValue = 'about:blank'
  private readonly listeners = new Map<string, Array<(...args: unknown[]) => void>>()
  private readonly hooks: FakeHooks
  constructor(hooks: FakeHooks) {
    this.hooks = hooks
  }
  on(event: string, listener: (...args: unknown[]) => void): void {
    this.listeners.set(event, [...(this.listeners.get(event) ?? []), listener])
  }
  emit(event: string): void {
    for (const listener of this.listeners.get(event) ?? []) listener()
  }
  async goto(url: string): Promise<{ status(): number }> {
    if (url === 'about:blank' && this.hooks.blankNavFails)
      throw new Error('blank navigation failed')
    this.urlValue = url
    return { status: () => 200 }
  }
  async waitForTimeout(): Promise<void> {}
  async waitForLoadState(): Promise<void> {}
  url(): string {
    return this.urlValue
  }
  async title(): Promise<string> {
    return 'fixture'
  }
  evaluate<T>(): Promise<T> {
    this.hooks.onEvaluateEnter?.(this)
    if (this.hooks.evaluateHangs) return new Promise<T>(() => undefined)
    return Promise.resolve({
      domHtml: '<html></html>',
      links: [],
      forms: [],
      cookieNames: [],
      localStorageKeys: [],
      sessionStorageKeys: [],
      postMessageListeners: {
        count: 0,
        hasOnMessage: false,
        handlers: [],
        observedEvents: 0,
        canaryHandledWithoutOriginCheck: false,
      },
    } as T)
  }
  async close(): Promise<void> {
    this.closed = true
  }
}

class FakeContext {
  closed = false
  initScripts = 0
  readonly pages: FakePage[] = []
  private readonly hooks: FakeHooks
  constructor(hooks: FakeHooks) {
    this.hooks = hooks
  }
  async addInitScript(): Promise<void> {
    const index = this.initScripts++
    if (index === this.hooks.failInitScriptAt) throw new Error('addInitScript failed')
  }
  async route(): Promise<void> {}
  async routeWebSocket(): Promise<void> {}
  async newPage(): Promise<FakePage> {
    const page = new FakePage(this.hooks)
    this.pages.push(page)
    return page
  }
  async close(): Promise<void> {
    this.closed = true
  }
}

class FakeBrowser {
  readonly contexts: FakeContext[] = []
  closed = false
  connected = true
  private readonly disconnectListeners: Array<() => void> = []
  readonly hooks: FakeHooks
  constructor(hooks: FakeHooks = {}) {
    this.hooks = hooks
  }
  isConnected(): boolean {
    return this.connected && !this.closed
  }
  on(event: string, listener: () => void): void {
    if (event === 'disconnected') this.disconnectListeners.push(listener)
  }
  off(): void {}
  disconnect(): void {
    this.connected = false
    for (const listener of this.disconnectListeners) listener()
  }
  async newContext(): Promise<FakeContext> {
    const context = new FakeContext(this.hooks)
    this.contexts.push(context)
    this.hooks.onNewContextEnter?.()
    if (this.hooks.newContextGate) await this.hooks.newContextGate
    return context
  }
  async close(): Promise<void> {
    this.closed = true
  }
  asPlaywright(): PlaywrightBrowserLike {
    return this as unknown as PlaywrightBrowserLike
  }
}

/** Real ScopedBrowser over `fake`, counting proxy-binding registrations / unregistrations on the real pool proxy. */
function makeScoped(fake: FakeBrowser, launchGate?: Promise<void>) {
  const scoped = new ScopedBrowser(makeBroker(), {
    captureWebSockets: false,
    launchBrowser: async () => {
      if (launchGate) await launchGate
      return fake.asPlaywright()
    },
  })
  const bindings = { registered: 0, unregistered: 0 }
  const internals = scoped as unknown as {
    ensurePoolProxy(): Promise<EgressLoopbackProxy>
    pendingRunCreations: Map<string, unknown>
    pooledCreating: number
  }
  const ensurePoolProxy = internals.ensurePoolProxy.bind(scoped)
  internals.ensurePoolProxy = async () => {
    const proxy = await ensurePoolProxy()
    return {
      ...proxy,
      registerContextPolicy: policy => {
        const binding = proxy.registerContextPolicy(policy)
        bindings.registered += 1
        const counted: LoopbackProxyContextBinding = {
          credentials: binding.credentials,
          authorizationHeader: binding.authorizationHeader,
          proxyConfig: binding.proxyConfig,
          updatePolicy: patch => binding.updatePolicy(patch),
          severAll: () => binding.severAll(),
          unregister: () => {
            bindings.unregistered += 1
            binding.unregister()
          },
        }
        return counted
      },
    }
  }
  return { scoped, bindings, internals }
}

function visit(scoped: ScopedBrowser, signal: AbortSignal, runId = 'run-1') {
  return scoped.visitPages(
    [{ origin: ORIGIN, pathAndQuery: '/app', runId, persona: 'member', waitForNetworkIdle: false }],
    grant,
    signal,
  )
}

describe('pooled browser lifecycle (BRW-01..05)', () => {
  test('BRW-01: failed context instrumentation closes the context and unregisters its binding', async t => {
    const fake = new FakeBrowser({ failInitScriptAt: 1 })
    const { scoped, bindings, internals } = makeScoped(fake)
    t.after(() => scoped.close())

    await assert.rejects(visit(scoped, AbortSignal.timeout(4_000)), /addInitScript failed/)
    assert.equal(fake.contexts.length, 1)
    assert.equal(fake.contexts[0]!.closed, true, 'partially instrumented context is closed')
    assert.equal(bindings.registered, 1)
    assert.equal(bindings.unregistered, 1, 'proxy binding is unregistered')
    const stats = scoped.getPoolStats()
    assert.equal(stats.contextsCreated, 1)
    assert.equal(stats.contextsClosed, 1, 'close is counted')
    assert.equal(stats.activeContexts, 0)
    assert.equal(internals.pooledCreating, 0, 'creation slot released')
  })

  test('BRW-02: close() awaits an in-flight creation, discards it, and rejects new visits', async () => {
    const gate = deferred()
    const entered = deferred()
    const fake = new FakeBrowser({
      newContextGate: gate.promise,
      onNewContextEnter: entered.resolve,
    })
    const { scoped, bindings } = makeScoped(fake)

    const inflight = visit(scoped, AbortSignal.timeout(4_000))
    inflight.catch(() => undefined)
    await entered.promise
    const closing = scoped.close()
    gate.resolve()
    await closing
    await assert.rejects(inflight, /closed while a pooled browser context was being created/)
    assert.equal(fake.contexts[0]!.closed, true, 'context created after close() is closed')
    assert.equal(bindings.unregistered, bindings.registered)
    assert.equal(fake.closed, true)
    assert.equal(scoped.getPoolStats().activeContexts, 0)

    const launchesBefore = scoped.getPoolStats().launches
    await assert.rejects(visit(scoped, AbortSignal.timeout(4_000)), /ScopedBrowser was closed/)
    assert.equal(scoped.getPoolStats().launches, launchesBefore, 'no launch after close()')
  })

  test('BRW-02: close() during an in-flight launch closes the late browser', async () => {
    const launchGate = deferred()
    const fake = new FakeBrowser()
    const { scoped } = makeScoped(fake, launchGate.promise)

    const inflight = visit(scoped, AbortSignal.timeout(4_000))
    inflight.catch(() => undefined)
    await new Promise(resolve => setImmediate(resolve))
    const closing = scoped.close()
    launchGate.resolve()
    await closing
    await assert.rejects(inflight)
    assert.equal(fake.closed, true, 'browser launched after close() is closed, never adopted')
    assert.equal(scoped.getPoolStats().launches, 0)
  })

  test('BRW-02: a context created across a Chromium disconnect is discarded (generation check)', async t => {
    const gate = deferred()
    const entered = deferred()
    const fake = new FakeBrowser({
      newContextGate: gate.promise,
      onNewContextEnter: entered.resolve,
    })
    const { scoped, bindings } = makeScoped(fake)
    t.after(() => scoped.close())

    const inflight = visit(scoped, AbortSignal.timeout(4_000))
    inflight.catch(() => undefined)
    await entered.promise
    fake.disconnect()
    gate.resolve()
    await assert.rejects(inflight, /disconnected while a pooled browser context was being created/)
    assert.equal(fake.contexts[0]!.closed, true, 'stale-generation context is closed')
    assert.equal(bindings.unregistered, bindings.registered)
    assert.equal(scoped.getPoolStats().activeContexts, 0, 'stale context never enters the pool')
  })

  test('BRW-03: raceDeadline settles at the deadline even when the page call never does', async () => {
    const started = Date.now()
    await assert.rejects(
      raceDeadline(new Promise<never>(() => undefined), AbortSignal.timeout(30)),
      (err: Error) => err.name === 'TimeoutError',
    )
    assert.ok(Date.now() - started < 1_000)
    assert.equal(await raceDeadline(Promise.resolve(7), AbortSignal.timeout(1_000)), 7)
  })

  test('BRW-03: a wedged post-goto evaluate fails at the visit deadline and retires the page', async t => {
    const controller = new AbortController()
    const fake = new FakeBrowser({
      evaluateHangs: true,
      onEvaluateEnter: () => controller.abort(new Error('visit deadline reached')),
    })
    const { scoped } = makeScoped(fake)
    t.after(() => scoped.close())

    await assert.rejects(visit(scoped, controller.signal), /visit deadline reached/)
    assert.equal(fake.contexts[0]!.closed, true, 'wedged page is closed, not recycled')
    assert.equal(scoped.getPoolStats().activeContexts, 0)
    assert.equal(scoped.getRunActiveLeases('run-1'), 0)
  })

  test('BRW-03: a renderer crash fails the active visit immediately and retires the runtime', async t => {
    const fake = new FakeBrowser({
      evaluateHangs: true,
      onEvaluateEnter: page => queueMicrotask(() => page.emit('crash')),
    })
    const { scoped } = makeScoped(fake)
    t.after(() => scoped.close())

    await assert.rejects(visit(scoped, AbortSignal.timeout(4_000)), /page crashed during the visit/)
    assert.equal(fake.contexts[0]!.closed, true)
    assert.equal(scoped.getPoolStats().contextsClosed, 1)
    assert.equal(scoped.getPoolStats().activeContexts, 0)
  })

  test('BRW-04: a page that cannot blank on lease release is never recycled', async t => {
    const fake = new FakeBrowser({ blankNavFails: true })
    const { scoped } = makeScoped(fake)
    t.after(() => scoped.close())

    const [first] = await visit(scoped, AbortSignal.timeout(4_000))
    assert.ok(first)
    assert.equal(fake.contexts[0]!.closed, true, 'unblankable page is closed on release')
    assert.equal(scoped.getPoolStats().activeContexts, 0)

    const healthy = new FakeBrowser()
    const { scoped: reused } = makeScoped(healthy)
    t.after(() => reused.close())
    await visit(reused, AbortSignal.timeout(4_000))
    await visit(reused, AbortSignal.timeout(4_000))
    assert.equal(healthy.contexts.length, 1, 'a page that blanks cleanly is still recycled')
    assert.equal(reused.getPoolStats().activeContexts, 1)
  })

  test('BRW-05: releaseRun retires a context still being created for that run', async t => {
    const gate = deferred()
    const entered = deferred()
    const fake = new FakeBrowser({
      newContextGate: gate.promise,
      onNewContextEnter: entered.resolve,
    })
    const { scoped, internals } = makeScoped(fake)
    t.after(() => scoped.close())

    const inflight = visit(scoped, AbortSignal.timeout(4_000), 'run-x')
    await entered.promise
    assert.equal(await scoped.releaseRun('run-x'), 0, 'nothing pooled yet for run-x')
    gate.resolve()
    const [result] = await inflight
    assert.ok(result, "the creator's own visit still completes")
    assert.equal(fake.contexts[0]!.closed, true, 'context closed on release instead of pooled')
    assert.equal(scoped.getPoolStats().activeContexts, 0)
    assert.equal(internals.pendingRunCreations.size, 0, 'per-run creation tracking is disposed')
  })
})
