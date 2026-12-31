/**
 * Warm per-run Chromium for {@link ScopedBrowser}: ONE lazily launched hardened Chromium process per `ScopedBrowser`
 * (i.e. per run) instead of a cold launch per visit / live page. Isolation stays per visit: every caller receives a
 * brand-new hardened `BrowserContext` (`newHardenedBrowserContext`, its own loopback `proxy`) — a Chromium
 * BrowserContext is its own StoragePartition (cookies, `localStorage`, `sessionStorage`, IndexedDB, HTTP cache,
 * service workers, renderer processes) — and the caller closes that context; it never closes the shared process.
 *
 * Only the uniform hardened launch (`buildPlaywrightChromiumLaunchOptions`, no per-session process flags) is pooled.
 * Launches that carry per-session process-wide flags (Mode 2 cross-site SPKI pin, session-auth pinned DNS) keep their
 * dedicated process: sharing one would widen that trust/pin to every other context.
 *
 * Crash resilience: a disconnected process is evicted and a fresh one launched on the next acquire; a process that dies
 * between acquire and `newContext` (no context state exists yet) is replaced once transparently, any other failure
 * propagates (fail closed). `close()` (run teardown) is idempotent, reaps a launch still in flight, and settles within
 * `BROWSER_TEARDOWN_STEP_DEADLINE_MS` (`disposeBounded`): a wedged Chromium never hangs run teardown. `killProcesses()`
 * then ends what `close()` had to abandon.
 *
 * {@link ContextSlotSemaphore} is the one global bound on contexts open at once across every caller of a `ScopedBrowser`
 * (`resolveMaxPooledBrowserContexts`); a caller past it waits FIFO for a released slot or its abort signal.
 */
import { disposeBounded } from './browser-resource-custody.ts'
import { LiveChromiumProcesses } from './chromium-process.ts'
import { newHardenedBrowserContext, type HardenedBrowserContextOptions } from './launch.ts'
import type { PlaywrightBrowserLike, PlaywrightContext } from './scoped-browser-types.ts'

type PoolState =
  | { readonly kind: 'cold' }
  | { readonly kind: 'warming'; readonly launch: Promise<PlaywrightBrowserLike> }
  | { readonly kind: 'warm'; readonly browser: PlaywrightBrowserLike }
  | { readonly kind: 'closed'; readonly teardown: Promise<void> }

const POOL_CLOSED = 'ScopedBrowser Chromium pool was closed; no new browser context can open.'

export class PooledChromium {
  private readonly launcher: () => Promise<PlaywrightBrowserLike>
  private state: PoolState = { kind: 'cold' }
  private readonly processes = new LiveChromiumProcesses()

  constructor(launcher: () => Promise<PlaywrightBrowserLike>) {
    this.launcher = launcher
  }

  /** A fresh hardened, fully isolated context on the warm process (launched on first use). The caller closes it. */
  async newContext(options: HardenedBrowserContextOptions): Promise<PlaywrightContext> {
    const browser = await this.warm()
    try {
      return await newHardenedBrowserContext(browser, options)
    } catch (err) {
      if (browser.isConnected()) throw err
      // The process died between acquire and `newContext`: nothing was created on it, so one fresh process is safe.
      await this.evict(browser)
      return await newHardenedBrowserContext(await this.warm(), options)
    }
  }

  /** Close the pooled process (and any launch still in flight); idempotent, later `newContext` calls reject. */
  async close(): Promise<void> {
    const prior = this.state
    if (prior.kind === 'closed') return await prior.teardown
    const teardown = disposeBounded('pooled Chromium', () => closePoolState(prior)).then(() => {})
    this.state = { kind: 'closed', teardown }
    await teardown
  }

  /** Kills every launched Chromium that is still running, after `close()`; returns their pids. */
  async killProcesses(): Promise<readonly number[]> {
    return await this.processes.kill()
  }

  private async warm(): Promise<PlaywrightBrowserLike> {
    const state = this.state
    switch (state.kind) {
      case 'closed':
        throw new Error(POOL_CLOSED)
      case 'warming': {
        const browser = await state.launch
        // `close()` raced the launch: its teardown reaps this process.
        if (this.state.kind === 'closed') throw new Error(POOL_CLOSED)
        return browser
      }
      case 'warm':
        if (state.browser.isConnected()) return state.browser
        await this.evict(state.browser)
        return await this.warm()
      case 'cold': {
        const launch = this.launcher().then(
          browser => {
            this.processes.track(browser)
            if (this.state.kind === 'warming') this.state = { kind: 'warm', browser }
            return browser
          },
          (err: unknown) => {
            // A failed launch is never cached: the next acquire retries a fresh launch.
            if (this.state.kind === 'warming') this.state = { kind: 'cold' }
            throw err
          },
        )
        this.state = { kind: 'warming', launch }
        return await this.warm()
      }
      default: {
        const unhandled: never = state
        throw new Error(`unhandled Chromium pool state: ${JSON.stringify(unhandled)}`)
      }
    }
  }

  /** Drop a disconnected process from the pool and reap it (Playwright resolves `close()` on a dead process). */
  private async evict(browser: PlaywrightBrowserLike): Promise<void> {
    if (this.state.kind === 'warm' && this.state.browser === browser) this.state = { kind: 'cold' }
    await disposeBounded('disconnected pooled Chromium', () => browser.close())
  }
}

async function closePoolState(state: Exclude<PoolState, { kind: 'closed' }>): Promise<void> {
  switch (state.kind) {
    case 'cold':
      return
    case 'warm':
      return await state.browser.close()
    case 'warming': {
      // A launch that rejects started no process; its error already reached the visit that triggered it.
      const [launched] = await Promise.allSettled([state.launch])
      if (launched.status === 'fulfilled') await launched.value.close()
      return
    }
    default: {
      const unhandled: never = state
      throw new Error(`unhandled Chromium pool state: ${JSON.stringify(unhandled)}`)
    }
  }
}

/** One queued {@link ContextSlotSemaphore.acquire}: handed the slot on release, or dropped when its signal aborts. */
interface SlotWaiter {
  readonly admit: () => void
}

/**
 * Global FIFO counting semaphore over the browser contexts one `ScopedBrowser` holds open (isolated visits, live pages,
 * cross-site sessions). `acquire` resolves to an idempotent release; a released slot passes straight to the oldest
 * waiter. A waiter whose signal aborts leaves the queue and rejects with the abort reason (it never holds a slot).
 */
export class ContextSlotSemaphore {
  readonly capacity: number
  private held = 0
  private readonly waiters: SlotWaiter[] = []

  constructor(capacity: number) {
    if (!Number.isInteger(capacity) || capacity < 1)
      throw new RangeError(
        `ContextSlotSemaphore capacity must be a positive integer, got ${capacity}`,
      )
    this.capacity = capacity
  }

  /** Slots currently held (informational; a slot handed to a waiter stays held). */
  get inUse(): number {
    return this.held
  }

  /** Callers queued for a slot. */
  get waiting(): number {
    return this.waiters.length
  }

  async acquire(signal: AbortSignal): Promise<() => void> {
    signal.throwIfAborted()
    if (this.held < this.capacity && this.waiters.length === 0) {
      this.held += 1
      return this.releaser()
    }
    await new Promise<void>((resolve, reject) => {
      const onAbort = (): void => {
        const at = this.waiters.indexOf(waiter)
        if (at >= 0) this.waiters.splice(at, 1)
        reject(signal.reason)
      }
      const waiter: SlotWaiter = {
        admit: () => {
          signal.removeEventListener('abort', onAbort)
          resolve()
        },
      }
      this.waiters.push(waiter)
      signal.addEventListener('abort', onAbort, { once: true })
    })
    return this.releaser()
  }

  private releaser(): () => void {
    let released = false
    return () => {
      if (released) return
      released = true
      const next = this.waiters.shift()
      // The slot passes straight to the oldest waiter (`held` unchanged), else it frees.
      if (next) next.admit()
      else this.held -= 1
    }
  }
}
