/**
 * `BrowserPort` — the narrow browser SPI handed to discovery providers (W1-D).
 *
 * A provider `open`s a lease bound to an explicit `BrowserScope` and `AbortSignal`, drives the
 * scoped browser handle, and `close`s it (or lets the signal / `await using` do it). The legacy
 * implementation (`ScopedBrowser`, moved from `src/server/scoped-browser.ts`) lives in
 * `./scoped-browser.ts`; every request it issues still goes through the broker + scope policy.
 */
import type { RequestBroker } from '../transport/broker.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { ScopedBrowser } from './scoped-browser.ts'
import type { ScopedBrowserOptions } from './scoped-browser.ts'
import { reportCustodyFailure } from './browser-custody-failure.ts'

export interface BrowserScope {
  /** Exact canonical origins (`scheme://host[:port]`) the lease is for; must be non-empty. */
  readonly allowedOrigins: readonly string[]
  /** v6 three-tier scope policy. Required key: pass `undefined` explicitly for the legacy classifier. */
  readonly scopePolicy: ScopePolicy | undefined
  readonly persona?: string
  readonly runId?: string
  /** Advisory page-visit budget for the provider holding the lease. */
  readonly maxPages?: number
}

/** The browser surface a provider may drive (no pool/lifecycle controls). */
export type BrowserHandle = Pick<ScopedBrowser, 'visitPage' | 'openLivePage'>

export interface BrowserLease {
  readonly browser: BrowserHandle
  readonly scope: BrowserScope
  /** Aborted when the lease closes or the `open` signal aborts; pass it to every browser call. */
  readonly signal: AbortSignal
  readonly closed: boolean
  /** Idempotent: concurrent and repeated calls share one teardown. */
  close(): Promise<void>
  [Symbol.asyncDispose](): Promise<void>
}

export interface BrowserPort {
  open(scope: BrowserScope, signal?: AbortSignal): Promise<BrowserLease>
}

/** What a browser factory returns: a handle plus its teardown. */
export interface OpenedBrowser {
  readonly browser: BrowserHandle
  close(): Promise<void>
}

export type CreateBrowserPortOptions =
  | { readonly broker: RequestBroker; readonly browserOptions?: ScopedBrowserOptions }
  | { readonly openBrowser: (scope: BrowserScope) => Promise<OpenedBrowser> }

/** True for an exact canonical `scheme://host[:port]` http(s) origin (no path, credentials, or trailing slash). */
export function isCanonicalHttpOrigin(origin: unknown): boolean {
  if (typeof origin !== 'string') return false
  try {
    const url = new URL(origin)
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.origin === origin
  } catch {
    return false
  }
}

function validateScope(scope: BrowserScope): BrowserScope {
  if (!scope || !Array.isArray(scope.allowedOrigins) || scope.allowedOrigins.length === 0) {
    throw new TypeError('BrowserPort.open: scope.allowedOrigins must be a non-empty array')
  }
  if (!('scopePolicy' in scope)) {
    throw new TypeError('BrowserPort.open: scope.scopePolicy must be set explicitly (undefined selects the legacy classifier)')
  }
  for (const origin of scope.allowedOrigins) {
    if (!isCanonicalHttpOrigin(origin)) {
      throw new TypeError('BrowserPort.open: scope.allowedOrigins entries must be canonical http(s) origins')
    }
  }
  return Object.freeze({ ...scope, allowedOrigins: Object.freeze([...scope.allowedOrigins]) })
}

function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException('browser lease aborted', 'AbortError')
}

function scopedBrowserFactory(options: CreateBrowserPortOptions): (scope: BrowserScope) => Promise<OpenedBrowser> {
  if ('openBrowser' in options) {
    if (typeof options.openBrowser !== 'function') throw new TypeError('createBrowserPort: openBrowser must be a function')
    return options.openBrowser
  }
  if (!options.broker) throw new TypeError('createBrowserPort: broker is required')
  return async () => {
    const browser = new ScopedBrowser(options.broker, options.browserOptions)
    return { browser, close: () => browser.close() }
  }
}

function makeLease(scope: BrowserScope, opened: OpenedBrowser, parent: AbortSignal | undefined): BrowserLease {
  const controller = new AbortController()
  let teardown: Promise<void> | null = null
  const onParentAbort = () => {
    // A teardown failure is not dropped: it stays on the shared promise and rejects every close() caller.
    lease.close().catch(reportCustodyFailure('lease_close'))
  }
  const lease: BrowserLease = {
    browser: opened.browser,
    scope,
    signal: controller.signal,
    get closed() {
      return teardown !== null
    },
    close() {
      if (teardown) return teardown
      // Publish the shared teardown BEFORE aborting: abort listeners run synchronously and may re-enter close().
      let start!: () => void
      teardown = new Promise<void>(resolve => {
        start = resolve
      }).then(() => opened.close())
      parent?.removeEventListener('abort', onParentAbort)
      controller.abort(parent?.aborted ? abortReason(parent) : new DOMException('browser lease closed', 'AbortError'))
      start()
      return teardown
    },
    [Symbol.asyncDispose]() {
      return lease.close()
    },
  }
  parent?.addEventListener('abort', onParentAbort, { once: true })
  return Object.freeze(lease)
}

/** Create a `BrowserPort` backed by `ScopedBrowser` (or an injected factory for hermetic use). */
export function createBrowserPort(options: CreateBrowserPortOptions): BrowserPort {
  const openBrowser = scopedBrowserFactory(options)
  return Object.freeze({
    async open(scope: BrowserScope, signal?: AbortSignal): Promise<BrowserLease> {
      if (signal?.aborted) throw abortReason(signal)
      const frozenScope = validateScope(scope)
      const opened = await openBrowser(frozenScope)
      if (signal?.aborted) {
        await opened.close()
        throw abortReason(signal)
      }
      return makeLease(frozenScope, opened, signal)
    },
  })
}

/**
 * Hardware-bounded FIFO lease pool over any `BrowserPort`: at most `maxConcurrent` leases (one Chromium each for
 * isolated visits) are open at once; later `open`s queue in arrival order. A queued waiter whose signal aborts leaves
 * the queue without taking a slot; a granted slot is released exactly once when its lease closes.
 */
export function createBoundedBrowserPort(inner: BrowserPort, maxConcurrent: number): BrowserPort {
  if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1) {
    throw new RangeError('createBoundedBrowserPort: maxConcurrent must be a positive integer')
  }
  let inFlight = 0
  const waiters: Array<() => void> = []
  const release = () => {
    const next = waiters.shift()
    if (next) next()
    else inFlight -= 1
  }
  const acquire = (signal: AbortSignal | undefined): Promise<void> => {
    if (signal?.aborted) return Promise.reject(abortReason(signal))
    if (inFlight < maxConcurrent) {
      inFlight += 1
      return Promise.resolve()
    }
    return new Promise<void>((resolve, reject) => {
      const onAbort = () => {
        const index = waiters.indexOf(grant)
        if (index >= 0) waiters.splice(index, 1)
        reject(abortReason(signal as AbortSignal))
      }
      const grant = () => {
        signal?.removeEventListener('abort', onAbort)
        resolve()
      }
      waiters.push(grant)
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }
  return Object.freeze({
    async open(scope: BrowserScope, signal?: AbortSignal): Promise<BrowserLease> {
      await acquire(signal)
      let lease: BrowserLease
      try {
        lease = await inner.open(scope, signal)
      } catch (err) {
        release()
        throw err
      }
      let released = false
      const close = async () => {
        try {
          await lease.close()
        } finally {
          if (!released) {
            released = true
            release()
          }
        }
      }
      // A parent abort closes the inner lease on its own; release the slot on the same signal.
      lease.signal.addEventListener('abort', () => void close().catch(reportCustodyFailure('lease_close')), { once: true })
      return Object.freeze({
        browser: lease.browser,
        scope: lease.scope,
        signal: lease.signal,
        get closed() {
          return lease.closed
        },
        close,
        [Symbol.asyncDispose]: close,
      })
    },
  })
}
