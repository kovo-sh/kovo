/**
 * Round-scoped containment for async rejections raised inside a `node:vm` verification-script context.
 *
 * Every promise a proof script can observe is a promise of the round's own VM realm: the realm's
 * intrinsic `Promise` (the sandbox never receives the host constructor), the async IIFE wrapper, and
 * every async host capability adopted through {@link VmRejectionScope.run}. A floating rejection
 * (`void Promise.reject(..)`, an unawaited `kovo.http(..)` that fails) therefore always lands on a
 * promise whose prototype chain contains the realm's `Promise.prototype`, which lets the process-level
 * listener attribute it to exactly one round (concurrent rounds each own a distinct realm) and convert
 * it into a structured verdict instead of crashing the host process.
 *
 * Interception is exclusive (a `process.on` listener cannot stop other listeners or the test runner
 * from treating a contained rejection as fatal), installed only while at least one realm is registered
 * and removed when the last one is released (deterministic disposal). Rejection events that do not
 * belong to a registered realm are forwarded untouched.
 */
import { type Context, Script } from 'node:vm'
import { scheduleRealmDrain } from './prove-realm-microtasks.ts'

interface RealmSink {
  /** VM-realm promises currently rejected without a handler -> rejection reason. */
  readonly unhandled: Map<object, unknown>
}

const activeRealms = new Map<object, RealmSink>()
const isPrototypeOf = Object.prototype.isPrototypeOf

function sinkFor(promise: unknown): RealmSink | undefined {
  if (promise === null || (typeof promise !== 'object' && typeof promise !== 'function')) {
    return undefined
  }
  for (const [proto, sink] of activeRealms) {
    if (isPrototypeOf.call(proto, promise)) return sink
  }
  return undefined
}

type ProcessEmit = typeof process.emit
let forwardEmit: ProcessEmit | undefined

/**
 * Exclusive interception of rejection events: an attributable verification-script rejection is consumed
 * here (reported as handled, so no other listener and no default crash sees it); every other event is
 * forwarded untouched, preserving Node's and the application's own rejection semantics.
 */
const containedEmit = function (this: NodeJS.Process, event: string | symbol, ...args: unknown[]) {
  if (event === 'unhandledRejection') {
    const sink = sinkFor(args[1])
    if (sink) {
      sink.unhandled.set(args[1] as object, args[0])
      return true
    }
  } else if (event === 'rejectionHandled') {
    const sink = sinkFor(args[0])
    if (sink) {
      sink.unhandled.delete(args[0] as object)
      return true
    }
  }
  const forward = forwardEmit ?? Reflect.get(Object.getPrototypeOf(process), 'emit')
  return Reflect.apply(forward, this, [event, ...args]) as boolean
} as ProcessEmit

function registerRealm(proto: object, sink: RealmSink): void {
  if (activeRealms.size === 0 && process.emit !== containedEmit) {
    forwardEmit = process.emit
    process.emit = containedEmit
  }
  activeRealms.set(proto, sink)
}

function releaseRealm(proto: object): void {
  if (!activeRealms.delete(proto)) return
  // Restore only when nobody wrapped `process.emit` after us; otherwise stay as a pure pass-through.
  if (activeRealms.size === 0 && process.emit === containedEmit && forwardEmit) {
    process.emit = forwardEmit
    forwardEmit = undefined
  }
}

/** Short, never-throwing description of an arbitrary (possibly cross-realm) rejection reason. */
export function describeRejection(reason: unknown): string {
  try {
    if (reason !== null && typeof reason === 'object') {
      const message = (reason as { message?: unknown }).message
      if (typeof message === 'string') return message
    }
    return String(reason)
  } catch {
    return 'unprintable rejection reason'
  }
}

export interface VmRejectionScope {
  /**
   * Start an async host capability on behalf of the script and hand back a VM-realm promise, so the
   * host promise is always handled and every promise the script derives stays attributable. After
   * {@link close}, new capability calls never start and never settle (post-verdict containment).
   */
  run<T>(op: () => Promise<T> | T): Promise<T>
  /** Wait until every adopted host operation has settled and pending rejection events are flushed. */
  drain(): Promise<void>
  /** Reason of a script rejection still unhandled after {@link drain}, if any. */
  unhandled(): { readonly reason: unknown } | undefined
  /** Stop accepting host calls; the realm is released once in-flight host operations settle. */
  close(): void
}

const noop = (): void => {}

function flushRejectionEvents(): Promise<void> {
  // Node emits `unhandledRejection` after the microtask queue drains, before the next macrotask.
  return new Promise<void>(resolve => setImmediate(resolve))
}

export function openVmRejectionScope(vmContext: Context): VmRejectionScope {
  const VmPromise = new Script('Promise').runInContext(vmContext) as PromiseConstructor
  const proto = VmPromise.prototype as object
  const sink: RealmSink = { unhandled: new Map() }
  const inFlight = new Set<Promise<void>>()
  let closed = false
  registerRealm(proto, sink)

  const releaseWhenIdle = (): void => {
    if (!closed || inFlight.size > 0) return
    // Continuations of the last settled host op run as microtasks; release after their events flush.
    setImmediate(() => {
      if (inFlight.size === 0) releaseRealm(proto)
    })
  }

  return {
    run<T>(op: () => Promise<T> | T): Promise<T> {
      if (closed) return new VmPromise<T>(noop)
      let hostPromise: Promise<T>
      try {
        hostPromise = Promise.resolve(op())
      } catch (err) {
        hostPromise = Promise.reject(err)
      }
      const settled = hostPromise.then(noop, noop).then(() => {
        // The realm-side resolution (and every continuation awaiting it) runs in the realm's own bounded drain.
        scheduleRealmDrain(vmContext)
        inFlight.delete(settled)
        releaseWhenIdle()
      })
      inFlight.add(settled)
      return new VmPromise<T>((resolve, reject) => {
        hostPromise.then(resolve, reject)
      })
    },
    async drain(): Promise<void> {
      do {
        await Promise.all([...inFlight])
        await flushRejectionEvents()
      } while (inFlight.size > 0)
    },
    unhandled() {
      for (const reason of sink.unhandled.values()) return { reason }
      return undefined
    },
    close(): void {
      if (closed) return
      closed = true
      releaseWhenIdle()
    },
  }
}
