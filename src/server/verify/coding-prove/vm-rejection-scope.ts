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
 * Attribution and description never run script code on the host rejection queue: the prototype walk stops at a Proxy
 * (a script-built chain), which then attributes the rejection to the round whose realm code rejected it (the scope's
 * owner token, carried by `AsyncLocalStorage`, which Node restores for the `unhandledRejection` event) and never to any
 * other open round; a floating reason is described from data descriptors only (`scriptFreeDataOf`).
 *
 * Interception is exclusive (a `process.on` listener cannot stop other listeners or the test runner
 * from treating a contained rejection as fatal), installed only while at least one realm is registered
 * and removed when the last one is released (deterministic disposal). Rejection events that do not
 * belong to a registered realm are forwarded untouched.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { types } from 'node:util'
import { type Context, Script } from 'node:vm'
import {
  callInRealm,
  REALM_PROMISE,
  runOnHostQueue,
  scheduleRealmDrain,
} from './prove-realm-microtasks.ts'
import { hostIntrinsicCopyOf, scriptFreeDataOf } from './prove-realm-snapshot.ts'
import { noteArgumentCopyOfRealmCopy } from './prove-realm-copy-identity.ts'

interface RealmSink {
  /** VM-realm promises currently rejected without a handler -> rejection reason. */
  readonly unhandled: Map<object, unknown>
  /** The round's owner token: the async context of every realm entry of the round carries it ({@link roundOwner}). */
  readonly owner: object
}

/** Registered realm `Promise.prototype` -> its round's sink. */
const activeRealms = new Map<object, RealmSink>()

/**
 * The owner token of the round whose realm code runs. Node emits `unhandledRejection` in the async context the promise was
 * rejected in, so a rejection the prototype walk cannot attribute still names its own round (a stale token names none).
 */
const roundOwner = new AsyncLocalStorage<object>()

function ownerSink(): RealmSink | undefined {
  const owner = roundOwner.getStore()
  for (const sink of activeRealms.values()) if (sink.owner === owner) return sink
  return undefined
}

/**
 * The round a rejected promise belongs to, found by walking its prototype chain without running script code: the walk
 * never steps into a Proxy (its `getPrototypeOf` trap is script code). Only a script builds such a chain: it is
 * attributed to the round that rejected it (its async-context owner), never broadcast into other open rounds.
 */
function sinkFor(promise: unknown): RealmSink | undefined {
  if (promise === null || typeof promise !== 'object' || types.isProxy(promise)) return undefined
  for (let p = Reflect.getPrototypeOf(promise); p !== null; p = Reflect.getPrototypeOf(p)) {
    if (types.isProxy(p)) return ownerSink()
    const sink = activeRealms.get(p)
    if (sink) return sink
  }
  return undefined
}

/**
 * A late handler settles the floating rejection in the one round that recorded that exact promise. Node emits
 * `rejectionHandled` outside the rejecting async context (no owner token), so a Proxy-chain promise is matched by the
 * identity its round recorded, never re-attributed (and never cleared from another round, which never recorded it).
 */
function settleRecorded(promise: unknown): boolean {
  if (promise === null || typeof promise !== 'object') return false
  for (const sink of activeRealms.values()) if (sink.unhandled.delete(promise)) return true
  return false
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
  } else if (event === 'rejectionHandled' && settleRecorded(args[0])) {
    return true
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

/**
 * Short description of an arbitrary (possibly cross-realm) rejection reason, read on the host without running script
 * code: a primitive's own text, else a data `message` on a trap-free chain (never a getter, a Proxy trap or `toString`).
 */
export function describeRejection(reason: unknown): string {
  if (reason === null || (typeof reason !== 'object' && typeof reason !== 'function'))
    return String(reason)
  const message = scriptFreeDataOf(reason, 'message')
  if (typeof message === 'string') return message
  return types.isProxy(reason) ? 'a Proxy rejection reason' : 'a non-Error rejection reason'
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
  /**
   * Call a script callback (`fn`, possibly a membrane-wrapped host arrow around script code) as a job of the realm's
   * own queue through {@link callInRealm} and a realm-compiled trampoline: the callback, its awaited result and the
   * reading of a thrown reason's `name` / `message` all run inside a watchdog-bounded realm drain, never on the host
   * stack. The host promise never rejects; a drain terminated at the deadline leaves it pending (the round expires).
   */
  call(fn: (...args: unknown[]) => unknown, args: readonly unknown[]): Promise<RealmCallOutcome>
}

/**
 * A script callback's thrown value, sealed in a host closure: host code holds no reference it could read (a getter,
 * a Proxy trap, `toString`), it can only re-raise the value (`realmCallValue`) into the calling realm job.
 */
export interface RealmReason {
  readonly raise: () => never
}

const sealRealmReason = (reason: unknown): RealmReason =>
  Object.freeze({
    raise: (): never => {
      throw reason
    },
  })

/**
 * A script callback's settled outcome: a failure's `name` / `message` are strings described inside the realm; its
 * `reason` seals the thrown value itself, which only {@link realmCallValue} re-raises (into the calling realm job).
 */
export type RealmCallOutcome =
  | { readonly ok: true; readonly value: unknown }
  | {
      readonly ok: false
      readonly name: string
      readonly message: string
      readonly reason: RealmReason
    }

/** Realm value box -> the realm object / function it seals ({@link realmCallValue}). */
const realmValueBoxes = new WeakMap<object, unknown>()

/**
 * The value of a settled script callback, or its own thrown reason re-raised by reference (never read on the host), so a
 * bridge awaiting a callback (`kovo.settle` read, `kovo.diff` arm, `afterEach`) fails exactly as the
 * callback did and the reason reaches the script (or the round's verdict) through the scope's realm-side rejection.
 * A bridge settles HOST promises with the value, and host promise resolution reads `then` on the host queue, outside the
 * round watchdog: a realm object / function (a `then` getter, a Proxy, a thenable) therefore crosses sealed in a frozen
 * null-prototype box host resolution reads nothing from; only {@link unboxRealmValue} hands the value back to the realm.
 */
export function realmCallValue(outcome: RealmCallOutcome): unknown {
  if (!outcome.ok) return outcome.reason.raise()
  const value = outcome.value
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return value
  const box: object = Object.freeze(Object.create(null) as object)
  realmValueBoxes.set(box, value)
  return box
}

/** The realm value a {@link realmCallValue} box seals (for a realm-bound argument or result); any other value as is. */
export function unboxRealmValue(v: unknown): unknown {
  return v !== null && typeof v === 'object' && realmValueBoxes.has(v) ? realmValueBoxes.get(v) : v
}

const noop = (): void => {}

/** A settled host capability: carried by a host promise that never rejects (Node never tracks it). */
type HostOpOutcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: unknown }

/** Start `op` (on the host queue) and settle its outcome; a synchronous throw is a failed outcome. */
function startHostOp<T>(op: () => Promise<T> | T, settle: (o: HostOpOutcome<T>) => void): void {
  const fail = (error: unknown): void => settle({ ok: false, error })
  try {
    Promise.resolve(op()).then(value => settle({ ok: true, value }), fail)
  } catch (error) {
    fail(error)
  }
}

/**
 * Realm-side trampoline: `job` becomes a realm function, so a host promise reaction running it is a job of the realm's
 * own queue (it runs only inside a watchdog-bounded realm drain), and a throw rejects a promise of that realm (an
 * attributable script rejection) instead of a host promise. Compiled per realm before any script runs: intrinsics only.
 */
const REALM_JOB = new Script('(job) => (arg) => { void (async () => job(arg))() }', {
  filename: 'kovo-rejection-scope.js',
})

type RealmJob = <A>(job: (arg: A) => void) => (arg: A) => void

/**
 * Realm-side callback trampoline (see {@link VmRejectionScope.call}): intrinsics captured before any script runs, so a
 * script patching `Reflect` / `JSON` / `String` later changes nothing. The outcome is a null-prototype literal (no
 * script `Object.prototype.then` can adopt it) the host reads by own data properties only (never a script getter).
 */
const REALM_CALL = new Script(
  `(() => {
    const [apply, stringify, toString] = [Reflect.apply, JSON.stringify, String]
    const read = (error, key) => {
      try {
        const v = error[key]
        return typeof v === 'string' ? v : undefined
      } catch {
        return undefined
      }
    }
    const format = v => {
      try {
        if (typeof v === 'function') return '[function]'
        if (typeof v === 'symbol') return '[symbol]'
        if (typeof v === 'bigint') return toString(v) + 'n'
        if (v === null || typeof v !== 'object') return toString(v)
        const text = stringify(v)
        return typeof text === 'string' ? text : toString(v)
      } catch {
        return '[unformattable value]'
      }
    }
    return async (fn, args) => {
      try {
        return { __proto__: null, ok: true, value: await apply(fn, undefined, args) }
      } catch (error) {
        const name = read(error, 'name') ?? (error === null ? 'null' : typeof error)
        return { __proto__: null, ok: false, name, message: read(error, 'message') ?? format(error), reason: error }
      }
    }
  })()`,
  { filename: 'kovo-realm-call.js' },
)

type RealmCall = (fn: (...args: unknown[]) => unknown, args: readonly unknown[]) => unknown

const UNREADABLE_CALL_MESSAGE = 'script callback outcome unreadable'
const unreadableCallOutcome = (): RealmCallOutcome => ({
  ok: false,
  name: 'Error',
  message: UNREADABLE_CALL_MESSAGE,
  reason: sealRealmReason(new Error(UNREADABLE_CALL_MESSAGE)),
})

/** Host-realm copy of the trampoline's settled object: own data properties only, every failure field a string. */
function realmCallOutcomeOf(settled: unknown): RealmCallOutcome {
  if (settled === null || typeof settled !== 'object' || types.isProxy(settled))
    return unreadableCallOutcome()
  const own = (key: string): unknown => Reflect.getOwnPropertyDescriptor(settled, key)?.value
  if (own('ok') === true) return { ok: true, value: own('value') }
  const [name, message] = [own('name'), own('message')]
  if (typeof name !== 'string' || typeof message !== 'string') return unreadableCallOutcome()
  return { ok: false, name, message, reason: sealRealmReason(own('reason')) }
}

const CALL_SITE_FRAME = '    at <kovo capability call>'

/**
 * Reject with `reason`, its stack first gaining the realm call site's frames (as V8 appends `at async` frames), so it
 * still names the calling script line. `reason` may be script-controlled (a callback's throw): only ever called from a
 * realm job, where anything the checks run (proxy traps, stack getters, `Error.prepareStackTrace`) is bounded.
 */
function rejectWithCallSite(
  reject: (reason: unknown) => void,
  reason: unknown,
  callSiteStack: string | undefined,
): void {
  try {
    appendCallSite(reason, callSiteStack)
  } finally {
    reject(reason)
  }
}

function appendCallSite(error: unknown, callSiteStack: string | undefined): void {
  // `isNativeError` first: a brand check that never runs a proxy trap (a Proxy is never a native error).
  if (callSiteStack === undefined || !types.isNativeError(error) || !(error instanceof Error))
    return
  if (typeof error.stack !== 'string') return
  // An error object shared by several failed calls keeps its first call site (its stack never grows per call).
  if (error.stack.includes(CALL_SITE_FRAME)) return
  const frames = callSiteStack.slice(callSiteStack.indexOf('\n') + 1)
  // `Reflect.set`: a frozen / accessor-guarded error keeps its own stack.
  Reflect.set(error, 'stack', `${error.stack}\n${CALL_SITE_FRAME}\n${frames}`)
}

function flushRejectionEvents(): Promise<void> {
  // Node emits `unhandledRejection` after the microtask queue drains, before the next macrotask.
  return new Promise<void>(resolve => setImmediate(resolve))
}

export function openVmRejectionScope(vmContext: Context): VmRejectionScope {
  const VmPromise = REALM_PROMISE.runInContext(vmContext) as PromiseConstructor
  const proto = VmPromise.prototype as object
  const inRealm = REALM_JOB.runInContext(vmContext) as RealmJob
  const realmCall = REALM_CALL.runInContext(vmContext) as RealmCall
  const owner = Object.freeze({})
  const sink: RealmSink = { unhandled: new Map(), owner }
  const inFlight = new Set<Promise<void>>()
  let closed = false
  registerRealm(proto, sink)
  // The round's host code continues in its owner's context: its script start (and every continuation it schedules) is
  // owned by this round. `call` / `run` re-enter the owner explicitly for realm entries they make from host contexts.
  roundOwner.enterWith(owner)

  const releaseWhenIdle = (): void => {
    if (!closed || inFlight.size > 0) return
    // Continuations of the last settled host op run in the realm drain it just scheduled; release after their events
    // flush (the same host-queue hop as `scheduleRealmDrain`, so this macrotask is armed after that drain's).
    runOnHostQueue(() =>
      setImmediate(() => {
        if (inFlight.size === 0) releaseRealm(proto)
      }),
    )
  }

  return {
    run<T>(op: () => Promise<T> | T): Promise<T> {
      if (closed) return new VmPromise<T>(noop)
      // `run` is entered from realm code under the round's V8 watchdog, so while it runs only never-rejecting host
      // promises exist: `op` starts on the host microtask queue, outside that watchdog. A termination landing between
      // a host promise that may reject and its handler (or swallowing Node's handler-added rejection callback) would
      // otherwise leave an unattributable host rejection that aborts the whole process.
      // The caller's frames (the script line diagnostics name), captured while the realm call is still on the stack.
      const callSite: { stack?: string } = {}
      Error.captureStackTrace(callSite)
      const outcome = new Promise<HostOpOutcome<T>>(settle => {
        runOnHostQueue(() => startHostOp(op, settle))
      })
      const settled = outcome.then(() => {
        // The realm-side resolution (and every continuation awaiting it) runs in the realm's own bounded drain.
        scheduleRealmDrain(vmContext)
        inFlight.delete(settled)
        releaseWhenIdle()
      })
      inFlight.add(settled)
      // Settling reads values the script may control (a fulfilment value's `then`, a failure's stack): a realm job, so
      // no script code ever runs on the host stack outside a bounded drain, and the host `settled` path never depends
      // on it (`drain` / release always complete).
      return roundOwner.run(
        owner,
        () =>
          new VmPromise<T>((resolve, reject) => {
            outcome.then(
              inRealm((o: HostOpOutcome<T>) =>
                o.ok ? resolve(o.value) : rejectWithCallSite(reject, o.error, callSite.stack),
              ),
            )
          }),
      )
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
    call(fn, args) {
      // A bound realm function's reaction is a job of the realm queue: the callback never runs on the host stack.
      // A copied argument's nested script function enters here as its inert stand-in, resolved back only in the realm.
      const callee = realmCallbackOfStandIn.get(fn) ?? fn
      const ran = roundOwner.run(owner, () =>
        callInRealm(vmContext, realmCall as (...a: unknown[]) => unknown, [callee, args]),
      )
      return ran.then(realmCallOutcomeOf, unreadableCallOutcome)
    },
  }
}

/** Inert host stand-in -> the nested script function it replaces in a {@link materializeRealmArgument} copy. */
const realmCallbackOfStandIn = new WeakMap<object, (...args: unknown[]) => unknown>()

const STAND_IN_REFUSAL =
  'a script function inside a kovo.* argument runs only as a host-entered realm callback; ' +
  'the host never calls, coerces or serializes it'

/**
 * A nested script function of a copied argument, replaced by an inert host stand-in: host code calling, coercing or
 * serializing the copy (`String(v)`, a template literal, `JSON.stringify` reaching an own `toString` / `valueOf` /
 * `toJSON`) gets a thrown `TypeError` instead of running script code on the host queue, outside the round's watchdog.
 * The script function itself is entered only through {@link VmRejectionScope.call}, which resolves the stand-in back.
 */
function realmCallbackStandIn(fn: (...args: unknown[]) => unknown): (...args: unknown[]) => never {
  const standIn = (): never => {
    throw new TypeError(STAND_IN_REFUSAL)
  }
  realmCallbackOfStandIn.set(standIn, fn)
  return standIn
}

/** What the realm membrane knows about one realm object's identity (identity-bearing values cross by reference). */
export interface RealmArgumentIdentity {
  /** The object the host reads in place of `v` (a fail-fast response-view proxy -> its plain realm copy). */
  readonly unwrap: (v: object) => object
  /** `v` is an object whose identity the host resolves (a realm shim instance keyed in a host registry). */
  readonly keepsIdentity: (v: object) => boolean
  /** `fn` is a membrane-wrapped host function (never script code), so a copy may carry it as a hidden method. */
  readonly isHostMethod: (fn: unknown) => boolean
}

/**
 * The prove membrane's identity port: `shims` holds the realm shim class prototypes (`URL`, `Blob`, `FormData`, ...)
 * whose exact instances host registries resolve by identity (a Proxy or a script subclass never is one);
 * `hostMethods` the membrane-wrapped host functions.
 */
export function realmArgumentIdentity(
  unwrap: (v: object) => object,
  shims: ReadonlySet<unknown>,
  hostMethods: WeakSet<object>,
): RealmArgumentIdentity {
  return {
    unwrap,
    keepsIdentity: v => !types.isProxy(v) && shims.has(Object.getPrototypeOf(v)),
    isHostMethod: fn => typeof fn === 'function' && hostMethods.has(fn),
  }
}

/**
 * Snapshot one argument a realm script hands a host capability into host-owned data, synchronously in the realm call
 * frame (under the round's V8 watchdog). Host capabilities run later on the host queue ({@link VmRejectionScope.run}),
 * outside that watchdog: a script getter, Proxy trap or class accessor read there could spin the whole process past
 * the round's `timeoutMs`, and a later script mutation would race the read. So every realm data object (plain, array,
 * null-prototype, script class instance, Proxy) becomes a plain host copy of its own enumerable string keys, each read
 * exactly once here. No realm built-in crosses by reference: a brand-checked intrinsic (Date, RegExp, Map, Set, byte
 * view, error, ...) becomes a host-owned copy (`hostIntrinsicCopyOf`). Only functions (callbacks, entered solely
 * through {@link VmRejectionScope.call}) and registry-resolved shims (`URL`, `URLSearchParams`, a `Blob` / `FormData`
 * whose host snapshot the realm pushed under the watchdog, `prove-sandbox-binary.ts`) cross by reference.
 * A record's non-enumerable own host method (a mint's `Symbol.toPrimitive` coercion guard, response `headers.get`) is
 * carried over non-enumerable, mirroring the host -> realm membrane copy; a hidden script function never is. A nested
 * enumerable script function (a `kovo.diff` arm callback, an own `toString` / `valueOf` / `toJSON`) crosses only
 * as its inert stand-in (`realmCallbackStandIn`): no raw realm function ever leaves the membrane inside a copy.
 */
export function materializeRealmArgument(
  value: unknown,
  identity: RealmArgumentIdentity,
  copies = new Map<object, unknown>(),
): unknown {
  if (typeof value === 'function') {
    if (identity.isHostMethod(value)) return value
    const known = copies.get(value)
    if (known !== undefined) return known
    const standIn = realmCallbackStandIn(value as (...args: unknown[]) => unknown)
    copies.set(value, standIn)
    return standIn
  }
  if (value === null || typeof value !== 'object') return value
  const source = identity.unwrap(value)
  const done = copies.get(source)
  if (done !== undefined) return done
  const intrinsic = hostIntrinsicCopyOf(
    source,
    member => materializeRealmArgument(member, identity, copies),
    copy => copies.set(source, copy),
  )
  if (intrinsic !== undefined) return intrinsic.copy
  if (identity.keepsIdentity(source)) return source
  const copy: object = Array.isArray(source) ? [] : {}
  copies.set(source, copy)
  for (const key of Object.keys(source)) {
    const v = materializeRealmArgument(Reflect.get(source, key), identity, copies)
    Object.defineProperty(copy, key, {
      value: v,
      writable: true,
      enumerable: true,
      configurable: true,
    })
  }
  if (Array.isArray(copy)) return copy
  noteArgumentCopyOfRealmCopy(copy, source)
  for (const key of [...Object.getOwnPropertyNames(source), Symbol.toPrimitive]) {
    const desc = Reflect.getOwnPropertyDescriptor(source, key)
    if (desc && !desc.enumerable && identity.isHostMethod(desc.value) && !(key in copy))
      Object.defineProperty(copy, key, { value: desc.value })
  }
  return copy
}
