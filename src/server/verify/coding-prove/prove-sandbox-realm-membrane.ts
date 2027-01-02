/**
 * Proof-script sandbox realm (`layer: verify`): the realm toolkit, the host -> sandbox value membrane, and
 * `buildProveSandboxGlobals`. Re-exported by `prove-sandbox-api.ts`.
 */

import { isNativeError, isPromise, isUint8Array } from 'node:util/types'
import { type Context, Script } from 'node:vm'

import { isProveResponseView, ProveBlobSnapshot } from './prove-web-response.ts'
import { installProveBinaryRealm } from './prove-sandbox-binary.ts'
import { realmShimBridge, responseViewShapeOf } from './prove-realm-shim-bridge.ts'
import {
  installProveEventSourceRealm,
  RealmEventSourceSpec,
  type RealmEventSourceFactory,
} from './prove-realm-event-source.ts'
import {
  installProveFetchWebRealm,
  isProveFetchMarker,
  type ProveFetchWebRealm,
} from './prove-realm-fetch-web.ts'
import { openProveRealm, type ProveRoundClock } from './prove-realm-microtasks.ts'
import { installProveTimerRealm, type ProveTimerPort } from './prove-realm-timers.ts'
import {
  materializeRealmArgument,
  realmArgumentIdentity,
  unboxRealmValue,
} from './vm-rejection-scope.ts'
import { registerRealmShimPrototype } from './prove-realm-snapshot.ts'
import { installProveDomRealm } from './prove-dom-linkedom.ts'
import { installProveResponseRealm } from './prove-sandbox-response.ts'
import { noteRealmCopy } from './prove-realm-copy-identity.ts'
import { isUsersSlotMap, type UsersSlotMiss, usersSlotMapMiss } from './prove-users-slot-guard.ts'
import {
  HOST_ERROR_OF_MIRROR,
  isPrimitive,
  ProveSandboxApiMisuseError,
  seeThroughHasInstance,
} from './prove-sandbox-misuse.ts'

const KOVO_FETCH_USAGE =
  'await owner.fetch(url, { method?, json?, form?, query?, headers? }) (const { owner } = kovo.users, or kovo.user(id))'

/** Sandbox-realm toolkit, compiled inside each context. Everything the script can reach is built from the
 *  realm's OWN intrinsics, so `x.constructor.constructor` always lands on the realm `Function`, which
 *  `codeGeneration.strings: false` disables. Host functions only ever live in closures of these helpers. */
const REALM_TOOLKIT_SOURCE = `'use strict';
(bridge) => {
  const O = Object
  const ADOPT = {}
  let adopted
  const wrapHost = call => (...args) => call(args)
  const makeError = (typeErr, name, message, stack, extra) => {
    const e = typeErr ? new TypeError(message) : new Error(message)
    O.defineProperty(e, 'name', { value: name, writable: true, configurable: true })
    if (typeof stack === 'string') O.defineProperty(e, 'stack', { value: stack, writable: true, configurable: true })
    for (const k of O.keys(extra)) e[k] = extra[k]
    return e
  }
  const pairs = h => bridge.pairs(h).map(([k, v]) => [k, v])
  class URLSearchParams {
    #h
    constructor(init) {
      if (init === ADOPT) { this.#h = adopted; adopted = undefined } else this.#h = bridge.newParams(init)
      bridge.registerParams(this, this.#h)
    }
    get size() { return bridge.get(this.#h, 'size') }
    append(k, v) { bridge.call(this.#h, 'append', [String(k), String(v)]) }
    delete(k, v) { bridge.call(this.#h, 'delete', v === undefined ? [String(k)] : [String(k), String(v)]) }
    get(k) { return bridge.call(this.#h, 'get', [String(k)]) }
    getAll(k) { return [...bridge.call(this.#h, 'getAll', [String(k)])] }
    has(k, v) { return bridge.call(this.#h, 'has', v === undefined ? [String(k)] : [String(k), String(v)]) }
    set(k, v) { bridge.call(this.#h, 'set', [String(k), String(v)]) }
    sort() { bridge.call(this.#h, 'sort', []) }
    toString() { return bridge.call(this.#h, 'toString', []) }
    entries() { return pairs(this.#h)[Symbol.iterator]() }
    keys() { return pairs(this.#h).map(p => p[0])[Symbol.iterator]() }
    values() { return pairs(this.#h).map(p => p[1])[Symbol.iterator]() }
    forEach(cb, thisArg) { for (const [k, v] of pairs(this.#h)) cb.call(thisArg, v, k, this) }
    [Symbol.iterator]() { return this.entries() }
  }
  const URL_PARTS = ['href', 'protocol', 'username', 'password', 'host', 'hostname', 'port', 'pathname', 'search', 'hash']
  class URL {
    #sp
    constructor(url, base) { bridge.newUrl(this, String(url), base === undefined ? undefined : String(base)) }
    static canParse(url, base) { return bridge.canParseUrl(String(url), base === undefined ? undefined : String(base)) }
    get origin() { return bridge.urlPart(this, 'origin') }
    get searchParams() {
      if (!this.#sp) { adopted = bridge.urlParams(this); this.#sp = new URLSearchParams(ADOPT) }
      return this.#sp
    }
    toString() { return bridge.urlPart(this, 'href') }
    toJSON() { return bridge.urlPart(this, 'href') }
  }
  for (const part of URL_PARTS) {
    O.defineProperty(URL.prototype, part, {
      get() { return bridge.urlPart(this, part) },
      set(v) { bridge.urlPart(this, part, String(v)) },
      configurable: true,
    })
  }
  class TextEncoder {
    get encoding() { return 'utf-8' }
    encode(input = '') { return new Uint8Array(bridge.encode(String(input))) }
  }
  class TextDecoder {
    #h
    constructor(label = 'utf-8', opts) {
      this.#h = bridge.newDecoder(String(label), { fatal: !!(opts && opts.fatal), ignoreBOM: !!(opts && opts.ignoreBOM) })
    }
    get encoding() { return bridge.get(this.#h, 'encoding') }
    decode(input, opts) { return bridge.call(this.#h, 'decode', input === undefined ? [] : [input, { stream: !!(opts && opts.stream) }]) }
  }
  const btoa = s => bridge.btoa(String(s))
  const atob = s => bridge.atob(String(s))
  const poison = name => function () { throw bridge.poison(name) }
  // A response view / \`kovo.users\` map fails fast on a member it lacks (\`miss(k)\`: a realm error). Inherited members and the generic serializer probes
  // (promise \`then\`, JSON \`toJSON\`, error-shape \`name\`/\`message\` read by host value formatting) read through.
  const passThrough = new Set(['then', 'toJSON', 'name', 'message'])
  const guardView = (copy, miss) => new Proxy(copy, {
    get(t, k, r) {
      if (typeof k !== 'string' || k in t || passThrough.has(k)) return Reflect.get(t, k, r)
      throw miss(k)
    },
  })
  for (const C of [Promise, Promise.prototype]) O.freeze(C)
  O.preventExtensions(O.prototype)
  // The realm Blob class, bound once after the binary realm installs it (a script-reassigned global is never read).
  let RealmBlob = null
  return {
    wrapHost, makeError, guardView,
    bindBlob: B => { if (RealmBlob === null) RealmBlob = B },
    newBlob: (bytes, type) => new RealmBlob([new Uint8Array(bytes)], { type }),
    newObject: () => ({}),
    newArray: () => [],
    newBytes: bytes => new Uint8Array(bytes),
    newDate: ms => new Date(ms),
    newUrl: href => new URL(href),
    Promise,
    ObjectProto: O.prototype,
    FunctionProto: Function.prototype,
    globals: { URL, URLSearchParams, TextEncoder, TextDecoder, btoa, atob, fetch: poison('fetch'), WebSocket: poison('WebSocket') },
  }
}`

/** Compiled once per process: a `Script` holds no realm state, each round realm evaluates it afresh. */
const REALM_TOOLKIT = new Script(REALM_TOOLKIT_SOURCE, {
  filename: 'kovo-sandbox-realm.js',
})

interface RealmToolkit {
  readonly wrapHost: (call: (args: unknown[]) => unknown) => (...args: unknown[]) => unknown
  readonly makeError: (
    typeErr: boolean,
    name: string,
    message: string,
    stack: string | undefined,
    extra: object,
  ) => object
  readonly guardView: (copy: object, miss: (key: string) => unknown) => object
  readonly newObject: () => Record<string, unknown>
  readonly newArray: () => unknown[]
  readonly newBytes: (bytes: Uint8Array) => Uint8Array
  readonly newDate: (ms: number) => Date
  readonly newUrl: (href: string) => object
  /** Bind the realm `Blob` class `newBlob` constructs (once, after `installProveBinaryRealm`). */
  readonly bindBlob: (blobClass: unknown) => void
  readonly newBlob: (bytes: Uint8Array, type: string) => object
  readonly Promise: PromiseConstructor
  readonly ObjectProto: object
  readonly FunctionProto: object
  readonly globals: Record<string, unknown>
}

/** Host intrinsic error constructors are never patched (only host-defined error classes learn mirrors). */
const HOST_INTRINSIC_ERRORS: ReadonlySet<unknown> = new Set([
  Error,
  TypeError,
  RangeError,
  SyntaxError,
  ReferenceError,
  EvalError,
  URIError,
  AggregateError,
  globalThis.DOMException,
])

/** Host-realm membership by prototype chain. A null-prototype chain is realm-ambiguous: inert data may be copied, but a
 *  promise or function is host-realm ONLY when its chain reaches the host `Object.prototype` (a script can strip the
 *  prototype of its own promise / function, which must never be driven by host resolvers or host-arg callbacks). */
function isHostRealmValue(v: object, tk: RealmToolkit): boolean {
  for (
    let p = Object.getPrototypeOf(v) as object | null;
    p !== null;
    p = Object.getPrototypeOf(p) as object | null
  ) {
    if (p === tk.ObjectProto || p === tk.FunctionProto) return false
    if (p === Object.prototype) return true
  }
  return typeof v !== 'function' && !isPromise(v)
}

/** Host -> sandbox value membrane: primitives pass; host functions become realm arrows; promises become realm
 *  promises; errors become realm mirrors (see-through `instanceof` host-side); data objects / arrays / bytes are
 *  copied into realm objects (frozen when the source was). Realm values pass through untouched. */
function createRealmMembrane(
  tk: RealmToolkit,
  drainRealm: () => void,
  shims: Set<unknown>,
  /** The realm `EventSource` factory a host `RealmEventSourceSpec` (a `kovo.users` entry's member) crosses into. */
  eventSourceOf: RealmEventSourceFactory,
  /** The realm fetch pieces the `res.body` / `headers.entries()` / `res.formData()` markers cross into. */
  web: ProveFetchWebRealm,
) {
  const [seen, hostMethods] = [new WeakMap<object, unknown>(), new WeakSet<object>()]
  /** Guarded realm response view -> its plain realm copy (host code reads the copy, never the fail-fast trap). */
  const unguarded = new WeakMap<object, object>()
  // Captured before any script runs (realm `Promise.prototype` is frozen): script code cannot swap either `then`.
  const [hostThen, realmThen] = [Promise.prototype.then, tk.Promise.prototype.then]
  const toRealmError = (err: unknown): unknown => {
    if (!(err instanceof Error)) return toRealm(err)
    const ctor = (err as { constructor?: unknown }).constructor
    if (
      typeof ctor === 'function' &&
      !HOST_INTRINSIC_ERRORS.has(ctor) &&
      !Object.prototype.hasOwnProperty.call(ctor, Symbol.hasInstance)
    ) {
      // Host error classes learn to recognize their realm mirrors (host classification is by `instanceof`).
      Object.defineProperty(ctor, Symbol.hasInstance, {
        value: seeThroughHasInstance,
        configurable: true,
      })
    }
    const extra = tk.newObject()
    for (const [k, v] of Object.entries(err)) if (isPrimitive(v) || v === null) extra[k] = v
    const mirror = tk.makeError(err instanceof TypeError, err.name, err.message, err.stack, extra)
    HOST_ERROR_OF_MIRROR.set(mirror, err)
    return mirror
  }
  const wrapFn = (fn: (...a: unknown[]) => unknown) =>
    tk.wrapHost(args => {
      let out: unknown
      try {
        out = fn(...args.map(toHostArg))
      } catch (err) {
        throw toRealmError(err)
      }
      return toRealm(out)
    })
  // Realm data args become host copies under the realm watchdog; realm shim instances keep their registry identity.
  const argIdentity = realmArgumentIdentity(v => unguarded.get(v) ?? v, shims, hostMethods)
  // Realm callbacks handed to the host resolve thenables INSIDE the realm (a script thenable never sees host resolving
  // functions) and receive host arguments as realm views (`toRealm`: no host function ever reaches script code);
  const toHostArg = (arg: unknown): unknown =>
    typeof arg === 'function'
      ? (...a: unknown[]) => {
          drainRealm() // a host-entered callback's realm microtasks run in the next bounded drain
          const out = (arg as (...x: unknown[]) => unknown)(...a.map(toRealm))
          return out !== null && (typeof out === 'object' || typeof out === 'function')
            ? tk.Promise.resolve(out)
            : out
        }
      : arg !== null && typeof arg === 'object'
        ? materializeRealmArgument(arg, argIdentity)
        : arg
  function toRealm(raw: unknown): unknown {
    // A callback result a bridge hands back (`kovo.setup`, `kovo.fork`) stays boxed across every host promise until here.
    const v = unboxRealmValue(raw)
    if (v === null || (typeof v !== 'object' && typeof v !== 'function')) return v
    const promise = isPromise(v)
    if (!promise && !isHostRealmValue(v, tk)) return v
    const cached = seen.get(v)
    if (cached !== undefined) return cached
    let out: unknown
    if (promise) {
      // Never `v.then` (a realm promise may carry a script-owned `then`): the captured intrinsic `then` of the
      // promise's own realm, with callbacks of that realm, so no host function ever reaches script code.
      const host = isHostRealmValue(v, tk)
      out = new tk.Promise((resolve, reject) => {
        const onValue = (r: unknown) => (resolve(toRealm(r)), drainRealm())
        const onError = (e: unknown) => (reject(toRealmError(e)), drainRealm())
        // Settling reads the value's `then` (script code for a realm value): a realm job, bounded by the drain.
        const then = host ? hostThen : realmThen
        then.call(
          v,
          tk.wrapHost(a => onValue(a[0])),
          tk.wrapHost(a => onError(a[0])),
        )
        // A host promise settles outside any drain, so its queued realm job needs one.
        if (host) hostThen.call(v, drainRealm, drainRealm)
      })
    } else if (v instanceof Error || isNativeError(v)) {
      return toRealmError(v)
    } else if (typeof v === 'function') {
      const fn = wrapFn(v as (...a: unknown[]) => unknown)
      hostMethods.add(fn)
      // A callable host namespace (`kovo.crossSite.submitForm`): its enumerable members cross like a record's.
      for (const [key, member] of Object.entries(v))
        Object.defineProperty(fn, key, { value: toRealm(member), enumerable: true })
      out = fn
    } else if (isUint8Array(v)) {
      out = tk.newBytes(v)
    } else if (v instanceof ArrayBuffer) {
      out = tk.newBytes(new Uint8Array(v)).buffer
    } else if (v instanceof Date) {
      out = tk.newDate(v.getTime())
    } else if (v instanceof URL) {
      out = tk.newUrl(v.href)
    } else if (v instanceof ProveBlobSnapshot) {
      out = tk.newBlob(v.bytes, v.type)
    } else if (v instanceof RealmEventSourceSpec) {
      out = eventSourceOf(wrapFn(v.fetch as (...a: unknown[]) => unknown), v.baseUrl)
    } else if (isProveFetchMarker(v)) {
      out = web.markerToRealm(v, toRealm, wrapFn)
    } else {
      const copy = Array.isArray(v) ? tk.newArray() : tk.newObject()
      seen.set(v, copy)
      for (const key of Object.keys(v)) {
        const get = Object.getOwnPropertyDescriptor(v, key)?.get
        if (get === undefined) {
          ;(copy as Record<string, unknown>)[key] = toRealm((v as Record<string, unknown>)[key])
          continue
        }
        // A lazy host accessor (`kovo.users.disposableUser`) copies on first read behind a realm getter (`wrapFn`).
        let read: { readonly value: unknown } | null = null
        Object.defineProperty(copy, key, {
          enumerable: true,
          get: wrapFn(() => (read ??= { value: toRealm(Reflect.apply(get, v, [])) }).value),
        })
      }
      // A host record's coercion guard (structured mints) and fetch-`Headers` iterator cross as wrapped realm arrows.
      for (const sym of [Symbol.toPrimitive, Symbol.iterator]) {
        const fn = Object.getOwnPropertyDescriptor(v, sym)?.value as unknown
        if (typeof fn === 'function') Object.defineProperty(copy, sym, { value: toRealm(fn) })
      }
      // Non-enumerable host methods (fetch-style response `headers.get` / `forEach`, a `KovoUser`'s `fetch` and its
      // `EventSource` class) cross as non-enumerable wrapped realm values, so key enumeration of the copy still lists
      // only the record's data. So do the users `kovo.users` holds under their persona ids.
      const hiddenUsers = isUsersSlotMap(v)
      for (const key of Object.getOwnPropertyNames(v)) {
        const desc = Object.getOwnPropertyDescriptor(v, key)
        const method =
          typeof desc?.value === 'function' || desc?.value instanceof RealmEventSourceSpec
        if ((method || hiddenUsers) && desc?.enumerable === false)
          Object.defineProperty(copy, key, { value: toRealm(desc.value) })
      }
      const view = isProveResponseView(v)
      if (view) web.defineBodyUsed(copy as object)
      out = Object.isFrozen(v) ? Object.freeze(copy) : copy
      const miss = view ? responseViewMiss(v) : usersSlotMapMiss(v)
      if (miss !== undefined) {
        const misuse = (key: unknown) => new ProveSandboxApiMisuseError(...miss(String(key)))
        const guarded = tk.guardView(out as object, wrapFn(misuse))
        unguarded.set(guarded, out as object)
        // A guarded view handed back as an argument (`kovo.jar({ from: res })`) is copied off this plain copy.
        noteRealmCopy(out as object, v)
        out = guarded
      }
      noteRealmCopy(out as object, v)
    }
    seen.set(v, out)
    return out
  }
  return { toRealm, toRealmError }
}

/** A script read of a member the `kovo.http` response view does not have. */
function responseViewMiss(v: object): UsersSlotMiss {
  const shape = responseViewShapeOf(v)
  return key => [
    `user.fetch response has no member "${key}" (test presence with '${key}' in r)`,
    shape,
  ]
}

function poisonedGlobalError(name: string): ProveSandboxApiMisuseError {
  return new ProveSandboxApiMisuseError(
    `${name} is not available in proof scripts; send through kovo.users (owner.fetch), sockets via kovo.ws`,
    KOVO_FETCH_USAGE,
  )
}

/** Host functions a round exposes as script globals beside `kovo` (each crosses the realm membrane like a `kovo.*` member). */
export interface ProveScriptGlobals {
  /** `afterEach(fn)`: a LIFO post-settlement cleanup whose failures become `cleanup_warnings` (`prove-host-sandbox.ts`). */
  readonly afterEach: (fn: unknown) => void
  /** The host half of the standard `setTimeout` / `clearTimeout` (`prove-realm-timers.ts`). */
  readonly timers: ProveTimerPort
}

/** Proof-script sandbox: a contextified global (`openProveRealm`: strict options, own microtask queue drained under `clock`;
 *  a later `createContext` returns it unchanged) with a membrane-wrapped `kovo`, buffered `console`, realm shims (`URL`, `URLSearchParams`,
 *  `TextEncoder` / `TextDecoder`, `btoa` / `atob`), `Buffer` / `Blob` / `File`, read-only `DOMParser` + form-aware `FormData`
 *  (`installProveDomRealm`), a standard `Response` (`installProveResponseRealm`), per-user `EventSource`
 *  (`installProveEventSourceRealm`), standard `setTimeout` / `clearTimeout` (`installProveTimerRealm`), poisoned
 *  `fetch` / `WebSocket`; no `require` / I/O / `process`, realm-own intrinsics. */
export function buildProveSandboxGlobals(
  kovo: object,
  /** Buffered, bounded `console` (`buildProveConsole`): never writes to the host's stdout / stderr. */
  consoleApi: object,
  clock: ProveRoundClock,
  scriptGlobals: ProveScriptGlobals,
): Context {
  const { realm: sandbox, drain } = openProveRealm(clock)
  // The realm shims call the bridge only at script time; it is filled in once the membrane exists.
  const bridge: Record<string, unknown> = {}
  const factory = REALM_TOOLKIT.runInContext(sandbox) as (b: object) => RealmToolkit
  const tk = factory(bridge)
  const shims = new Set<unknown>()
  const eventSourceOf = installProveEventSourceRealm(sandbox, tk.globals['URL'])
  const web = installProveFetchWebRealm(sandbox)
  const membrane = createRealmMembrane(tk, drain, shims, eventSourceOf, web)
  Object.assign(bridge, realmShimBridge(membrane, { poison: poisonedGlobalError }))
  sandbox['kovo'] = membrane.toRealm(kovo)
  sandbox['console'] = membrane.toRealm(consoleApi)
  sandbox['afterEach'] = membrane.toRealm(scriptGlobals.afterEach)
  const binary = installProveDomRealm(sandbox, membrane, installProveBinaryRealm(sandbox, membrane))
  const classes = { ...tk.globals, ...binary }
  tk.bindBlob(classes['Blob'])
  for (const [name, value] of Object.entries({
    ...classes,
    ...installProveResponseRealm(sandbox, membrane, classes),
    ...web.bind(membrane, classes),
    ...installProveTimerRealm(sandbox, membrane, scriptGlobals.timers),
  }))
    sandbox[name] = value
  const protos = Object.values(sandbox).flatMap(g =>
    typeof g === 'function' ? [(g as { readonly prototype?: unknown }).prototype] : [],
  )
  for (const proto of [...protos, ...web.shimPrototypes]) {
    if (proto === null || typeof proto !== 'object') continue
    shims.add(proto)
    registerRealmShimPrototype(proto)
  }
  return sandbox
}
