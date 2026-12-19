/**
 * The prove realm membrane's terminal snapshot: one script-free projection of a script-supplied capability argument
 * into host-owned plain data, taken ONCE before any host coercion (`String(v)`, `Object.entries`, `JSON.stringify`).
 *
 * Host capabilities (`kovo.http`, ...) run on the host queue (`VmRejectionScope.run`), outside the round's V8
 * watchdog. Script code reachable from an argument (a getter, a Proxy trap, an own `toString` / `toJSON`, a patched
 * realm `String.prototype.toString` behind a boxed string, a realm `%TypedArray%.prototype.buffer` getter) must never
 * run there: a non-terminating one hangs the whole process past the round's `timeoutMs`. Getters and traps the script
 * legitimately supplies are already read inside the watchdog by `materializeRealmArgument` (`vm-rejection-scope.ts`);
 * this snapshot then guarantees the host never reaches a live realm object at all:
 *   - it never invokes script code: only brand checks (internal slots) and own DATA descriptors of non-Proxy objects;
 *   - anything that would need script code to read fails closed with a typed refusal: a Proxy, an accessor property, a
 *     function, or an opaque intrinsic (promise, error, regexp, collection);
 *   - byte views / buffers, dates and boxed primitives are re-built as host values through host intrinsics;
 *   - an identity handle crosses by reference only where the caller's policy has a host registry resolving it
 *     (a realm `URLSearchParams` / `Blob` / `FormData` shim); an unresolvable shim becomes a plain copy.
 * The walk is iterative (no host stack overflow on deep nesting) and preserves shared / cyclic references.
 */
import { types } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'

/** A step from the snapshot root: an own property key or an array index. */
export type RealmSnapshotKey = string | number

/** Why a value cannot cross without running script code (or reading an unreadable host slot). */
type RealmSnapshotRefusalKind =
  | 'proxy'
  | 'accessor'
  | 'function'
  | 'opaque_intrinsic'
  | 'unreadable_bytes'

interface RealmSnapshotRefusal {
  readonly kind: RealmSnapshotRefusalKind
  readonly path: readonly RealmSnapshotKey[]
}

type RealmSnapshot =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly refusal: RealmSnapshotRefusal }

export interface RealmSnapshotPolicy {
  /** `v` (never a Proxy, never a brand intrinsic) at `path` is an identity handle that crosses by reference. */
  readonly keepsHandle: (v: object, path: readonly RealmSnapshotKey[]) => boolean
}

/** Host intrinsic accessors, captured at load: they read internal slots and work across realms. */
const getterOf = (proto: object, key: PropertyKey): ((this: unknown) => unknown) => {
  const get = Reflect.getOwnPropertyDescriptor(proto, key)?.get
  if (typeof get !== 'function')
    throw new TypeError(`host intrinsic accessor missing: ${String(key)}`)
  return get
}
const TYPED_ARRAY_PROTO = Reflect.getPrototypeOf(Uint8Array.prototype) as object
const VIEW_SLOTS = {
  typed: ['buffer', 'byteOffset', 'byteLength'].map(k => getterOf(TYPED_ARRAY_PROTO, k)),
  dataView: ['buffer', 'byteOffset', 'byteLength'].map(k => getterOf(DataView.prototype, k)),
}
const typedArrayTag = getterOf(TYPED_ARRAY_PROTO, Symbol.toStringTag)
const HOST_TYPED_ARRAYS: Readonly<Record<string, new (buffer: ArrayBuffer) => ArrayBufferView>> = {
  Int8Array,
  Uint8Array,
  Uint8ClampedArray,
  Int16Array,
  Uint16Array,
  Int32Array,
  Uint32Array,
  Float32Array,
  Float64Array,
  BigInt64Array,
  BigUint64Array,
}

/** A host copy of a byte view / buffer of any realm (same view kind), or `undefined` when its slots are unreadable. */
function hostBytesOf(v: object): object | undefined {
  try {
    if (types.isAnyArrayBuffer(v)) return new Uint8Array(v).slice().buffer
    const [buffer, offset, length] = (
      types.isDataView(v) ? VIEW_SLOTS.dataView : VIEW_SLOTS.typed
    ).map(get => Reflect.apply(get, v, []))
    const bytes = new Uint8Array(buffer as ArrayBuffer, offset as number, length as number).slice()
    if (types.isDataView(v)) return new DataView(bytes.buffer)
    const tag = Reflect.apply(typedArrayTag, v, [])
    if (tag === 'Uint8Array') return bytes
    const HostView = typeof tag === 'string' ? HOST_TYPED_ARRAYS[tag] : undefined
    return HostView === undefined ? undefined : new HostView(bytes.buffer)
  } catch (err) {
    // A detached / out-of-bounds buffer: the host intrinsics throw a host TypeError (never script code).
    if (err instanceof TypeError || err instanceof RangeError) return undefined
    throw err
  }
}

/** The primitive behind a boxed primitive of any realm, read through host `valueOf` intrinsics (internal slots). */
function unboxed(v: object): unknown {
  if (types.isStringObject(v)) return Reflect.apply(String.prototype.valueOf, v, [])
  if (types.isNumberObject(v)) return Reflect.apply(Number.prototype.valueOf, v, [])
  if (types.isBooleanObject(v)) return Reflect.apply(Boolean.prototype.valueOf, v, [])
  if (types.isBigIntObject(v)) return Reflect.apply(BigInt.prototype.valueOf, v, [])
  return Reflect.apply(Symbol.prototype.valueOf, v, [])
}

/** Brand-checked intrinsics with no script-free host copy: they never cross. */
const isOpaqueIntrinsic = (v: object): boolean =>
  types.isPromise(v) ||
  types.isNativeError(v) ||
  types.isRegExp(v) ||
  types.isMap(v) ||
  types.isSet(v) ||
  types.isWeakMap(v) ||
  types.isWeakSet(v) ||
  types.isGeneratorObject(v) ||
  types.isModuleNamespaceObject(v)

/** `v` and every object on its prototype chain is a non-Proxy object: walking / brand-reading it runs no script code. */
export function trapFreeChain(v: object): boolean {
  for (let p: object | null = v; p !== null; p = Reflect.getPrototypeOf(p))
    if (types.isProxy(p)) return false
  return true
}

/**
 * `key` of `v` read without running script code: the first DATA descriptor on a trap-free prototype chain (`undefined`
 * for a primitive, a Proxy anywhere on the chain, or an accessor). The host's one reader of live realm error fields.
 */
export function scriptFreeDataOf(v: unknown, key: string): unknown {
  if (v === null || (typeof v !== 'object' && typeof v !== 'function')) return undefined
  for (let p: object | null = v; p !== null; p = Reflect.getPrototypeOf(p)) {
    if (types.isProxy(p)) return undefined
    const desc = Reflect.getOwnPropertyDescriptor(p, key)
    if (desc !== undefined) return 'value' in desc ? desc.value : undefined
  }
  return undefined
}

const stringOr = (v: unknown, fallback: string): string => (typeof v === 'string' ? v : fallback)
const NEVER_SETTLES = (): void => {}

/**
 * A host-owned copy of a brand-checked realm intrinsic (`undefined`: `v` is none), built through host intrinsics that
 * read internal slots only: a Date / RegExp / byte view becomes the same host kind, a boxed primitive its primitive, a
 * Map / Set a host collection of `entry`-copied members, a native error a host `Error` of its data `name` / `message`,
 * and a promise / weak collection an inert host one (its contents are unobservable without script code). Realm built-ins
 * therefore never cross into a host capability by reference (a patched realm prototype method can never run there).
 */
export function hostIntrinsicCopyOf(
  v: object,
  entry: (member: unknown) => unknown,
  /** Called with a collection copy before its members are copied (a self-containing Map / Set stays finite). */
  adopt: (copy: object) => void,
): { readonly copy: unknown } | undefined {
  if (types.isProxy(v)) return undefined
  if (types.isBoxedPrimitive(v)) return { copy: unboxed(v) }
  if (types.isDate(v))
    return { copy: new Date(Reflect.apply(Date.prototype.getTime, v, []) as number) }
  if (types.isArrayBufferView(v) || types.isAnyArrayBuffer(v)) {
    const copy = hostBytesOf(v)
    if (copy === undefined) throw new TypeError('a detached or unreadable byte buffer cannot cross')
    return { copy }
  }
  // The host structured-clone serializer reads a RegExp's source / flags from its internal slots (no getter runs).
  if (types.isRegExp(v)) return { copy: structuredClone(v) }
  if (types.isMap(v)) {
    const copy = new Map<unknown, unknown>()
    adopt(copy)
    Reflect.apply(Map.prototype.forEach, v, [
      (val: unknown, k: unknown) => copy.set(entry(k), entry(val)),
    ])
    return { copy }
  }
  if (types.isSet(v)) {
    const copy = new Set<unknown>()
    adopt(copy)
    Reflect.apply(Set.prototype.forEach, v, [(val: unknown) => copy.add(entry(val))])
    return { copy }
  }
  if (types.isNativeError(v)) {
    const copy = new Error(stringOr(scriptFreeDataOf(v, 'message'), ''))
    Object.defineProperty(copy, 'name', { value: stringOr(scriptFreeDataOf(v, 'name'), 'Error') })
    return { copy }
  }
  if (types.isPromise(v)) return { copy: new Promise<never>(NEVER_SETTLES) }
  if (types.isWeakMap(v)) return { copy: new WeakMap() }
  if (types.isWeakSet(v)) return { copy: new WeakSet() }
  return undefined
}

class SnapshotRefused extends Error {
  readonly refusal: RealmSnapshotRefusal
  constructor(refusal: RealmSnapshotRefusal) {
    super(refusal.kind)
    this.refusal = refusal
  }
}

interface PendingCopy {
  readonly source: object
  readonly copy: Record<string, unknown> | unknown[]
  readonly path: readonly RealmSnapshotKey[]
}

/** Snapshot `value` into host-owned data without running any script code (see the module doc). */
function snapshotRealmValue(value: unknown, policy: RealmSnapshotPolicy): RealmSnapshot {
  const copies = new Map<object, unknown>()
  const pending: PendingCopy[] = []
  const leaf = (v: unknown, path: readonly RealmSnapshotKey[]): unknown => {
    if (typeof v === 'function') throw new SnapshotRefused({ kind: 'function', path })
    if (v === null || typeof v !== 'object') return v
    // `isProxy` first: every later check is trap-free only on a non-Proxy object.
    if (types.isProxy(v)) throw new SnapshotRefused({ kind: 'proxy', path })
    if (types.isBoxedPrimitive(v)) return unboxed(v)
    if (types.isDate(v)) return new Date(Reflect.apply(Date.prototype.getTime, v, []) as number)
    if (types.isArrayBufferView(v) || types.isAnyArrayBuffer(v)) {
      const bytes = hostBytesOf(v)
      if (bytes === undefined) throw new SnapshotRefused({ kind: 'unreadable_bytes', path })
      return bytes
    }
    if (isOpaqueIntrinsic(v)) throw new SnapshotRefused({ kind: 'opaque_intrinsic', path })
    if (policy.keepsHandle(v, path)) return v
    const done = copies.get(v)
    if (done !== undefined) return done
    const copy: Record<string, unknown> | unknown[] = Array.isArray(v) ? [] : {}
    copies.set(v, copy)
    pending.push({ source: v, copy, path })
    return copy
  }
  try {
    const root = leaf(value, [])
    for (let job = pending.pop(); job !== undefined; job = pending.pop()) {
      const isArray = Array.isArray(job.source)
      for (const key of Object.keys(job.source)) {
        const at: RealmSnapshotKey = isArray ? Number(key) : key
        const path = [...job.path, at]
        // A non-Proxy object's own key list and descriptors are read from its slots: no trap, no getter runs.
        const desc = Reflect.getOwnPropertyDescriptor(job.source, key)
        if (desc === undefined || !('value' in desc))
          throw new SnapshotRefused({ kind: 'accessor', path })
        Object.defineProperty(job.copy, key, {
          value: leaf(desc.value, path),
          writable: true,
          enumerable: true,
          configurable: true,
        })
      }
    }
    return { ok: true, value: root }
  } catch (err) {
    if (err instanceof SnapshotRefused) return { ok: false, refusal: err.refusal }
    throw err
  }
}

/** `args[2].headers.x`-style location of a refusal under a root named `root`. */
function refusalPathText(root: string, path: readonly RealmSnapshotKey[]): string {
  return path.reduce<string>(
    (at, key) => (typeof key === 'number' ? `${at}[${key}]` : `${at}.${key}`),
    root,
  )
}

/** One human-facing sentence for a refusal, naming where the value sits under `root`. */
function describeRealmSnapshotRefusal(root: string, refusal: RealmSnapshotRefusal): string {
  const at = refusalPathText(root, refusal.path)
  switch (refusal.kind) {
    case 'proxy':
      return `${at} is a Proxy; pass plain data (strings, numbers, booleans, plain objects, arrays)`
    case 'accessor':
      return `${at} is a getter / setter property; pass plain data properties`
    case 'function':
      return `${at} is a function; pass plain data (functions cannot cross into a host capability)`
    case 'opaque_intrinsic':
      return `${at} is a promise / error / regexp / Map / Set; pass plain data (await promises first)`
    case 'unreadable_bytes':
      return `${at} is a detached or unreadable byte buffer`
    default:
      return assertNever(refusal.kind, 'RealmSnapshotRefusalKind')
  }
}

/**
 * The one membrane entry for script-supplied capability input: `value` as host-owned plain data (see the module doc),
 * or `fail(problem)` thrown, the problem naming the refused value's location under `root` (e.g. `args[2].headers.x`).
 */
export function snapshotRealmInput(
  value: unknown,
  root: string,
  policy: RealmSnapshotPolicy,
  fail: (problem: string) => Error,
): unknown {
  const snap = snapshotRealmValue(value, policy)
  if (!snap.ok) throw fail(describeRealmSnapshotRefusal(root, snap.refusal))
  return snap.value
}

/** The policy for input that holds no identity handle anywhere (every object becomes a plain copy). */
export const NO_REALM_HANDLES: RealmSnapshotPolicy = Object.freeze({ keepsHandle: () => false })

/** Realm shim class prototypes (`URLSearchParams`, `Blob`, `FormData`, ...) of every built realm, by identity. */
const REALM_SHIM_PROTOTYPES = new WeakSet<object>()

/** Register one realm shim class prototype (when the realm is built, before any script runs). */
export function registerRealmShimPrototype(proto: object): void {
  REALM_SHIM_PROTOTYPES.add(proto)
}

/**
 * A policy keeping identity handles by reference exactly where `resolves(v, path)`: a host registry the caller names
 * maps `v` at `path` to host-owned data, so no host coercion ever touches `v` itself. A realm handle must also carry
 * its exact registered shim prototype (a script subclass never is one); a host `URLSearchParams` crosses as itself.
 * Every other object, a registered shim no registry resolves included (a realm `URL` / `TextEncoder` at a carrier,
 * a `Blob` at `query`), becomes a plain copy of its own data, never a live object behind a patchable prototype.
 */
export function realmShimHandles(
  resolves: (v: object, path: readonly RealmSnapshotKey[]) => boolean,
): RealmSnapshotPolicy {
  return Object.freeze({
    keepsHandle: (v: object, path: readonly RealmSnapshotKey[]) => {
      if (!resolves(v, path)) return false
      if (v instanceof URLSearchParams) return true
      const proto = Reflect.getPrototypeOf(v)
      return proto !== null && REALM_SHIM_PROTOTYPES.has(proto)
    },
  })
}
