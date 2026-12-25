/**
 * The proof realm's Web Platform fetch pieces beyond the response view (`layer: verify`), compiled INSIDE the realm:
 *   - the `Headers` global (a request `HeadersInit` for `user.fetch`): standard construction from a record, pairs or
 *     another `Headers`, `append` / `set` / `delete` / `get` / `has` / `getSetCookie`, sorted combined iteration; every
 *     mutation pushes its `[name, value]` list to the host on the script's own stack (`realmHeadersPairsOf`), so a host
 *     capability never runs realm code to read it;
 *   - `res.body`: a one-shot byte `ReadableStream` (one chunk; default and BYOB readers, `cancel`, `tee`, `pipeTo` /
 *     `pipeThrough` over any `getWriter()` sink, async iteration) whose bytes the host hands over on the first pull,
 *     and `res.bodyUsed` (the stream was read or cancelled);
 *   - `headers.entries()` / `keys()` / `values()`: a realm array that is also an iterator over itself (`next()` plus
 *     the `Iterator.prototype` helpers an array lacks, e.g. `take` / `drop` / `toArray`);
 *   - `res.formData()`: the host's native `Response.formData()` parse, rebuilt as a realm `FormData` / `File`.
 * Host values reach the realm only through the membrane markers below (`ProveResponseBody`, `ProveIterableList`,
 * `ProveFormSnapshot`), never as host objects.
 */
import { type Context, Script } from 'node:vm'

import { type ProveRealmMembrane, realmGuard } from './prove-sandbox-binary.ts'

/** Host marker of a response body: the membrane turns it into a realm one-shot `ReadableStream` over `bytes()`. */
export class ProveResponseBody {
  readonly bytes: () => Uint8Array
  constructor(bytes: () => Uint8Array) {
    this.bytes = bytes
  }
}

/** A host array the membrane turns into a realm array that is also an iterator over itself. */
export class ProveIterableList<T> extends Array<T> {}

/** One entry of a parsed response `formData()`. */
export type ProveFormEntry =
  | { readonly kind: 'text'; readonly name: string; readonly value: string }
  | {
      readonly kind: 'file'
      readonly name: string
      readonly bytes: Uint8Array
      readonly filename: string
      readonly type: string
    }

/** Host marker of a parsed response `formData()`: the membrane turns it into a realm `FormData`. */
export class ProveFormSnapshot {
  readonly entries: readonly ProveFormEntry[]
  constructor(entries: readonly ProveFormEntry[]) {
    this.entries = entries
  }
}

/** Fetch `Response.formData()` over the host's native parser (rejects `TypeError` on a non-form `content-type`). */
export async function proveFormSnapshotOf(
  bytes: Uint8Array,
  contentType: string | null,
): Promise<ProveFormSnapshot> {
  const headers: Record<string, string> =
    contentType === null ? {} : { 'content-type': contentType }
  const form = await new Response(new Uint8Array(bytes), { headers }).formData()
  const entries: ProveFormEntry[] = []
  for (const [name, value] of form) {
    entries.push(
      typeof value === 'string'
        ? { kind: 'text', name, value }
        : {
            kind: 'file',
            name,
            bytes: new Uint8Array(await value.arrayBuffer()),
            filename: value.name,
            type: value.type,
          },
    )
  }
  return new ProveFormSnapshot(entries)
}

/** A host value the realm membrane turns into its realm counterpart (`ProveFetchWebRealm.markerToRealm`). */
export type ProveFetchMarker = ProveResponseBody | ProveIterableList<unknown> | ProveFormSnapshot

export const isProveFetchMarker = (v: object): v is ProveFetchMarker =>
  v instanceof ProveResponseBody || v instanceof ProveIterableList || v instanceof ProveFormSnapshot

/** Every realm `res.body` stream (an identity shim: `user.fetch` refuses one as a request body by this set). */
const REALM_BODY_STREAMS = new WeakSet<object>()

/** `v` is a realm `res.body` `ReadableStream`. */
export const isRealmBodyStream = (v: unknown): boolean =>
  v !== null && typeof v === 'object' && REALM_BODY_STREAMS.has(v)

/** Realm `Headers` instance -> its latest `[name, value]` list (lower-cased names; a `WeakMap` read: no script runs). */
const REALM_HEADERS_OF_SHIM = new WeakMap<object, readonly (readonly [string, string])[]>()

/** The `[name, value]` pairs of a realm `Headers` (`undefined` for any other value). */
export const realmHeadersPairsOf = (
  v: unknown,
): readonly (readonly [string, string])[] | undefined =>
  v !== null && typeof v === 'object' ? REALM_HEADERS_OF_SHIM.get(v) : undefined

/**
 * A realm `Headers` as the `[name, value]` pairs `kovo.http` sends (`undefined` for any other value), one per name: a
 * repeated name joins its values with `, ` exactly as `Headers.get` reads it. Host-owned strings only (no script runs).
 */
export function realmHeadersJoinedPairsOf(
  v: unknown,
): readonly (readonly [string, string])[] | undefined {
  const pairs = realmHeadersPairsOf(v)
  if (pairs === undefined) return undefined
  const joined = new Map<string, string>()
  for (const [name, value] of pairs) {
    const prior = joined.get(name)
    joined.set(name, prior === undefined ? value : `${prior}, ${value}`)
  }
  return [...joined]
}

const REALM_FETCH_WEB_SOURCE = String.raw`'use strict';
(bridge) => {
  const define = (o, k, value) => Object.defineProperty(o, k, { value })
  const TOKEN = /^[!#$%&'*+.^_${'`'}|~0-9a-z-]+$/i
  const checked = (n, v) => {
    const name = String(n)
    const value = String(v).replace(/^[\t\n\r ]+|[\t\n\r ]+$/g, '')
    if (!TOKEN.test(name)) throw new TypeError('Invalid header name: ' + JSON.stringify(name))
    if (/[\0\r\n]/.test(value)) throw new TypeError('Invalid header value for ' + name)
    return [name.toLowerCase(), value]
  }
  class Headers {
    #list = []
    constructor(init = undefined) {
      // The host resolves a Headers by exact identity; a subclass would cross as an empty copy, so it fails here.
      if (new.target !== Headers) throw new TypeError('Headers cannot be subclassed in the proof realm; use new Headers(init)')
      if (init != null) {
        if (typeof init !== 'object') throw new TypeError('Headers init must be a record, [name, value] pairs or Headers')
        if (typeof init[Symbol.iterator] === 'function') {
          for (const p of init) {
            const a = Array.from(p)
            if (a.length !== 2) throw new TypeError('Headers init pairs must be [name, value]')
            this.#list.push(checked(a[0], a[1]))
          }
        } else for (const k of Object.keys(init)) this.#list.push(checked(k, init[k]))
      }
      this.#push()
    }
    #push() { bridge.snapshotHeaders(this, this.#list.flat()) }
    append(name, value) { this.#list.push(checked(name, value)); this.#push() }
    set(name, value) {
      const e = checked(name, value)
      const i = this.#list.findIndex(x => x[0] === e[0])
      if (i === -1) this.#list.push(e)
      else this.#list = this.#list.flatMap((x, j) => (j === i ? [e] : x[0] === e[0] ? [] : [x]))
      this.#push()
    }
    delete(name) {
      const n = String(name).toLowerCase()
      this.#list = this.#list.filter(x => x[0] !== n)
      this.#push()
    }
    get(name) {
      const n = String(name).toLowerCase()
      const vs = this.#list.filter(x => x[0] === n).map(x => x[1])
      return vs.length === 0 ? null : vs.join(', ')
    }
    has(name) { const n = String(name).toLowerCase(); return this.#list.some(x => x[0] === n) }
    getSetCookie() { return this.#list.filter(x => x[0] === 'set-cookie').map(x => x[1]) }
    #sorted() {
      const names = [...new Set(this.#list.map(x => x[0]))].sort()
      return names.flatMap(n => (n === 'set-cookie' ? this.getSetCookie().map(v => [n, v]) : [[n, this.get(n)]]))
    }
    entries() { return this.#sorted()[Symbol.iterator]() }
    keys() { return this.#sorted().map(x => x[0])[Symbol.iterator]() }
    values() { return this.#sorted().map(x => x[1])[Symbol.iterator]() }
    forEach(cb, thisArg) { for (const [k, v] of this.#sorted()) cb.call(thisArg, v, k, this) }
    [Symbol.iterator]() { return this.entries() }
    get [Symbol.toStringTag]() { return 'Headers' }
  }

  // One-shot byte stream: 'rest' is undefined until the first pull, then the unread bytes.
  const KEY = {}
  const handled = p => (p.then(undefined, () => undefined), p)
  const stateOf = new WeakMap()
  const hooksOf = new WeakMap()
  const remaining = s => {
    if (s.rest === undefined) s.rest = s.pull()
    return s.rest
  }
  const closeStream = s => {
    if (s.state !== 'readable') return
    s.state = 'closed'
    s.rest = new Uint8Array(0)
    if (s.reader !== null && s.reader !== KEY) hooksOf.get(s.reader).resolve(undefined)
  }
  const errorStream = (s, e) => {
    if (s.state !== 'readable') return
    s.state = 'errored'
    s.error = e
    if (s.reader !== null && s.reader !== KEY) hooksOf.get(s.reader).reject(e)
  }
  const lockFor = (s, reader) => {
    if (s.reader !== null) throw new TypeError('ReadableStream is locked')
    s.reader = reader
    if (reader === KEY) return
    if (s.state === 'closed') hooksOf.get(reader).resolve(undefined)
    if (s.state === 'errored') hooksOf.get(reader).reject(s.error)
  }
  class ReadableStreamReader {
    #s
    #closed
    #byob
    constructor(key, s, byob) {
      if (key !== KEY) throw new TypeError('Illegal constructor: use stream.getReader()')
      let hooks
      this.#closed = handled(new Promise((resolve, reject) => { hooks = { resolve, reject } }))
      hooksOf.set(this, hooks)
      lockFor(s, this)
      this.#s = s
      this.#byob = byob
    }
    get closed() { return this.#closed }
    #live() {
      if (this.#s === null) throw new TypeError('This reader was released (releaseLock())')
      const s = this.#s
      s.disturbed = true
      if (s.state === 'errored') throw s.error
      return s
    }
    async cancel(reason = undefined) { closeStream(this.#live()) }
    releaseLock() {
      if (this.#s === null) return
      hooksOf.get(this).reject(new TypeError('Reader released'))
      this.#closed = handled(Promise.reject(new TypeError('Reader released')))
      this.#s.reader = null
      this.#s = null
    }
    /** Default read: every unread byte as one chunk. BYOB read(view): as many whole elements as fit in view. */
    async read(view = undefined) {
      const s = this.#live()
      const byob = this.#byob
      if (byob && (!ArrayBuffer.isView(view) || view.byteLength === 0)) {
        throw new TypeError('read(view) needs a non-empty ArrayBufferView')
      }
      let rest
      try {
        rest = s.state === 'closed' ? new Uint8Array(0) : remaining(s)
      } catch (e) {
        errorStream(s, e)
        throw e
      }
      const Ctor = byob ? view.constructor : null
      const size = byob ? view.BYTES_PER_ELEMENT ?? 1 : 1
      if (rest.length === 0) {
        closeStream(s)
        return { value: byob ? new Ctor(view.buffer, view.byteOffset, 0) : undefined, done: true }
      }
      if (!byob) {
        s.rest = new Uint8Array(0)
        return { value: rest.slice(), done: false }
      }
      const fit = Math.min(rest.length, view.byteLength)
      const n = fit - (fit % size)
      if (n === 0) {
        const e = new TypeError('the body ends inside a ' + size + '-byte element')
        errorStream(s, e)
        throw e
      }
      new Uint8Array(view.buffer, view.byteOffset, view.byteLength).set(rest.subarray(0, n))
      s.rest = rest.subarray(n)
      const buffer = typeof view.buffer.transfer === 'function' ? view.buffer.transfer() : view.buffer
      return { value: new Ctor(buffer, view.byteOffset, n / size), done: false }
    }
  }
  class ReadableStreamDefaultReader extends ReadableStreamReader {
    get [Symbol.toStringTag]() { return 'ReadableStreamDefaultReader' }
  }
  class ReadableStreamBYOBReader extends ReadableStreamReader {
    get [Symbol.toStringTag]() { return 'ReadableStreamBYOBReader' }
  }
  const iterate = async function* (reader, preventCancel) {
    let done = false
    try {
      for (;;) {
        const r = await reader.read()
        if (r.done) { done = true; return }
        yield r.value
      }
    } finally {
      if (!done && !preventCancel) await reader.cancel()
      reader.releaseLock()
    }
  }
  class ReadableStream {
    #s
    constructor(key, pull) {
      if (key !== KEY) throw new TypeError('Illegal constructor: a ReadableStream here is a response body (res.body)')
      this.#s = { pull, rest: undefined, state: 'readable', error: undefined, disturbed: false, reader: null }
      stateOf.set(this, this.#s)
      // An identity shim the host may hold by reference: no script-added own member (getter) ever reaches host code.
      Object.freeze(this)
    }
    get locked() { return this.#s.reader !== null }
    async cancel(reason = undefined) {
      if (this.#s.reader !== null) throw new TypeError('ReadableStream is locked')
      this.#s.disturbed = true
      closeStream(this.#s)
    }
    getReader(options = undefined) {
      const mode = options == null ? undefined : options.mode
      if (mode === undefined) return new ReadableStreamDefaultReader(KEY, this.#s, false)
      if (String(mode) === 'byob') return new ReadableStreamBYOBReader(KEY, this.#s, true)
      throw new TypeError('getReader({ mode }): mode must be "byob" or undefined')
    }
    tee() {
      const s = this.#s
      lockFor(s, KEY)
      let bytes
      const pull = () => {
        if (bytes === undefined) {
          s.disturbed = true
          bytes = s.state === 'closed' ? new Uint8Array(0) : remaining(s)
          closeStream(s)
        }
        return bytes.slice()
      }
      return [new ReadableStream(KEY, pull), new ReadableStream(KEY, pull)]
    }
    async pipeTo(dest, options = undefined) {
      if (this.#s.reader !== null) throw new TypeError('ReadableStream is locked')
      if (dest == null || typeof dest.getWriter !== 'function') throw new TypeError('pipeTo needs a WritableStream')
      const o = options == null ? {} : options
      const reader = this.getReader()
      const writer = dest.getWriter()
      try {
        for (;;) {
          const r = await reader.read()
          if (r.done) break
          await writer.write(r.value)
        }
        if (!o.preventClose) await writer.close()
      } catch (e) {
        if (!o.preventAbort) await writer.abort(e)
        throw e
      } finally {
        reader.releaseLock()
        writer.releaseLock()
      }
    }
    pipeThrough(transform, options = undefined) {
      if (this.#s.reader !== null) throw new TypeError('ReadableStream is locked')
      if (transform == null || transform.writable == null || transform.readable == null) {
        throw new TypeError('pipeThrough needs { writable, readable }')
      }
      // Fetch Streams: the pipe promise is marked handled; a failure surfaces through transform.readable.
      handled(this.pipeTo(transform.writable, options))
      return transform.readable
    }
    values(options = undefined) {
      return iterate(this.getReader(), !!(options != null && options.preventCancel))
    }
    [Symbol.asyncIterator](options = undefined) { return this.values(options) }
    get [Symbol.toStringTag]() { return 'ReadableStream' }
  }

  const IterProto = Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]()))
  const iterHelpers = Reflect.ownKeys(IterProto).filter(k => {
    const d = Object.getOwnPropertyDescriptor(IterProto, k)
    return typeof d.value === 'function' && k !== 'constructor' && k !== Symbol.iterator && !(k in Array.prototype)
  })
  const arrayValues = Array.prototype.values
  const iterNext = Object.getPrototypeOf([][Symbol.iterator]()).next
  let FormDataClass = null, formAppend = null, FileClass = null
  return {
    Headers,
    streamPrototype: ReadableStream.prototype,
    streamOf: pull => new ReadableStream(KEY, pull),
    defineBodyUsed: view => {
      const s = view.body === null ? null : stateOf.get(view.body)
      Object.defineProperty(view, 'bodyUsed', { enumerable: true, get: () => s != null && s.disturbed })
    },
    listOf: list => {
      const cursor = arrayValues.call(list)
      define(list, 'next', () => iterNext.call(cursor))
      for (const k of iterHelpers) define(list, k, (...a) => IterProto[k].apply(cursor, a))
      return list
    },
    bindForm: (FormData, File) => {
      if (FormDataClass !== null) return
      const append = FormData.prototype.append
      formAppend = (form, ...a) => append.apply(form, a)
      ;[FormDataClass, FileClass] = [FormData, File]
    },
    newForm: () => new FormDataClass(),
    appendText: (form, name, value) => formAppend(form, name, value),
    appendFile: (form, name, bytes, filename, type) => formAppend(form, name, new FileClass([bytes], filename, { type })),
  }
}`

/** The realm side of the fetch pieces (`installProveFetchWebRealm`). */
interface RealmFetchWeb {
  readonly Headers: unknown
  readonly streamPrototype: object
  readonly streamOf: (pull: unknown) => object
  readonly defineBodyUsed: (view: object) => void
  readonly listOf: (list: unknown[]) => unknown[]
  readonly bindForm: (formData: unknown, file: unknown) => void
  readonly newForm: () => object
  readonly appendText: (form: object, name: string, value: string) => void
  readonly appendFile: (
    form: object,
    name: string,
    bytes: unknown,
    filename: string,
    type: string,
  ) => void
}

/** What the realm membrane needs to turn the fetch markers into realm values. */
export interface ProveFetchWebRealm {
  /** The realm value of a fetch marker. */
  readonly markerToRealm: (
    v: ProveFetchMarker,
    toRealm: (v: unknown) => unknown,
    wrapFn: (fn: (...a: unknown[]) => unknown) => unknown,
  ) => unknown
  /** Realm prototypes whose instances cross the membrane by identity (the `res.body` stream class). */
  readonly shimPrototypes: readonly object[]
  /** Make a copied response view's `bodyUsed` a live read of its `body` stream (before the copy is frozen). */
  readonly defineBodyUsed: (view: object) => void
  /** Bind the bridge (once the membrane exists) and the realm `FormData` / `File` classes; returns the `Headers` global. */
  readonly bind: (
    membrane: ProveRealmMembrane,
    classes: Record<string, unknown>,
  ) => { Headers: unknown }
}

/** Compiled once per process: a `Script` holds no realm state, each round realm evaluates it afresh. */
const REALM_FETCH_WEB = new Script(REALM_FETCH_WEB_SOURCE, {
  filename: 'kovo-sandbox-fetch-web.js',
})

/** Evaluate the realm fetch pieces once per realm (before any script runs). */
export function installProveFetchWebRealm(sandbox: Context): ProveFetchWebRealm {
  const bridge: Record<string, unknown> = {}
  const web = (REALM_FETCH_WEB.runInContext(sandbox) as (b: object) => RealmFetchWeb)(bridge)
  return {
    markerToRealm: (v, toRealm, wrapFn) => {
      if (v instanceof ProveResponseBody) {
        const stream = web.streamOf(wrapFn(v.bytes))
        REALM_BODY_STREAMS.add(stream)
        return stream
      }
      if (v instanceof ProveIterableList) return web.listOf(toRealm([...v]) as unknown[])
      const form = web.newForm()
      for (const e of v.entries) {
        if (e.kind === 'text') web.appendText(form, e.name, e.value)
        else web.appendFile(form, e.name, toRealm(e.bytes), e.filename, e.type)
      }
      return form
    },
    shimPrototypes: [web.streamPrototype],
    defineBodyUsed: view => web.defineBodyUsed(view),
    bind: (membrane, classes) => {
      bridge['snapshotHeaders'] = realmGuard(membrane)((shim: object, flat: unknown) => {
        const list = flat as ArrayLike<unknown>
        const pairs: (readonly [string, string])[] = []
        for (let i = 0; i + 1 < list.length; i += 2) {
          const [name, value] = [list[i], list[i + 1]]
          if (typeof name !== 'string' || typeof value !== 'string')
            throw new TypeError('Headers: unreadable header list snapshot')
          pairs.push([name, value])
        }
        REALM_HEADERS_OF_SHIM.set(shim, pairs)
      })
      web.bindForm(classes['FormData'], classes['File'])
      return { Headers: web.Headers }
    },
  }
}
