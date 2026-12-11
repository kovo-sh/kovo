/**
 * Binary / multipart globals of the proof-script sandbox (`layer: verify`): realm-built `Buffer` (a `Uint8Array`
 * subclass with the common Node statics / `toString(encoding)`), `Blob`, `File` and `FormData`.
 *
 * Every class is compiled INSIDE the proof realm from realm intrinsics (so `.constructor.constructor` lands on the
 * realm `Function`, which `codeGeneration.strings: false` disables); host functions live only in the bridge
 * closure and hand back realm values through the membrane. Nothing here touches `fs` / `process` / the network:
 * bytes stay in memory, and a `FormData` / `Blob` `kovo.http` body rides the ONE existing binary-carrier path
 * (`multipart` parts / byte `body`) of the shared request encoder (`realmBodyCarrierOf`).
 */
import { isUtf8 } from 'node:buffer'
import { isUint8Array } from 'node:util/types'
import { type Context, Script } from 'node:vm'

import { headerKeyOf, REQUEST_BODY_CARRIERS } from '../../protocol/request-body-encoder.ts'
import { ProveHttpBodyError, type ProveMultipartPart } from './prove-http-body.ts'

/** Host -> realm value membrane of one proof realm (`createRealmMembrane` in `prove-sandbox-api.ts`). */
export interface ProveRealmMembrane {
  readonly toRealm: (v: unknown) => unknown
  readonly toRealmError: (err: unknown) => unknown
}

/** One `FormData` entry as the realm reports it: a text value, or a `File`'s bytes + metadata. */
type RealmFormPart =
  | { readonly name: string; readonly value: string }
  | {
      readonly name: string
      readonly bytes: Uint8Array
      readonly filename: string
      readonly contentType: string
    }

/** Realm-side readers (brand-checked by private fields); called by the host only on registered realm instances. */
interface RealmBinaryReaders {
  readonly formParts: (v: object) => readonly RealmFormPart[] | undefined
  readonly blob: (v: object) => { readonly bytes: Uint8Array; readonly type: string } | undefined
}

/** Realm `Blob` / `File` / `FormData` instance -> the readers of the realm that constructed it. */
const REALM_BINARY_OF_SHIM = new WeakMap<object, RealmBinaryReaders>()

const REALM_BINARY_SOURCE = String.raw`'use strict';
(bridge) => {
  const U8 = Uint8Array
  let blobBytes, blobType, isBlob, fileName, isForm, formParts
  const copyView = v => new U8(v.buffer, v.byteOffset, v.byteLength).slice()
  const concat = chunks => {
    let n = 0
    for (const c of chunks) n += c.length
    const out = new U8(n)
    let at = 0
    for (const c of chunks) { out.set(c, at); at += c.length }
    return out
  }
  const bytesOfPart = p => {
    if (isBlob(p)) return blobBytes(p)
    if (ArrayBuffer.isView(p)) return copyView(p)
    if (p instanceof ArrayBuffer) return new U8(p.slice(0))
    return bridge.bytesFrom(String(p), 'utf8')
  }
  const typeOf = t => {
    if (t === undefined) return ''
    const s = String(t)
    return /[^\x20-\x7e]/.test(s) ? '' : s.toLowerCase()
  }
  // WebIDL sequence<BlobPart>: a bare string / number is NOT a part list (Node and browsers throw too), so the
  // error names the received type and the array form to use instead of a bare "must be iterable".
  const sequence = (v, what, example) => {
    if (v === null || typeof v !== 'object' || typeof v[Symbol.iterator] !== 'function') {
      const got = v === null ? 'null' : typeof v
      throw new TypeError(what + ' must be an array (or iterable) of parts, got ' + got + '; use ' + example)
    }
    return v
  }
  class Blob {
    #bytes
    #type
    constructor(parts = [], options = undefined) {
      const chunks = []
      for (const p of sequence(parts, 'new Blob(parts)', "new Blob(['text', bytes], { type })")) chunks.push(bytesOfPart(p))
      this.#bytes = concat(chunks)
      this.#type = typeOf(options == null ? undefined : options.type)
      bridge.register(this)
    }
    get size() { return this.#bytes.length }
    get type() { return this.#type }
    async arrayBuffer() { return this.#bytes.slice().buffer }
    async bytes() { return this.#bytes.slice() }
    async text() { return bridge.bytesToString(this.#bytes, 'utf8') }
    slice(start = 0, end = this.#bytes.length, type = '') {
      return new Blob([this.#bytes.subarray(start, end)], { type })
    }
    get [Symbol.toStringTag]() { return 'Blob' }
    static {
      isBlob = v => v !== null && typeof v === 'object' && #bytes in v
      blobBytes = b => b.#bytes.slice()
      blobType = b => b.#type
    }
  }
  class File extends Blob {
    #name
    #lastModified
    constructor(bits, name, options = undefined) {
      if (arguments.length < 2) throw new TypeError("File requires (bits, name): new File(['text'], 'a.txt')")
      super(sequence(bits, 'new File(bits, name)', "new File(['text', bytes], 'a.txt', { type })"), options)
      this.#name = String(name)
      const lm = options == null ? undefined : options.lastModified
      this.#lastModified = lm === undefined ? Date.now() : Math.trunc(Number(lm)) || 0
    }
    get name() { return this.#name }
    get lastModified() { return this.#lastModified }
    get [Symbol.toStringTag]() { return 'File' }
    static {
      fileName = v => (v !== null && typeof v === 'object' && #name in v ? v.#name : undefined)
    }
  }
  const entryOf = (name, value, filename, argc) => {
    if (argc < 2) throw new TypeError('FormData.append / set require (name, value)')
    if (isBlob(value)) {
      const own = fileName(value)
      if (own !== undefined && filename === undefined) return [String(name), value]
      const fname = filename !== undefined ? String(filename) : own !== undefined ? own : 'blob'
      return [String(name), new File([value], fname, { type: blobType(value) })]
    }
    if (argc > 2) throw new TypeError('FormData: a filename is only allowed with a Blob / File value')
    return [String(name), String(value)]
  }
  class FormData {
    #entries = []
    constructor(form) {
      if (form !== undefined) throw new TypeError('FormData(form) needs a DOM form; use new FormData() + append()')
      bridge.register(this)
    }
    append(name, value, filename) { this.#entries.push(entryOf(name, value, filename, arguments.length)) }
    set(name, value, filename) {
      const e = entryOf(name, value, filename, arguments.length)
      const i = this.#entries.findIndex(x => x[0] === e[0])
      if (i === -1) { this.#entries.push(e); return }
      this.#entries = this.#entries.filter((x, j) => j === i || x[0] !== e[0])
      this.#entries[i] = e
    }
    get(name) {
      const e = this.#entries.find(x => x[0] === String(name))
      return e === undefined ? null : e[1]
    }
    getAll(name) { const n = String(name); return this.#entries.filter(x => x[0] === n).map(x => x[1]) }
    has(name) { const n = String(name); return this.#entries.some(x => x[0] === n) }
    delete(name) { const n = String(name); this.#entries = this.#entries.filter(x => x[0] !== n) }
    entries() { return this.#entries.map(x => [x[0], x[1]])[Symbol.iterator]() }
    keys() { return this.#entries.map(x => x[0])[Symbol.iterator]() }
    values() { return this.#entries.map(x => x[1])[Symbol.iterator]() }
    forEach(cb, thisArg) { for (const [k, v] of this.entries()) cb.call(thisArg, v, k, this) }
    [Symbol.iterator]() { return this.entries() }
    get [Symbol.toStringTag]() { return 'FormData' }
    static {
      isForm = v => v !== null && typeof v === 'object' && #entries in v
      formParts = f => f.#entries.map(([name, v]) => typeof v === 'string'
        ? { name, value: v }
        : { name, bytes: blobBytes(v), filename: fileName(v), contentType: blobType(v) })
    }
  }
  const enc = e => (e === undefined ? 'utf8' : String(e))
  const sizeOf = n => {
    if (typeof n !== 'number' || !Number.isInteger(n) || n < 0) throw new RangeError('Buffer size must be an integer >= 0')
    return n
  }
  const wrap = u8 => new Buffer(u8.buffer, u8.byteOffset, u8.byteLength)
  class Buffer extends U8 {
    static from(value, encodingOrOffset, length) {
      if (typeof value === 'string') return wrap(bridge.bytesFrom(value, enc(encodingOrOffset)))
      if (value instanceof ArrayBuffer) return new Buffer(value, encodingOrOffset === undefined ? 0 : encodingOrOffset, length)
      if (value !== null && typeof value === 'object' && (typeof value.length === 'number' || typeof value[Symbol.iterator] === 'function')) {
        return wrap(U8.from(value))
      }
      throw new TypeError('Buffer.from expects a string, ArrayBuffer, Buffer / typed array, or array of bytes')
    }
    static alloc(size, fill, encoding) {
      const b = new Buffer(sizeOf(size))
      if (typeof fill === 'number') b.fill(fill)
      else if (fill !== undefined) {
        const pat = ArrayBuffer.isView(fill) ? copyView(fill) : Buffer.from(String(fill), encoding)
        if (pat.length > 0) for (let i = 0; i < b.length; i++) b[i] = pat[i % pat.length]
      }
      return b
    }
    static allocUnsafe(size) { return new Buffer(sizeOf(size)) }
    static concat(list, totalLength) {
      const views = [...sequence(list, 'Buffer.concat(list)', 'Buffer.concat([a, b])')].map(p => {
        if (!ArrayBuffer.isView(p)) throw new TypeError('Buffer.concat list items must be Buffer / Uint8Array')
        return new U8(p.buffer, p.byteOffset, p.byteLength)
      })
      const n = totalLength === undefined ? views.reduce((s, v) => s + v.length, 0) : sizeOf(totalLength)
      const out = new Buffer(n)
      let at = 0
      for (const v of views) {
        if (at >= n) break
        const take = Math.min(v.length, n - at)
        out.set(v.subarray(0, take), at)
        at += take
      }
      return out
    }
    static isBuffer(v) { return v instanceof Buffer }
    static isEncoding(e) { return bridge.isEncoding(e) }
    static byteLength(v, encoding) {
      if (typeof v === 'string') return bridge.byteLength(v, enc(encoding))
      if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return v.byteLength
      throw new TypeError('Buffer.byteLength expects a string, Buffer / typed array, or ArrayBuffer')
    }
    toString(encoding, start = 0, end = this.length) {
      return bridge.bytesToString(new U8(this.buffer, this.byteOffset, this.byteLength).subarray(start, end), enc(encoding))
    }
    toJSON() { return { type: 'Buffer', data: [...this] } }
    equals(other) {
      if (!ArrayBuffer.isView(other)) throw new TypeError('Buffer.equals expects a Buffer / Uint8Array')
      const o = new U8(other.buffer, other.byteOffset, other.byteLength)
      return o.length === this.length && this.every((b, i) => b === o[i])
    }
    slice(start, end) { return this.subarray(start, end) }
  }
  return {
    globals: { Buffer, Blob, File, FormData },
    readers: {
      formParts: v => (isForm(v) ? formParts(v) : undefined),
      blob: v => (isBlob(v) ? { bytes: blobBytes(v), type: blobType(v) } : undefined),
    },
  }
}`

/** Host view of a realm byte view (no copy; the realm's bytes are read once by the caller). */
function hostBytes(view: Uint8Array): Buffer {
  if (!isUint8Array(view)) throw new TypeError('expected a Uint8Array')
  return Buffer.from(view.buffer, view.byteOffset, view.byteLength)
}

function encodingOf(encoding: string): BufferEncoding {
  if (!Buffer.isEncoding(encoding)) throw new TypeError(`Unknown encoding: ${encoding}`)
  return encoding
}

/** Wrap a host bridge function: its result crosses `toRealm`, its throw crosses `toRealmError`. */
export function realmGuard(membrane: ProveRealmMembrane) {
  return <A extends unknown[], R>(fn: (...a: A) => R) =>
    (...a: A): unknown => {
      try {
        return membrane.toRealm(fn(...a))
      } catch (err) {
        throw membrane.toRealmError(err)
      }
    }
}

/**
 * Compile the binary globals into `sandbox` (after the realm toolkit) and return them for installation. The bridge
 * is the only host surface the realm classes reach; every value it returns crosses `membrane.toRealm`.
 */
export function installProveBinaryRealm(
  sandbox: Context,
  membrane: ProveRealmMembrane,
): Record<string, unknown> {
  const guard = realmGuard(membrane)
  const bridge: Record<string, unknown> = {}
  const factory = new Script(REALM_BINARY_SOURCE, {
    filename: 'kovo-sandbox-binary.js',
  }).runInContext(sandbox) as (b: object) => {
    readonly globals: Record<string, unknown>
    readonly readers: RealmBinaryReaders
  }
  const realm = factory(bridge)
  Object.assign(bridge, {
    bytesFrom: guard((text: string, encoding: string) => Buffer.from(text, encodingOf(encoding))),
    bytesToString: guard((view: Uint8Array, encoding: string) =>
      hostBytes(view).toString(encodingOf(encoding)),
    ),
    byteLength: guard((text: string, encoding: string) =>
      Buffer.byteLength(text, encodingOf(encoding)),
    ),
    isEncoding: (encoding: unknown) => typeof encoding === 'string' && Buffer.isEncoding(encoding),
    register: (shim: object) => {
      REALM_BINARY_OF_SHIM.set(shim, realm.readers)
    },
  })
  return realm.globals
}

/**
 * A realm `FormData` part as a `multipart` part. UTF-8 file bytes ride as a text `value` (byte-identical on the wire)
 * so minted handles inside an uploaded file are substituted like any text part; other bytes ride as base64.
 */
function multipartPartOf(part: RealmFormPart): ProveMultipartPart {
  if (!('bytes' in part)) return { name: part.name, value: part.value }
  const bytes = hostBytes(part.bytes)
  const type = part.contentType === '' ? {} : { contentType: part.contentType }
  return isUtf8(bytes)
    ? { name: part.name, value: bytes.toString('utf8'), filename: part.filename, ...type }
    : { name: part.name, base64: bytes.toString('base64'), filename: part.filename, ...type }
}

/**
 * Fetch-shaped realm bodies on the shared carrier path: a realm `FormData` `body` becomes the `multipart` carrier
 * (the byte transport owns the boundary); a realm `Blob` / `File` `body` becomes a byte `body` whose `type` is the
 * content type unless the script set one. Any other request passes unchanged; a second carrier beside such a body is
 * left for the shared encoder to refuse by name.
 */
export function realmBodyCarrierOf(
  raw: Readonly<Record<string, unknown>>,
  headers: Record<string, string>,
): Readonly<Record<string, unknown>> {
  const body = raw['body']
  if (body === null || typeof body !== 'object') return raw
  const readers = REALM_BINARY_OF_SHIM.get(body)
  if (readers === undefined) return raw
  if (REQUEST_BODY_CARRIERS.some(k => k !== 'body' && raw[k] !== undefined && raw[k] !== null))
    return raw
  const rest: Record<string, unknown> = { ...raw }
  delete rest['body']
  const form = readers.formParts(body)
  if (form !== undefined) {
    const parts: ProveMultipartPart[] = []
    for (let i = 0; i < form.length; i++) parts.push(multipartPartOf(form[i]!))
    if (parts.length === 0) {
      throw new ProveHttpBodyError('invalid_multipart', 'FormData body has no entries')
    }
    return { ...rest, multipart: parts }
  }
  const blob = readers.blob(body)
  if (blob === undefined) throw new ProveHttpBodyError('sandbox_api_misuse', 'unrecognized body')
  if (blob.type !== '' && headerKeyOf(headers, 'content-type') === undefined)
    headers['content-type'] = blob.type
  return { ...rest, body: hostBytes(blob.bytes) }
}
