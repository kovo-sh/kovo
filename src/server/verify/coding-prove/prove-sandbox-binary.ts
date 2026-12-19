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
import { webcrypto } from 'node:crypto'
import { isUint8Array } from 'node:util/types'
import { type Context, Script } from 'node:vm'
import { crc32 } from 'node:zlib'

import {
  SANDBOX_SUBTLE_MAX_DERIVE_BITS,
  SANDBOX_SUBTLE_MAX_INPUT_BYTES,
  SANDBOX_SUBTLE_MAX_PBKDF2_ITERATIONS,
} from '../../run-safety-budgets.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { headerKeyOf, REQUEST_BODY_CARRIERS } from '../../protocol/request-body-encoder.ts'
import { ProveHttpBodyError, type ProveMultipartPart } from './prove-http-body.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

/** Host -> realm value membrane of one proof realm (`createRealmMembrane` in `prove-sandbox-api.ts`). */
export interface ProveRealmMembrane {
  readonly toRealm: (v: unknown) => unknown
  readonly toRealmError: (err: unknown) => unknown
}

/**
 * Host-owned snapshot of one realm `Blob` / `File` / `FormData`, pushed through the bridge on the script's own stack
 * (under the round watchdog) at construction and after every `FormData` mutation. The host resolves a body from this
 * snapshot alone: no realm code (script-patchable intrinsics) ever runs on the host queue, no bytes alias realm memory.
 */
type RealmBlobSnapshot =
  | { readonly kind: 'blob'; readonly bytes: Buffer; readonly type: string }
  | { readonly kind: 'file'; readonly bytes: Buffer; readonly type: string; readonly name: string }
type RealmFormEntrySnapshot =
  | { readonly kind: 'text'; readonly name: string; readonly value: string }
  | {
      readonly kind: 'file'
      readonly name: string
      readonly file: RealmBlobSnapshot & { kind: 'file' }
    }
type RealmBinarySnapshot =
  | RealmBlobSnapshot
  | { readonly kind: 'form'; readonly entries: readonly RealmFormEntrySnapshot[] }

/** Realm `Blob` / `File` / `FormData` instance -> its latest host snapshot (keyed by identity; lookups run no script). */
const REALM_BINARY_OF_SHIM = new WeakMap<object, RealmBinarySnapshot>()
/** `v` is a realm `Blob` / `File` / `FormData` that `realmBodyCarrierOf` resolves (the membrane keeps it by ref). */
export const isRealmBinaryShim = (v: object): boolean => REALM_BINARY_OF_SHIM.has(v)

const REALM_BINARY_SOURCE = String.raw`'use strict';
(bridge) => {
  const U8 = Uint8Array
  let blobBytes, blobType, isBlob, fileName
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
      bridge.snapshotBlob(this, this.#bytes, this.#type)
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
      bridge.snapshotFile(this, this.#name)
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
      bridge.snapshotForm(this, this.#entries)
    }
    append(name, value, filename) {
      this.#entries.push(entryOf(name, value, filename, arguments.length))
      bridge.snapshotForm(this, this.#entries)
    }
    set(name, value, filename) {
      const e = entryOf(name, value, filename, arguments.length)
      const i = this.#entries.findIndex(x => x[0] === e[0])
      if (i === -1) this.#entries.push(e)
      else {
        this.#entries = this.#entries.filter((x, j) => j === i || x[0] !== e[0])
        this.#entries[i] = e
      }
      bridge.snapshotForm(this, this.#entries)
    }
    get(name) {
      const e = this.#entries.find(x => x[0] === String(name))
      return e === undefined ? null : e[1]
    }
    getAll(name) { const n = String(name); return this.#entries.filter(x => x[0] === n).map(x => x[1]) }
    has(name) { const n = String(name); return this.#entries.some(x => x[0] === n) }
    delete(name) {
      const n = String(name)
      this.#entries = this.#entries.filter(x => x[0] !== n)
      bridge.snapshotForm(this, this.#entries)
    }
    entries() { return this.#entries.map(x => [x[0], x[1]])[Symbol.iterator]() }
    keys() { return this.#entries.map(x => x[0])[Symbol.iterator]() }
    values() { return this.#entries.map(x => x[1])[Symbol.iterator]() }
    forEach(cb, thisArg) { for (const [k, v] of this.entries()) cb.call(thisArg, v, k, this) }
    [Symbol.iterator]() { return this.entries() }
    get [Symbol.toStringTag]() { return 'FormData' }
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
  const { keys: ownKeys, freeze } = Object
  const isArray = Array.isArray
  // A byte argument as a realm view over the caller's bytes (the host copies it before use).
  const viewOf = (v, what) => {
    if (ArrayBuffer.isView(v)) return new U8(v.buffer, v.byteOffset, v.byteLength)
    if (v instanceof ArrayBuffer) return new U8(v)
    throw new TypeError(what + ' must be an ArrayBuffer or typed array')
  }
  let isKey, keyToken
  const KEY = {}
  // WebCrypto algorithm dictionary as plain data: primitives, byte views, CryptoKey tokens, and one nested
  // dictionary level (\`hash: { name }\`).
  const dictOf = (v, what, depth) => {
    if (typeof v === 'string') return { name: v }
    if (v === null || typeof v !== 'object' || isArray(v)) {
      throw new TypeError(what + " must be an algorithm name or { name, ... }, e.g. { name: 'HMAC', hash: 'SHA-256' }")
    }
    const out = {}
    for (const k of ownKeys(v)) {
      const x = v[k]
      if (x === undefined) continue
      if (typeof x === 'string' || typeof x === 'number' || typeof x === 'boolean') out[k] = x
      else if (isKey(x)) out[k] = keyToken(x)
      else if (ArrayBuffer.isView(x) || x instanceof ArrayBuffer) out[k] = viewOf(x, what + '.' + k)
      else if (depth > 0) out[k] = dictOf(x, what + '.' + k, depth - 1)
      else throw new TypeError(what + '.' + k + ' must be a string, number, boolean, byte view or CryptoKey')
    }
    return out
  }
  const jwkOf = (v, what) => {
    if (v === null || typeof v !== 'object' || isArray(v)) throw new TypeError(what + " must be a JWK object for format 'jwk'")
    const out = {}
    for (const k of ownKeys(v)) {
      const x = v[k]
      if (x === undefined) continue
      if (typeof x === 'string' || typeof x === 'boolean') out[k] = x
      else if (isArray(x)) {
        out[k] = x.map((e, i) => (e !== null && typeof e === 'object' ? jwkOf(e, what + '.' + k + '[' + i + ']') : String(e)))
      }
      else throw new TypeError(what + '.' + k + ' must be a string, boolean or array')
    }
    return out
  }
  const deepFreeze = v => {
    if (v !== null && typeof v === 'object' && !ArrayBuffer.isView(v)) for (const k of ownKeys(v)) deepFreeze(v[k])
    return freeze(v)
  }
  class CryptoKey {
    #token
    #meta
    constructor(gate, token, meta) {
      if (gate !== KEY) throw new TypeError('Illegal constructor: keys come from crypto.subtle.importKey')
      this.#token = token
      this.#meta = deepFreeze(meta)
    }
    get type() { return this.#meta.type }
    get extractable() { return this.#meta.extractable }
    get algorithm() { return this.#meta.algorithm }
    get usages() { return this.#meta.usages }
    get [Symbol.toStringTag]() { return 'CryptoKey' }
    static {
      isKey = v => v !== null && typeof v === 'object' && #token in v
      keyToken = k => k.#token
    }
  }
  freeze(CryptoKey)
  freeze(CryptoKey.prototype)
  const keyOf = (k, what) => {
    if (!isKey(k)) throw new TypeError(what + ' must be a CryptoKey from crypto.subtle.importKey')
    return keyToken(k)
  }
  const usagesOf = u => [...sequence(u, 'keyUsages', "['sign', 'verify']")].map(String)
  const bufferOf = u8 => u8.buffer
  // Deterministic WebCrypto subset: no key generation and no randomness source (mint unique values with kovo.mint).
  const subtle = freeze({
    async digest(algorithm, data) {
      return bufferOf(await bridge.subtle.digest(dictOf(algorithm, 'algorithm', 1), viewOf(data, 'data')))
    },
    async importKey(format, keyData, algorithm, extractable, keyUsages) {
      const fmt = String(format)
      const material = fmt === 'jwk' ? jwkOf(keyData, 'keyData') : viewOf(keyData, 'keyData')
      const token = freeze({})
      const alg = dictOf(algorithm, 'algorithm', 1)
      const meta = await bridge.subtle.importKey(token, fmt, material, alg, !!extractable, usagesOf(keyUsages))
      return new CryptoKey(KEY, token, meta)
    },
    async exportKey(format, key) {
      const out = await bridge.subtle.exportKey(String(format), keyOf(key, 'key'))
      return ArrayBuffer.isView(out) ? bufferOf(out) : out
    },
    async sign(algorithm, key, data) {
      return bufferOf(await bridge.subtle.sign(dictOf(algorithm, 'algorithm', 1), keyOf(key, 'key'), viewOf(data, 'data')))
    },
    async verify(algorithm, key, signature, data) {
      const sig = viewOf(signature, 'signature')
      return bridge.subtle.verify(dictOf(algorithm, 'algorithm', 1), keyOf(key, 'key'), sig, viewOf(data, 'data'))
    },
    async encrypt(algorithm, key, data) {
      return bufferOf(await bridge.subtle.encrypt(dictOf(algorithm, 'algorithm', 1), keyOf(key, 'key'), viewOf(data, 'data')))
    },
    async decrypt(algorithm, key, data) {
      return bufferOf(await bridge.subtle.decrypt(dictOf(algorithm, 'algorithm', 1), keyOf(key, 'key'), viewOf(data, 'data')))
    },
    async deriveBits(algorithm, baseKey, length) {
      const bits = length === undefined || length === null ? null : Number(length)
      return bufferOf(await bridge.subtle.deriveBits(dictOf(algorithm, 'algorithm', 1), keyOf(baseKey, 'baseKey'), bits))
    },
    get [Symbol.toStringTag]() { return 'SubtleCrypto' },
  })
  const crypto = freeze({ subtle, get [Symbol.toStringTag]() { return 'Crypto' } })
  // archive.zip / archive.tar entries: exact caller-chosen entry names (never normalized), text or byte data.
  const entryList = (entries, what) => [...sequence(entries, what + '(entries)', what + "([{ name: 'a.txt', data: 'text' }])")]
  const entriesOf = (entries, what) => entryList(entries, what).map((e, i) => {
    const at = what + ' entry ' + i
    if (e === null || typeof e !== 'object') throw new TypeError(at + ' must be { name, data }')
    const extra = ownKeys(e).filter(k => k !== 'name' && k !== 'data')
    if (extra.length > 0) throw new TypeError(at + ' has unknown key(s) ' + extra.join(', ') + '; entries are { name, data }')
    if (typeof e.name !== 'string' || e.name === '') throw new TypeError(at + ': name must be a non-empty string')
    const d = e.data
    const data = typeof d === 'string' ? d : isBlob(d) ? blobBytes(d) : viewOf(d, at + ': data (or a string / Blob)')
    return { name: e.name, data }
  })
  const archive = freeze({
    zip: entries => wrap(bridge.zip(entriesOf(entries, 'archive.zip'))),
    tar: entries => wrap(bridge.tar(entriesOf(entries, 'archive.tar'))),
    get [Symbol.toStringTag]() { return 'KovoArchive' },
  })
  return { Buffer, Blob, File, FormData, crypto, archive }
}`

/** Host `%TypedArray%.prototype` accessors, captured at load: they read internal slots of any realm's view. */
const TYPED_ARRAY_PROTO = Object.getPrototypeOf(Uint8Array.prototype) as object
function hostViewGetter(key: 'buffer' | 'byteOffset' | 'byteLength'): () => unknown {
  const get = Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTO, key)?.get
  if (get === undefined) throw new TypeError(`%TypedArray%.prototype.${key} has no getter`)
  return get
}
const VIEW_BUFFER = hostViewGetter('buffer')
const VIEW_BYTE_OFFSET = hostViewGetter('byteOffset')
const VIEW_BYTE_LENGTH = hostViewGetter('byteLength')

/** Host copy of a realm byte view, read through host intrinsics only (the realm's patchable getters never run). */
function hostBytes(view: unknown): Buffer {
  if (!isUint8Array(view)) throw new TypeError('expected a Uint8Array')
  const buffer = Reflect.apply(VIEW_BUFFER, view, []) as ArrayBufferLike
  const offset = Reflect.apply(VIEW_BYTE_OFFSET, view, []) as number
  const length = Reflect.apply(VIEW_BYTE_LENGTH, view, []) as number
  const out = Buffer.alloc(length)
  out.set(new Uint8Array(buffer, offset, length))
  return out
}

function realmShimSnapshotOf(shim: unknown): RealmBinarySnapshot {
  const snap =
    shim !== null && typeof shim === 'object' ? REALM_BINARY_OF_SHIM.get(shim) : undefined
  if (snap === undefined) throw new TypeError('expected a realm Blob / File / FormData')
  return snap
}

/** The realm's private `#entries` list as host data: `[name, string | File]` pairs, anything else refused. */
function formEntriesSnapshotOf(entries: unknown): readonly RealmFormEntrySnapshot[] {
  if (!Array.isArray(entries)) throw new TypeError('FormData entries must be an array')
  const out: RealmFormEntrySnapshot[] = []
  for (let i = 0; i < entries.length; i++) {
    const e: unknown = entries[i]
    if (!Array.isArray(e) || e.length !== 2)
      throw new TypeError(`FormData entry ${i} must be [name, value]`)
    const name: unknown = e[0]
    const value: unknown = e[1]
    if (typeof name !== 'string') throw new TypeError(`FormData entry ${i}: name must be a string`)
    if (typeof value === 'string') {
      out.push({ kind: 'text', name, value })
      continue
    }
    const file = realmShimSnapshotOf(value)
    if (file.kind !== 'file')
      throw new TypeError(`FormData entry ${i}: value must be a string or File`)
    out.push({ kind: 'file', name, file })
  }
  return out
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
  }).runInContext(sandbox) as (b: object) => Record<string, unknown>
  const globals = factory(bridge)
  Object.assign(bridge, {
    bytesFrom: guard((text: string, encoding: string) => Buffer.from(text, encodingOf(encoding))),
    bytesToString: guard((view: Uint8Array, encoding: string) =>
      hostBytes(view).toString(encodingOf(encoding)),
    ),
    byteLength: guard((text: string, encoding: string) =>
      Buffer.byteLength(text, encodingOf(encoding)),
    ),
    isEncoding: (encoding: unknown) => typeof encoding === 'string' && Buffer.isEncoding(encoding),
    snapshotBlob: guard((shim: object, bytes: unknown, type: unknown) => {
      if (typeof type !== 'string') throw new TypeError('Blob type must be a string')
      REALM_BINARY_OF_SHIM.set(shim, { kind: 'blob', bytes: hostBytes(bytes), type })
    }),
    snapshotFile: guard((shim: object, name: unknown) => {
      const blob = realmShimSnapshotOf(shim)
      if (blob.kind !== 'blob' || typeof name !== 'string')
        throw new TypeError('File(bits, name) snapshot')
      REALM_BINARY_OF_SHIM.set(shim, { kind: 'file', bytes: blob.bytes, type: blob.type, name })
    }),
    snapshotForm: guard((shim: object, entries: unknown) => {
      REALM_BINARY_OF_SHIM.set(shim, { kind: 'form', entries: formEntriesSnapshotOf(entries) })
    }),
    subtle: realmSubtleBridge(guard),
    zip: guard((entries: unknown) => buildZipArchive(archiveEntriesOf(entries, ZIP_LAYOUT))),
    tar: guard((entries: unknown) => buildTarArchive(archiveEntriesOf(entries, TAR_LAYOUT))),
  })
  return globals
}

/** Captured at load: the realm reaches it only through the bridge below (never the host `crypto` global itself). */
const HOST_SUBTLE = webcrypto.subtle

/** Realm `CryptoKey` token (a frozen realm `{}` held in the shim's private field) -> its host key. */
const HOST_KEY_OF_TOKEN = new WeakMap<object, webcrypto.CryptoKey>()

function subtleInputWithin<T>(bytes: number, value: () => T): T {
  if (bytes <= SANDBOX_SUBTLE_MAX_INPUT_BYTES) return value()
  throw new RangeError(
    `crypto.subtle: input of ${bytes} bytes exceeds ${SANDBOX_SUBTLE_MAX_INPUT_BYTES}`,
  )
}
/** A realm WebCrypto argument as host data: strings (JWK members) and byte views size-bounded, views copied, keys resolved. */
function hostCryptoValue(v: unknown): unknown {
  if (typeof v === 'string') return subtleInputWithin(Buffer.byteLength(v, 'utf8'), () => v)
  if (v === null || typeof v !== 'object') return v
  const key = HOST_KEY_OF_TOKEN.get(v)
  if (key !== undefined) return key
  if (isUint8Array(v)) {
    const bytes = Reflect.apply(VIEW_BYTE_LENGTH, v, []) as number
    return subtleInputWithin(bytes, () => new Uint8Array(hostBytes(v)))
  }
  if (Array.isArray(v)) return Array.from({ length: v.length }, (_, i) => hostCryptoValue(v[i]))
  const out: Record<string, unknown> = {}
  for (const k of Object.keys(v)) out[k] = hostCryptoValue((v as Record<string, unknown>)[k])
  return out
}

function hostKeyOf(token: unknown): webcrypto.CryptoKey {
  const key = token !== null && typeof token === 'object' ? HOST_KEY_OF_TOKEN.get(token) : undefined
  if (key === undefined) throw new TypeError('key must be a CryptoKey from crypto.subtle.importKey')
  return key
}

/** Documented WebCrypto algorithms the realm may name (upper-cased); any other name rejects fail-closed. */
const SUBTLE_ALGORITHMS: ReadonlySet<string> = new Set([
  'HMAC',
  'SHA-256',
  'SHA-384',
  'SHA-512',
  'AES-GCM',
  'AES-CBC',
  'PBKDF2',
  'HKDF',
  'RSASSA-PKCS1-V1_5',
  'RSA-PSS',
  'ECDSA',
  'ED25519',
])
function allowedAlgorithmName(v: unknown, what: string): void {
  const name =
    typeof v === 'string'
      ? v
      : v !== null && typeof v === 'object'
        ? (v as { name?: unknown }).name
        : v
  if (typeof name !== 'string' || !SUBTLE_ALGORITHMS.has(name.toUpperCase()))
    throw new TypeError(`crypto.subtle: ${what} ${JSON.stringify(String(name))} is not supported`)
}
/** Host algorithm dictionary: name + `hash` allowlisted; `iterations` a number <= ceiling (WebCrypto ToNumber-coerces). */
function algorithmOf(v: unknown): webcrypto.Algorithm {
  const alg = hostCryptoValue(v)
  allowedAlgorithmName(alg, 'algorithm')
  if (alg !== null && typeof alg === 'object') {
    const { hash, iterations } = alg as { hash?: unknown; iterations?: unknown }
    if (hash !== undefined) allowedAlgorithmName(hash, 'hash')
    const max = SANDBOX_SUBTLE_MAX_PBKDF2_ITERATIONS
    if (iterations !== undefined && !(typeof iterations === 'number' && iterations <= max))
      throw new RangeError(`crypto.subtle: PBKDF2 iterations must be a number <= ${max}`)
  }
  return alg as webcrypto.Algorithm
}
function deriveLengthOf(length: number | null): number | null {
  if (
    length !== null &&
    !(Number.isInteger(length) && length >= 0 && length <= SANDBOX_SUBTLE_MAX_DERIVE_BITS)
  )
    throw new RangeError(
      `crypto.subtle: deriveBits length must be an integer in [0, ${SANDBOX_SUBTLE_MAX_DERIVE_BITS}]`,
    )
  return length
}
const dataOf = (v: unknown) => hostCryptoValue(v) as Uint8Array<ArrayBuffer>
/** Host `ArrayBuffer` results cross the membrane as bytes (the realm hands the script their `.buffer`). */
const bytesOut = (p: Promise<ArrayBuffer>): Promise<Uint8Array> => p.then(b => new Uint8Array(b))

/**
 * Host side of the realm `crypto.subtle`: Node's WebCrypto over host copies of the realm arguments. Keys live only
 * host-side (`HOST_KEY_OF_TOKEN`); the realm sees their public metadata. No key generation, no randomness source.
 */
function realmSubtleBridge(guard: ReturnType<typeof realmGuard>) {
  return Object.freeze({
    digest: guard((alg: unknown, data: unknown) =>
      bytesOut(HOST_SUBTLE.digest(algorithmOf(alg), dataOf(data))),
    ),
    importKey: guard(
      (
        token: object,
        format: string,
        material: unknown,
        alg: unknown,
        extractable: boolean,
        usages: unknown,
      ) => {
        const usageList = hostCryptoValue(usages) as webcrypto.KeyUsage[]
        const imported =
          format === 'jwk'
            ? HOST_SUBTLE.importKey(
                'jwk',
                hostCryptoValue(material) as webcrypto.JsonWebKey,
                algorithmOf(alg),
                extractable,
                usageList,
              )
            : HOST_SUBTLE.importKey(
                format as Exclude<webcrypto.KeyFormat, 'jwk'>,
                dataOf(material),
                algorithmOf(alg),
                extractable,
                usageList,
              )
        return imported.then(key => {
          HOST_KEY_OF_TOKEN.set(token, key)
          const algorithm = structuredClone(key.algorithm) as unknown
          return {
            type: key.type,
            extractable: key.extractable,
            algorithm,
            usages: [...key.usages],
          }
        })
      },
    ),
    exportKey: guard((format: string, token: unknown) =>
      HOST_SUBTLE.exportKey(format as webcrypto.KeyFormat, hostKeyOf(token)).then(out =>
        out instanceof ArrayBuffer ? new Uint8Array(out) : out,
      ),
    ),
    sign: guard((alg: unknown, token: unknown, data: unknown) =>
      bytesOut(HOST_SUBTLE.sign(algorithmOf(alg), hostKeyOf(token), dataOf(data))),
    ),
    verify: guard((alg: unknown, token: unknown, signature: unknown, data: unknown) =>
      HOST_SUBTLE.verify(algorithmOf(alg), hostKeyOf(token), dataOf(signature), dataOf(data)),
    ),
    encrypt: guard((alg: unknown, token: unknown, data: unknown) =>
      bytesOut(HOST_SUBTLE.encrypt(algorithmOf(alg), hostKeyOf(token), dataOf(data))),
    ),
    decrypt: guard((alg: unknown, token: unknown, data: unknown) =>
      bytesOut(HOST_SUBTLE.decrypt(algorithmOf(alg), hostKeyOf(token), dataOf(data))),
    ),
    deriveBits: guard((alg: unknown, token: unknown, length: number | null) =>
      bytesOut(HOST_SUBTLE.deriveBits(algorithmOf(alg), hostKeyOf(token), deriveLengthOf(length))),
    ),
  })
}

/** One archive entry: the exact caller-chosen name bytes (UTF-8, never normalized) and its data bytes. */
interface ArchiveEntryBytes {
  readonly name: Buffer
  readonly data: Buffer
}

/** Per-entry and trailer byte cost of one archive format (sized BEFORE any allocation). */
interface ArchiveLayout {
  readonly what: string
  readonly entryBytes: (nameBytes: number, dataBytes: number) => number
  readonly trailerBytes: number
}

const ZIP_LOCAL_HEADER_BYTES = 30
const ZIP_CENTRAL_HEADER_BYTES = 46
const ZIP_EOCD_BYTES = 22
const TAR_BLOCK_BYTES = 512
const tarPaddedBytes = (n: number) => Math.ceil(n / TAR_BLOCK_BYTES) * TAR_BLOCK_BYTES

const ZIP_LAYOUT: ArchiveLayout = {
  what: 'archive.zip',
  entryBytes: (name, data) => ZIP_LOCAL_HEADER_BYTES + ZIP_CENTRAL_HEADER_BYTES + 2 * name + data,
  trailerBytes: ZIP_EOCD_BYTES,
}
const TAR_LAYOUT: ArchiveLayout = {
  what: 'archive.tar',
  entryBytes: (_name, data) => TAR_BLOCK_BYTES + tarPaddedBytes(data),
  trailerBytes: 2 * TAR_BLOCK_BYTES,
}

/**
 * Realm-normalized `{ name, data }` entries as host bytes. The archive is an in-memory request body, so its exact
 * size is checked against `requestBodyBytes` from the entry lengths before any name / data / archive bytes are
 * allocated: an oversized archive fails closed (`request_body_too_large`) instead of growing host memory.
 */
function archiveEntriesOf(raw: unknown, layout: ArchiveLayout): ArchiveEntryBytes[] {
  if (!Array.isArray(raw)) throw new TypeError(`${layout.what}: entries must be an array`)
  const max = PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes
  const entries: { readonly name: string; readonly data: string | Uint8Array }[] = []
  let total = layout.trailerBytes
  for (let i = 0; i < raw.length; i++) {
    const e = raw[i] as { readonly name: unknown; readonly data: unknown }
    if (typeof e.name !== 'string' || (typeof e.data !== 'string' && !isUint8Array(e.data))) {
      throw new TypeError(
        `${layout.what} entry ${i} must be { name: string, data: string | bytes }`,
      )
    }
    const dataBytes =
      typeof e.data === 'string' ? Buffer.byteLength(e.data, 'utf8') : e.data.byteLength
    total += layout.entryBytes(Buffer.byteLength(e.name, 'utf8'), dataBytes)
    if (total > max) {
      throw new ProveHttpBodyError(
        'request_body_too_large',
        `${layout.what}: the archive exceeds the ${max}-byte in-memory request body bound at entry ${i}`,
      )
    }
    entries.push({ name: e.name, data: e.data })
  }
  return entries.map(e => ({
    name: Buffer.from(e.name, 'utf8'),
    data: typeof e.data === 'string' ? Buffer.from(e.data, 'utf8') : hostBytes(e.data),
  }))
}

function archiveEntryError(what: string, i: number, problem: string): ProveHttpBodyError {
  return new ProveHttpBodyError('sandbox_api_misuse', `${what} entry ${i}: ${problem}`)
}

/** DOS date 1980-01-01 (the ZIP epoch) at 00:00: a fixed timestamp keeps the archive byte-deterministic. */
const ZIP_DOS_DATE_EPOCH = (1 << 5) | 1
/** General-purpose flag bit 11: the entry name is UTF-8. */
const ZIP_FLAG_UTF8_NAME = 0x0800
/** Version needed to extract a stored entry (1.0) / version made by (2.0, MS-DOS attributes). */
const [ZIP_VERSION_STORED, ZIP_VERSION_MADE_BY] = [10, 20]

/** The fields local and central headers share: version needed .. extra-field length (26 bytes). */
function writeZipEntryFields(out: Buffer, at: number, e: ArchiveEntryBytes, crc: number): number {
  let o = out.writeUInt16LE(ZIP_VERSION_STORED, at)
  o = out.writeUInt16LE(e.name.some(b => b > 0x7f) ? ZIP_FLAG_UTF8_NAME : 0, o)
  o = out.writeUInt16LE(0, o) // method 0: stored (the entry bytes are the data, uncompressed)
  o = out.writeUInt16LE(0, o) // DOS time 00:00:00
  o = out.writeUInt16LE(ZIP_DOS_DATE_EPOCH, o)
  o = out.writeUInt32LE(crc, o)
  o = out.writeUInt32LE(e.data.length, o)
  o = out.writeUInt32LE(e.data.length, o)
  o = out.writeUInt16LE(e.name.length, o)
  return out.writeUInt16LE(0, o) // extra-field length
}

/** A stored (uncompressed) ZIP: local headers + data, central directory, end-of-central-directory record. */
function buildZipArchive(entries: readonly ArchiveEntryBytes[]): Buffer {
  // ZIP's u16 entry-count / name-length fields (no ZIP64): a value that does not fit is refused, never wrapped.
  if (entries.length > 0xffff)
    throw archiveEntryError('archive.zip', 0xffff, 'more than 65535 entries')
  entries.forEach((e, i) => {
    if (e.name.length > 0xffff)
      throw archiveEntryError('archive.zip', i, 'name exceeds 65535 bytes')
  })
  const size = entries.reduce((n, e) => n + ZIP_LAYOUT.entryBytes(e.name.length, e.data.length), 0)
  const out = Buffer.alloc(size + ZIP_EOCD_BYTES)
  const crcs = entries.map(e => crc32(e.data))
  const offsets: number[] = []
  let at = 0
  entries.forEach((e, i) => {
    offsets.push(at)
    at = writeZipEntryFields(out, out.writeUInt32LE(0x04034b50, at), e, crcs[i]!)
    at += e.name.copy(out, at)
    at += e.data.copy(out, at)
  })
  const centralAt = at
  entries.forEach((e, i) => {
    at = out.writeUInt16LE(ZIP_VERSION_MADE_BY, out.writeUInt32LE(0x02014b50, at))
    at = writeZipEntryFields(out, at, e, crcs[i]!)
    // comment length, disk number start, internal attributes (u16 each); external attributes (u32): all zero
    at = out.writeUInt32LE(offsets[i]!, at + 2 + 2 + 2 + 4)
    at += e.name.copy(out, at)
  })
  const centralBytes = at - centralAt
  at = out.writeUInt32LE(0x06054b50, at)
  at = out.writeUInt16LE(entries.length, at + 2 + 2) // this disk / central-directory disk: 0
  at = out.writeUInt16LE(entries.length, at)
  at = out.writeUInt32LE(centralBytes, at)
  out.writeUInt32LE(centralAt, at) // central directory offset; comment length stays 0
  return out
}

/** POSIX ustar `name` / `prefix` split of an exact path (`prefix + '/' + name`); `undefined` when none fits. */
function ustarPathOf(path: Buffer): { readonly name: Buffer; readonly prefix: Buffer } | undefined {
  if (path.length <= 100) return { name: path, prefix: Buffer.alloc(0) }
  for (let s = Math.max(1, path.length - 101); s <= Math.min(155, path.length - 2); s++) {
    if (path[s] === 0x2f) return { name: path.subarray(s + 1), prefix: path.subarray(0, s) }
  }
  return undefined
}

const octal = (n: number, digits: number) => `${n.toString(8).padStart(digits, '0')}\0`

/** One 512-byte ustar header for a regular file (mode 0644, uid / gid / mtime 0: byte-deterministic). */
function ustarHeader(e: ArchiveEntryBytes, i: number): Buffer {
  if (e.name.includes(0))
    throw archiveEntryError('archive.tar', i, 'a ustar name cannot contain NUL')
  const path = ustarPathOf(e.name)
  if (path === undefined) {
    throw archiveEntryError(
      'archive.tar',
      i,
      `the ${e.name.length}-byte name has no '/' splitting it into a <=155-byte ustar prefix + <=100-byte name`,
    )
  }
  const h = Buffer.alloc(TAR_BLOCK_BYTES)
  path.name.copy(h, 0)
  h.write(`${octal(0o644, 7)}${octal(0, 7)}${octal(0, 7)}`, 100, 'latin1') // mode, uid, gid
  h.write(`${octal(e.data.length, 11)}${octal(0, 11)}`, 124, 'latin1') // size, mtime
  h.fill(0x20, 148, 156) // checksum is summed with its own field as eight spaces
  h.write('0', 156, 'latin1') // typeflag: regular file
  h.write('ustar\x0000', 257, 'latin1') // magic "ustar\0" + version "00"
  path.prefix.copy(h, 345)
  let sum = 0
  for (const b of h) sum += b
  h.write(`${octal(sum, 6)} `, 148, 'latin1')
  return h
}

/** A POSIX ustar archive: header + 512-padded data per entry, then two zero end-of-archive blocks. */
function buildTarArchive(entries: readonly ArchiveEntryBytes[]): Buffer {
  const headers = entries.map(ustarHeader)
  const size = entries.reduce((n, e) => n + TAR_LAYOUT.entryBytes(e.name.length, e.data.length), 0)
  const out = Buffer.alloc(size + TAR_LAYOUT.trailerBytes)
  let at = 0
  entries.forEach((e, i) => {
    at += headers[i]!.copy(out, at)
    e.data.copy(out, at)
    at += tarPaddedBytes(e.data.length)
  })
  return out
}

/**
 * A realm `FormData` part as a `multipart` part. UTF-8 file bytes ride as a text `value` (byte-identical on the wire)
 * so minted handles inside an uploaded file are substituted like any text part; other bytes ride as base64.
 */
function multipartPartOf(entry: RealmFormEntrySnapshot): ProveMultipartPart {
  switch (entry.kind) {
    case 'text':
      return { name: entry.name, value: entry.value }
    case 'file': {
      const { bytes, name: filename, type: contentType } = entry.file
      const type = contentType === '' ? {} : { contentType }
      return isUtf8(bytes)
        ? { name: entry.name, value: bytes.toString('utf8'), filename, ...type }
        : { name: entry.name, base64: bytes.toString('base64'), filename, ...type }
    }
    default:
      return assertNever(entry, 'realm FormData entry snapshot')
  }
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
  const snap = REALM_BINARY_OF_SHIM.get(body)
  if (snap === undefined) return raw
  if (REQUEST_BODY_CARRIERS.some(k => k !== 'body' && raw[k] !== undefined && raw[k] !== null))
    return raw
  const rest: Record<string, unknown> = { ...raw }
  delete rest['body']
  switch (snap.kind) {
    case 'form':
      if (snap.entries.length === 0) {
        throw new ProveHttpBodyError('invalid_multipart', 'FormData body has no entries')
      }
      return { ...rest, multipart: snap.entries.map(multipartPartOf) }
    case 'blob':
    case 'file':
      if (snap.type !== '' && headerKeyOf(headers, 'content-type') === undefined)
        headers['content-type'] = snap.type
      return { ...rest, body: Buffer.from(snap.bytes) }
    default:
      return assertNever(snap, 'realm binary body snapshot')
  }
}
