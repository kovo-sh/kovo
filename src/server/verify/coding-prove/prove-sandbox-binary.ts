/**
 * Binary / multipart globals of the proof-script sandbox (`layer: verify`): realm-built `Buffer` (a `Uint8Array`
 * subclass with the common Node statics / `toString(encoding)`), `Blob`, `File` and `FormData`.
 *
 * Every class is compiled INSIDE the proof realm from realm intrinsics (so `.constructor.constructor` lands on the
 * realm `Function`, which `codeGeneration.strings: false` disables); host functions live only in the bridge
 * closure and hand back realm values through the membrane. Nothing here touches `fs` / `process` / the network:
 * bytes stay in memory, and a `FormData` / `Blob` `kovo.http` carrier is projected from its host snapshot
 * (`realmBinarySnapshotOf`) by `prove-form-carriers.ts`.
 */
import { webcrypto } from 'node:crypto'
import { isUint8Array } from 'node:util/types'
import { type Context, Script } from 'node:vm'

import {
  SANDBOX_SUBTLE_MAX_DERIVE_BITS,
  SANDBOX_SUBTLE_MAX_INPUT_BYTES,
  SANDBOX_SUBTLE_MAX_PBKDF2_ITERATIONS,
} from '../../run-safety-budgets.ts'
import { flatMapResult, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import type { BodyNotBuilt } from './prove-http-body.ts'
import {
  archiveEntriesOf,
  buildTarArchive,
  buildZipArchive,
  TAR_LAYOUT,
  ZIP_LAYOUT,
} from './prove-sandbox-archive.ts'
import { hostBytes, VIEW_BYTE_LENGTH } from './prove-sandbox-host-bytes.ts'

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
export type RealmFormEntrySnapshot =
  | { readonly kind: 'text'; readonly name: string; readonly value: string }
  | {
      readonly kind: 'file'
      readonly name: string
      readonly file: RealmBlobSnapshot & { kind: 'file' }
    }
export type RealmBinarySnapshot =
  | RealmBlobSnapshot
  | { readonly kind: 'form'; readonly entries: readonly RealmFormEntrySnapshot[] }

/** Realm `Blob` / `File` / `FormData` instance -> its latest host snapshot (keyed by identity; lookups run no script). */
const REALM_BINARY_OF_SHIM = new WeakMap<object, RealmBinarySnapshot>()
/** `v` is a realm `Blob` / `File` / `FormData` (the membrane keeps it by ref at a `kovo.http` carrier key). */
export const isRealmBinaryShim = (v: object): boolean => REALM_BINARY_OF_SHIM.has(v)
/** The latest host snapshot of a realm `Blob` / `File` / `FormData` (a `WeakMap` read: no script runs). */
export const realmBinarySnapshotOf = (v: object): RealmBinarySnapshot | undefined =>
  REALM_BINARY_OF_SHIM.get(v)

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
  // Node indexOf / lastIndexOf: a number is one byte, a string is encoded, a Uint8Array is a byte sequence. UTF-16
  // searches only hit whole code units (even offsets), and an empty needle matches at the clamped offset.
  const UTF16 = ['ucs2', 'ucs-2', 'utf16le', 'utf-16le']
  const search = (buf, value, byteOffset, encoding, forward) => {
    if (typeof byteOffset === 'string') { encoding = byteOffset; byteOffset = undefined }
    let needle
    if (typeof value === 'number') needle = U8.of(value & 255)
    else if (typeof value === 'string') needle = bridge.bytesFrom(value, enc(encoding))
    else if (value instanceof U8) needle = viewOf(value, 'value')
    else throw new TypeError('Buffer search value must be a number, string, Buffer or Uint8Array')
    const step = typeof value !== 'number' && UTF16.includes(enc(encoding).toLowerCase()) ? 2 : 1
    const hay = viewOf(buf, 'buffer')
    const len = hay.length
    const n = needle.length
    let at = Math.trunc(Number(byteOffset)) + 0
    if (Number.isNaN(at)) at = forward ? 0 : len
    if (at < 0) {
      if (at + len >= 0) at += len
      else if (forward || n === 0) at = 0
      else return -1
    } else if (at + n > len) {
      if (n === 0) at = len
      else if (forward) return -1
      else at = len - 1
    }
    if (n === 0) return at
    if (n > len || n < step || (forward && at + n > len)) return -1
    const size = n - (n % step)
    const last = len - (len % step) - size
    const hit = i => {
      if (i % step !== 0) return false
      for (let j = 1; j < size; j++) if (hay[i + j] !== needle[j]) return false
      return true
    }
    // Node 26 rounds an odd UTF-16 offset up for a forward string search and down otherwise.
    at += forward && typeof value === 'string' ? at % step : -(at % step)
    if (forward) {
      for (let i = hay.indexOf(needle[0], at); i !== -1 && i <= last; i = hay.indexOf(needle[0], i + 1)) if (hit(i)) return i
      return -1
    }
    // A negative fromIndex counts from the end, so stop at 0 instead of passing -1.
    for (let i = hay.lastIndexOf(needle[0], Math.min(at, last)); i !== -1; i = i === 0 ? -1 : hay.lastIndexOf(needle[0], i - 1)) {
      if (hit(i)) return i
    }
    return -1
  }
  const fillBound = (v, what, max) => {
    if (typeof v !== 'number') throw new TypeError('Buffer.fill ' + what + ' must be a number')
    if (!Number.isInteger(v) || v < 0 || v > max) {
      throw new RangeError('Buffer.fill ' + what + ' must be an integer from 0 to ' + max + ', got ' + v)
    }
    return v
  }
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
      return fill === undefined ? b : b.fill(fill, 0, b.length, encoding)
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
    indexOf(value, byteOffset, encoding) { return search(this, value, byteOffset, encoding, true) }
    lastIndexOf(value, byteOffset, encoding) { return search(this, value, byteOffset, encoding, false) }
    includes(value, byteOffset, encoding) { return search(this, value, byteOffset, encoding, true) !== -1 }
    fill(value, offset, end, encoding) {
      if (typeof value === 'string') {
        if (offset === undefined || typeof offset === 'string') { encoding = offset; offset = undefined }
        else if (typeof end === 'string') { encoding = end; end = undefined }
      }
      const pat = typeof value === 'string' ? bridge.bytesFrom(value, enc(encoding)) : ArrayBuffer.isView(value) ? copyView(value) : null
      // Like Node, an omitted offset fills the whole buffer.
      const from = offset === undefined ? 0 : fillBound(offset, 'offset', Number.MAX_SAFE_INTEGER)
      const to = offset === undefined || end === undefined ? this.length : fillBound(end, 'end', this.length)
      if (from >= to) return this
      if (pat === null || value === '') return super.fill(value & 255, from, to)
      if (pat.length === 0) throw new TypeError('Buffer.fill value has no bytes to fill with')
      for (let i = from; i < to; i++) this[i] = pat[(i - from) % pat.length]
      return this
    }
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

/** Compiled once per process: a `Script` holds no realm state, each round realm evaluates it afresh. */
const REALM_BINARY = new Script(REALM_BINARY_SOURCE, {
  filename: 'kovo-sandbox-binary.js',
})

/** What `archive.zip` / `archive.tar` hand the script: the bytes, or a catchable `TypeError` with its reason code. */
const archiveOrThrow = (built: Result<Buffer, BodyNotBuilt>): Buffer =>
  unwrapOrThrow(built, ({ message, reasonCode }) =>
    // The name is part of what a script (and a round's hint) reads.
    Object.assign(new TypeError(message), { name: 'ProveHttpBodyError', reasonCode }),
  )

/**
 * Evaluate the binary globals in `sandbox` (after the realm toolkit) and return them for installation. The bridge
 * is the only host surface the realm classes reach; every value it returns crosses `membrane.toRealm`.
 */
export function installProveBinaryRealm(
  sandbox: Context,
  membrane: ProveRealmMembrane,
): Record<string, unknown> {
  const guard = realmGuard(membrane)
  const bridge: Record<string, unknown> = {}
  const factory = REALM_BINARY.runInContext(sandbox) as (b: object) => Record<string, unknown>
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
    zip: guard((entries: unknown) =>
      archiveOrThrow(flatMapResult(archiveEntriesOf(entries, ZIP_LAYOUT), buildZipArchive)),
    ),
    tar: guard((entries: unknown) =>
      archiveOrThrow(flatMapResult(archiveEntriesOf(entries, TAR_LAYOUT), buildTarArchive)),
    ),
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
  return Object.fromEntries(
    Object.keys(v).map(k => [k, hostCryptoValue((v as Record<string, unknown>)[k])]),
  )
}

function hostKeyOf(token: unknown): webcrypto.CryptoKey {
  const key = token !== null && typeof token === 'object' ? HOST_KEY_OF_TOKEN.get(token) : undefined
  if (key === undefined) throw new TypeError('key must be a CryptoKey from crypto.subtle.importKey')
  return key
}

/** Documented WebCrypto algorithms the realm may name (upper-cased); any other name rejects fail-closed. */
const SUBTLE_ALGORITHMS: Readonly<Record<string, true>> = {
  HMAC: true,
  'SHA-256': true,
  'SHA-384': true,
  'SHA-512': true,
  'AES-GCM': true,
  'AES-CBC': true,
  PBKDF2: true,
  HKDF: true,
  'RSASSA-PKCS1-V1_5': true,
  'RSA-PSS': true,
  ECDSA: true,
  ED25519: true,
}
function allowedAlgorithmName(v: unknown, what: string): void {
  const name =
    typeof v === 'string'
      ? v
      : v !== null && typeof v === 'object'
        ? (v as { name?: unknown }).name
        : v
  if (typeof name !== 'string' || !Object.hasOwn(SUBTLE_ALGORITHMS, name.toUpperCase()))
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
