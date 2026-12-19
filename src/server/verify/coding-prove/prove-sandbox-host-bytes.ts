/**
 * Host reads of realm byte views for the proof-script sandbox (`layer: verify`), split out of
 * `prove-sandbox-binary.ts`: every realm `Uint8Array` is copied through host `%TypedArray%` intrinsics only.
 */
import { isUint8Array } from 'node:util/types'

/** Host `%TypedArray%.prototype` accessors, captured at load: they read internal slots of any realm's view. */
const TYPED_ARRAY_PROTO = Object.getPrototypeOf(Uint8Array.prototype) as object
function hostViewGetter(key: 'buffer' | 'byteOffset' | 'byteLength'): () => unknown {
  const get = Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTO, key)?.get
  if (get === undefined) throw new TypeError(`%TypedArray%.prototype.${key} has no getter`)
  return get
}
const VIEW_BUFFER = hostViewGetter('buffer')
const VIEW_BYTE_OFFSET = hostViewGetter('byteOffset')
export const VIEW_BYTE_LENGTH = hostViewGetter('byteLength')

/** Host copy of a realm byte view, read through host intrinsics only (the realm's patchable getters never run). */
export function hostBytes(view: unknown): Buffer {
  if (!isUint8Array(view)) throw new TypeError('expected a Uint8Array')
  const buffer = Reflect.apply(VIEW_BUFFER, view, []) as ArrayBufferLike
  const offset = Reflect.apply(VIEW_BYTE_OFFSET, view, []) as number
  const length = Reflect.apply(VIEW_BYTE_LENGTH, view, []) as number
  const out = Buffer.alloc(length)
  out.set(new Uint8Array(buffer, offset, length))
  return out
}
