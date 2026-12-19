/**
 * Pure DEFLATE family codec (`layer: core`; sync, zero I/O, fail-closed): RFC 1951 raw inflate, RFC 1950 zlib framing
 * (Adler-32 checked), and the CRC-32 / Adler-32 checksums every wire archive codec (`zip-directory.ts`,
 * `archive-gzip.ts`, PDF `FlateDecode`) shares. Output is bounded by the caller's `limit` (the remaining decoded-byte
 * budget): output past it is `over_limit`, input exhaustion is `truncated`, any other structural doubt is `malformed`.
 * There is no compression-ratio heuristic: the only ceiling is the caller's absolute decoded-byte budget.
 */

export type InflateFailure = 'malformed' | 'over_limit' | 'truncated'
export type Inflated =
  | {
      readonly ok: true
      readonly out: Uint8Array
      /** First input byte after the final block (raw) or after the Adler-32 trailer (zlib). */
      readonly next: number
    }
  | { readonly ok: false; readonly reason: InflateFailure }

/** Initial output allocation; it doubles up to the per-call limit. */
const INFLATE_INITIAL_CAPACITY_BYTES = 65_536
const U16_ONES = 0xffff
const U32_ONES = 0xffffffff

class InflateReject extends Error {
  readonly reason: InflateFailure
  constructor(reason: InflateFailure) {
    super(reason)
    this.reason = reason
  }
}
const fail = (reason: InflateFailure): never => {
  throw new InflateReject(reason)
}

const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, n) => {
  for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1
  return n >>> 0
})
/** ISO-HDLC CRC-32 (ZIP, gzip, PNG). */
export function crc32(bytes: Uint8Array): number {
  let c = U32_ONES
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xff]! ^ (c >>> 8)
  return (c ^ U32_ONES) >>> 0
}
function adler32(bytes: Uint8Array): number {
  let a = 1,
    b = 0
  for (const x of bytes) {
    a = (a + x) % 65_521
    b = (b + a) % 65_521
  }
  return ((b << 16) | a) >>> 0
}

// RFC 1951 (DEFLATE) tables.
const LEN_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
  163, 195, 227, 258,
]
const LEN_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
]
const DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
  3073, 4097, 6145, 8193, 12289, 16385, 24577,
]
const DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
]
const CODE_LENGTH_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

/** Canonical Huffman decode table: code count per length + symbols in canonical order (over-subscribed rejects). */
interface Huffman {
  readonly count: Uint16Array
  readonly symbol: Uint16Array
}
function huffman(lengths: ArrayLike<number>): Huffman {
  const count = new Uint16Array(16),
    offs = new Uint16Array(16),
    symbol = new Uint16Array(lengths.length)
  for (let s = 0; s < lengths.length; s++) count[lengths[s]!] = count[lengths[s]!]! + 1
  count[0] = 0
  let left = 1
  for (let len = 1; len < 16; len++) {
    left = left * 2 - count[len]!
    if (left < 0) fail('malformed')
  }
  for (let len = 1; len < 15; len++) offs[len + 1] = offs[len]! + count[len]!
  for (let s = 0; s < lengths.length; s++) {
    const l = lengths[s]!
    if (l !== 0) symbol[offs[l]!] = s
    if (l !== 0) offs[l] = offs[l]! + 1
  }
  return { count, symbol }
}
const FIXED_LIT = huffman(
  Uint8Array.from({ length: 288 }, (_, s) => (s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8)),
)
const FIXED_DIST = huffman(new Uint8Array(30).fill(5))

function inflateRawOrThrow(src: Uint8Array, start: number, end: number, limit: number) {
  let pos = start,
    bitBuf = 0,
    bitCnt = 0,
    len = 0,
    out = new Uint8Array(Math.max(0, Math.min(limit, INFLATE_INITIAL_CAPACITY_BYTES)))
  const bits = (need: number): number => {
    let v = bitBuf
    while (bitCnt < need) {
      if (pos >= end) fail('truncated')
      v |= src[pos++]! << bitCnt
      bitCnt += 8
    }
    bitBuf = v >>> need
    bitCnt -= need
    return v & ((1 << need) - 1)
  }
  const room = (n: number): void => {
    if (len + n > limit) fail('over_limit')
    if (len + n <= out.length) return
    const grown = new Uint8Array(Math.min(limit, Math.max(out.length * 2, len + n)))
    grown.set(out.subarray(0, len))
    out = grown
  }
  const decode = (h: Huffman): number => {
    let code = 0,
      first = 0,
      index = 0
    for (let l = 1; l < 16; l++) {
      code |= bits(1)
      const count = h.count[l]!
      if (code - count < first) return h.symbol[index + (code - first)]!
      index += count
      first = (first + count) << 1
      code <<= 1
    }
    return fail('malformed')
  }
  const codes = (lit: Huffman, dist: Huffman): void => {
    for (let sym = decode(lit); sym !== 256; sym = decode(lit)) {
      if (sym < 256) {
        room(1)
        out[len++] = sym
        continue
      }
      if (sym - 257 >= LEN_BASE.length) fail('malformed')
      const n = LEN_BASE[sym - 257]! + bits(LEN_EXTRA[sym - 257]!)
      const di = decode(dist)
      if (di >= DIST_BASE.length) fail('malformed')
      const d = DIST_BASE[di]! + bits(DIST_EXTRA[di]!)
      if (d > len) fail('malformed')
      room(n)
      for (let k = 0; k < n; k++, len++) out[len] = out[len - d]!
    }
  }
  const stored = (): void => {
    bitBuf = bitCnt = 0
    if (pos + 4 > end) fail('truncated')
    const n = src[pos]! | (src[pos + 1]! << 8)
    if ((n ^ U16_ONES) !== (src[pos + 2]! | (src[pos + 3]! << 8))) fail('malformed')
    pos += 4
    if (pos + n > end) fail('truncated')
    room(n)
    out.set(src.subarray(pos, pos + n), len)
    len += n
    pos += n
  }
  const dynamic = (): void => {
    const nlen = bits(5) + 257,
      ndist = bits(5) + 1,
      ncode = bits(4) + 4
    if (nlen > 286 || ndist > 30) fail('malformed')
    const cl = new Uint8Array(19)
    for (let k = 0; k < ncode; k++) cl[CODE_LENGTH_ORDER[k]!] = bits(3)
    const lencode = huffman(cl),
      all = new Uint8Array(nlen + ndist)
    for (let k = 0; k < all.length;) {
      const sym = decode(lencode)
      if (sym < 16) {
        all[k++] = sym
        continue
      }
      if (sym === 16 && k === 0) fail('malformed')
      const val = sym === 16 ? all[k - 1]! : 0
      const rep = sym === 16 ? 3 + bits(2) : sym === 17 ? 3 + bits(3) : 11 + bits(7)
      if (k + rep > all.length) fail('malformed')
      all.fill(val, k, k + rep)
      k += rep
    }
    if (all[256] === 0) fail('malformed')
    codes(huffman(all.subarray(0, nlen)), huffman(all.subarray(nlen)))
  }
  for (let last = 0; !last;) {
    last = bits(1)
    const type = bits(2)
    if (type === 0) stored()
    else if (type === 1) codes(FIXED_LIT, FIXED_DIST)
    else if (type === 2) dynamic()
    else fail('malformed')
  }
  return { out: out.subarray(0, len), next: pos }
}

function settle(run: () => { readonly out: Uint8Array; readonly next: number }): Inflated {
  try {
    return { ok: true, ...run() }
  } catch (e) {
    if (e instanceof InflateReject) return { ok: false, reason: e.reason }
    throw e
  }
}

/** RFC 1951 raw inflate of `src[start, end)` into at most `limit` bytes. */
export function inflateRaw(src: Uint8Array, start: number, end: number, limit: number): Inflated {
  return settle(() => inflateRawOrThrow(src, start, end, limit))
}

/** RFC 1950 zlib stream of `src[start, end)`: header check, raw inflate, Adler-32; `next` follows the trailer. */
export function zlibInflate(src: Uint8Array, start: number, end: number, limit: number): Inflated {
  return settle(() => {
    const cmf = src[start] ?? 0,
      flg = src[start + 1] ?? 0
    if (
      end - start < 6 ||
      (cmf & 15) !== 8 ||
      cmf >> 4 > 7 ||
      ((cmf << 8) | flg) % 31 !== 0 ||
      flg & 32
    )
      fail('malformed')
    const { out, next } = inflateRawOrThrow(src, start + 2, end, limit)
    if (next + 4 > end) fail('truncated')
    const want =
      ((src[next]! << 24) | (src[next + 1]! << 16) | (src[next + 2]! << 8) | src[next + 3]!) >>> 0
    if (adler32(out) !== want) fail('malformed')
    return { out, next: next + 4 }
  })
}
