/**
 * Pure RFC 1952 gzip decoder (`layer: core`; sync, zero I/O, fail-closed). Every member is decoded (multi-member
 * streams concatenate, as `gunzip` does): `1F 8B 08` header with zero reserved flag bits, optional `FEXTRA` /
 * `FNAME` / `FCOMMENT` / `FHCRC` (the header CRC-16 is checked), raw DEFLATE (`inflate.ts`), then the CRC-32 and
 * ISIZE trailer. Bytes after the last member (trailing garbage or padding an extractor might skip) are `malformed`;
 * input exhaustion is `truncated`; output past `limit` (the caller's remaining decoded-byte budget) is `over_limit`.
 */
import { crc32, inflateRaw, type InflateFailure } from './inflate.ts'
import { strictUtf8 } from './zip-directory.ts'

export type GzipDecode =
  | {
      readonly ok: true
      readonly out: Uint8Array
      /** Every member's `FNAME` / `FCOMMENT`; `null`: a header carries `FEXTRA` bytes or a non-UTF-8 text. */
      readonly headerTexts: readonly string[] | null
    }
  | { readonly ok: false; readonly reason: InflateFailure }

const FHCRC = 0x02
const FEXTRA = 0x04
const FNAME = 0x08
const FCOMMENT = 0x10
const FRESERVED = 0xe0
const HEADER_BYTES = 10
const TRAILER_BYTES = 8

/** `1F 8B 08`: the gzip magic plus the only defined compression method (deflate). */
const MAGIC = [0x1f, 0x8b, 0x08]
export const isGzipMagic = (b: Uint8Array): boolean => MAGIC.every((c, k) => b[k] === c)

const u32le = (b: Uint8Array, at: number): number =>
  (b[at]! | (b[at + 1]! << 8) | (b[at + 2]! << 16) | (b[at + 3]! << 24)) >>> 0

type Step =
  | { readonly next: number; readonly texts: readonly string[] | null }
  | { readonly reason: InflateFailure }
/** Offset of the first DEFLATE byte of the member at `at`. */
function memberHeader(b: Uint8Array, at: number): Step {
  // Bytes that cannot open a member (trailing garbage or zero padding) are malformed, a cut member header truncated.
  if (MAGIC.some((c, k) => at + k < b.length && b[at + k] !== c)) return { reason: 'malformed' }
  if (at + HEADER_BYTES > b.length) return { reason: 'truncated' }
  if (b[at + 3]! & FRESERVED) return { reason: 'malformed' }
  const flg = b[at + 3]!
  let pos = at + HEADER_BYTES
  const texts: (string | null)[] = flg & FEXTRA ? [null] : []
  if (flg & FEXTRA) {
    if (pos + 2 > b.length) return { reason: 'truncated' }
    pos += 2 + (b[pos]! | (b[pos + 1]! << 8))
  }
  for (const bit of [FNAME, FCOMMENT]) {
    if (!(flg & bit)) continue
    const nul = b.indexOf(0, pos)
    if (nul < 0) return { reason: 'truncated' }
    texts.push(strictUtf8(b.subarray(pos, nul)))
    pos = nul + 1
  }
  if (flg & FHCRC) {
    if (pos + 2 > b.length) return { reason: 'truncated' }
    const want = b[pos]! | (b[pos + 1]! << 8)
    if ((crc32(b.subarray(at, pos)) & 0xffff) !== want) return { reason: 'malformed' }
    pos += 2
  }
  if (pos > b.length) return { reason: 'truncated' }
  const known = texts.filter(t => t !== null)
  return { next: pos, texts: known.length === texts.length ? known : null }
}

/** Decode a whole gzip stream into at most `limit` bytes; any doubt fails closed. */
export function gunzip(b: Uint8Array, limit: number): GzipDecode {
  const parts: Uint8Array[] = []
  let at = 0,
    total = 0,
    headerTexts: readonly string[] | null = []
  do {
    const head = memberHeader(b, at)
    if ('reason' in head) return { ok: false, reason: head.reason }
    headerTexts =
      headerTexts === null || head.texts === null ? null : [...headerTexts, ...head.texts]
    const body = inflateRaw(b, head.next, b.length, limit - total)
    if (!body.ok) return body
    if (body.next + TRAILER_BYTES > b.length) return { ok: false, reason: 'truncated' }
    if (crc32(body.out) !== u32le(b, body.next)) return { ok: false, reason: 'malformed' }
    if (body.out.length >>> 0 !== u32le(b, body.next + 4)) return { ok: false, reason: 'malformed' }
    parts.push(body.out)
    total += body.out.length
    at = body.next + TRAILER_BYTES
  } while (at < b.length)
  const out = new Uint8Array(total)
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return { ok: true, out, headerTexts }
}
