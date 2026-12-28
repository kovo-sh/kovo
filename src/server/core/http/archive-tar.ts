/**
 * Pure POSIX ustar / pax tar reader (`layer: core`; sync, zero I/O, fail-closed). Reads 512-byte headers (checksum
 * checked, octal fields strict, POSIX `prefix` joined), pax `x` extended headers (`path` / `size` overrides, strict
 * UTF-8, no duplicate keys, no `GNU.sparse.*` data-layout keys), and the two-zero-block end marker; bytes after it must
 * be zero. Anything an extractor could read differently rejects as `malformed`: base-256 sizes, global `g` headers,
 * GNU `L` / `K` long names, unknown type flags, sized links / directories, or a duplicate member name. Input that ends
 * before the end marker is `truncated`.
 */
import { strictUtf8 } from './zip-directory.ts'

export type TarFailure = 'malformed' | 'truncated'
/** One regular-file member: its archive path (UTF-8 when valid, else Latin-1) and its exact data bytes. */
export interface TarMember {
  readonly name: string
  readonly data: Uint8Array
}
export type TarParse =
  | {
      readonly ok: true
      readonly members: readonly TarMember[]
      /**
       * Every text the headers carry (names, link names, owner names, pax keys and values); `null`: some header or
       * padding byte is unaccounted for, or a text is not UTF-8.
       */
      readonly headerTexts: readonly string[] | null
    }
  | { readonly ok: false; readonly reason: TarFailure }

const BLOCK = 512
const USTAR = [0x75, 0x73, 0x74, 0x61, 0x72] // `ustar`
const SPACE = 0x20

const hasUstarMagic = (h: Uint8Array): boolean =>
  h.length >= BLOCK && USTAR.every((c, k) => h[257 + k] === c)

class TarReject extends Error {
  readonly reason: TarFailure
  constructor(reason: TarFailure) {
    super(reason)
    this.reason = reason
  }
}
const fail = (reason: TarFailure): never => {
  throw new TarReject(reason)
}

/** NUL-terminated field bytes. */
function field(h: Uint8Array, at: number, len: number): Uint8Array {
  const f = h.subarray(at, at + len),
    nul = f.indexOf(0)
  return nul < 0 ? f : f.subarray(0, nul)
}
/** Strict octal: optional leading spaces, >= 1 digit, then only NUL / space; base-256 (high bit) rejects. */
function octal(h: Uint8Array, at: number, len: number): number {
  let k = at,
    v = 0
  const end = at + len
  while (k < end && h[k] === SPACE) k++
  const first = k
  for (; k < end && h[k]! >= 0x30 && h[k]! <= 0x37; k++) v = v * 8 + (h[k]! - 0x30)
  if (k === first || !Number.isSafeInteger(v)) fail('malformed')
  for (; k < end; k++) if (h[k] !== 0 && h[k] !== SPACE) fail('malformed')
  return v
}
/** Header checksum: the unsigned (or historic signed) byte sum with the checksum field read as spaces. */
function checksumOk(h: Uint8Array): boolean {
  let unsigned = 0,
    signed = 0
  for (let k = 0; k < BLOCK; k++) {
    const c = k >= 148 && k < 156 ? SPACE : h[k]!
    unsigned += c
    signed += c > 127 ? c - 256 : c
  }
  const want = octal(h, 148, 8)
  return want === unsigned || want === signed
}
const latin1Or = (raw: Uint8Array): string =>
  strictUtf8(raw) ?? String.fromCharCode(...Array.from(raw))

/** pax extended header records (`<len> <key>=<value>\n`). */
function paxRecords(data: Uint8Array): ReadonlyMap<string, Uint8Array> {
  const out = new Map<string, Uint8Array>()
  for (let at = 0; at < data.length;) {
    let k = at,
      len = 0
    for (; k < data.length && data[k]! >= 0x30 && data[k]! <= 0x39; k++)
      len = len * 10 + data[k]! - 0x30
    if (k === at || data[k] !== SPACE || !Number.isSafeInteger(len) || at + len > data.length)
      fail('malformed')
    const rec = data.subarray(k + 1, at + len)
    const eq = rec.indexOf(0x3d)
    if (eq <= 0 || rec[rec.length - 1] !== 0x0a) fail('malformed')
    const key = strictUtf8(rec.subarray(0, eq)) ?? fail('malformed')
    if (out.has(key) || key.startsWith('GNU.sparse.')) fail('malformed')
    out.set(key, rec.subarray(eq + 1, rec.length - 1))
    at += len
  }
  return out
}
function paxSize(v: Uint8Array): number {
  let n = 0
  for (const c of v) {
    if (c < 0x30 || c > 0x39) fail('malformed')
    n = n * 10 + c - 0x30
  }
  if (v.length === 0 || !Number.isSafeInteger(n)) fail('malformed')
  return n
}
const isZero = (b: Uint8Array, from: number, to: number): boolean => {
  for (let k = from; k < to; k++) if (b[k] !== 0) return false
  return true
}

/** The ustar header fields in wire order, by byte width; they tile the header up to the POSIX name prefix. */
const HEADER_LAYOUT: readonly {
  readonly kind: 'text' | 'octal' | 'judged'
  readonly bytes: number
}[] = [
  { kind: 'text', bytes: 100 }, // name
  { kind: 'octal', bytes: 8 }, // mode
  { kind: 'octal', bytes: 8 }, // uid
  { kind: 'octal', bytes: 8 }, // gid
  { kind: 'octal', bytes: 12 }, // size
  { kind: 'octal', bytes: 12 }, // mtime
  { kind: 'octal', bytes: 8 }, // checksum
  { kind: 'judged', bytes: 1 }, // type flag: `readTar` rejects an unknown one
  { kind: 'text', bytes: 100 }, // link name
  { kind: 'judged', bytes: 8 }, // magic and version: `strictHeaderTexts` admits POSIX or GNU only
  { kind: 'text', bytes: 32 }, // user name
  { kind: 'text', bytes: 32 }, // group name
  { kind: 'octal', bytes: 8 }, // device major
  { kind: 'octal', bytes: 8 }, // device minor
]
const POSIX_PREFIX = { kind: 'text', bytes: 155 } as const
const isOctalByte = (c: number): boolean => c === 0 || c === SPACE || (c >= 0x30 && c <= 0x37)
/**
 * The header's texts, or `null` when a byte is unaccounted for: bytes after a text field's NUL, a number field that is
 * not octal, a magic other than POSIX or GNU, or bytes past the last field.
 */
function strictHeaderTexts(h: Uint8Array, posix: boolean): readonly string[] | null {
  const gnu = h[262] === SPACE && h[263] === SPACE && h[264] === 0
  if (!posix && !gnu) return null
  const texts: string[] = []
  let at = 0
  for (const { kind, bytes } of posix ? [...HEADER_LAYOUT, POSIX_PREFIX] : HEADER_LAYOUT) {
    const end = at + bytes
    if (kind === 'octal' && !h.subarray(at, end).every(isOctalByte)) return null
    if (kind === 'text') {
      const raw = field(h, at, bytes),
        text = strictUtf8(raw)
      if (text === null || !isZero(h, at + raw.length, end)) return null
      texts.push(text)
    }
    at = end
  }
  return isZero(h, at, BLOCK) ? texts : null
}
/** Every pax key and value, or `null` when a value is not UTF-8. */
function strictPaxTexts(pax: ReadonlyMap<string, Uint8Array>): readonly string[] | null {
  const texts: string[] = []
  for (const [key, value] of pax) {
    const text = strictUtf8(value)
    if (text === null) return null
    texts.push(key, text)
  }
  return texts
}

function readTar(b: Uint8Array): Omit<TarParse & { ok: true }, 'ok'> {
  const members: TarMember[] = [],
    names = new Set<string>(),
    texts: string[] = []
  let accounted = true
  const account = (found: readonly string[] | null): void => {
    if (found === null) accounted = false
    else for (const t of found) texts.push(t)
  }
  let at = 0,
    pax: ReadonlyMap<string, Uint8Array> | null = null
  for (;;) {
    if (at + BLOCK > b.length) fail('truncated')
    const h = b.subarray(at, at + BLOCK)
    if (isZero(h, 0, BLOCK)) {
      if (pax !== null) fail('malformed')
      if (at + 2 * BLOCK > b.length) fail('truncated')
      if (!isZero(b, at + BLOCK, b.length)) fail('malformed')
      return {
        members: Object.freeze(members),
        headerTexts: accounted ? Object.freeze(texts) : null,
      }
    }
    if (!hasUstarMagic(h) || !checksumOk(h)) fail('malformed')
    const posix = h[262] === 0 && h[263] === 0x30 && h[264] === 0x30
    const type = h[156]!
    const paxBytes = pax?.get('size')
    const size = paxBytes === undefined ? octal(h, 124, 12) : paxSize(paxBytes)
    const dataStart = at + BLOCK,
      dataEnd = dataStart + size
    if (dataEnd > b.length) fail('truncated')
    at = dataStart + Math.ceil(size / BLOCK) * BLOCK
    account(isZero(b, dataEnd, Math.min(at, b.length)) ? strictHeaderTexts(h, posix) : null)
    if (type === 0x78) {
      if (pax !== null) fail('malformed')
      pax = paxRecords(b.subarray(dataStart, dataEnd))
      account(strictPaxTexts(pax))
      continue
    }
    const paxPath = pax?.get('path')
    const prefix = posix ? field(h, 345, 155) : new Uint8Array(0)
    const raw = field(h, 0, 100)
    const name =
      paxPath !== undefined
        ? (strictUtf8(paxPath) ?? fail('malformed'))
        : prefix.length > 0
          ? `${latin1Or(prefix)}/${latin1Or(raw)}`
          : latin1Or(raw)
    pax = null
    if (name === '' || name.includes('\0') || names.has(name)) fail('malformed')
    names.add(name)
    texts.push(name)
    // `0` / NUL / `7`: regular file; `5`: directory; `1`-`4`, `6`: links and devices; any other type rejects.
    if (type === 0x30 || type === 0 || type === 0x37)
      members.push(Object.freeze({ name, data: b.subarray(dataStart, dataEnd) }))
    else if (type >= 0x31 && type <= 0x36 && size === 0) continue
    else fail('malformed')
  }
}

/**
 * Sniff: the first block is a ustar header (`ustar` at offset 257, POSIX `ustar\0` or GNU `ustar `) whose checksum
 * verifies, so a text body that merely contains `ustar` at that offset is never read as an archive.
 */
export function isTarHeader(b: Uint8Array): boolean {
  try {
    return hasUstarMagic(b) && checksumOk(b.subarray(0, BLOCK))
  } catch (e) {
    if (e instanceof TarReject) return false
    throw e
  }
}

/** Parse a whole tar archive; any structural doubt rejects the archive. */
export function parseTar(b: Uint8Array): TarParse {
  try {
    return { ok: true, ...readTar(b) }
  } catch (e) {
    if (e instanceof TarReject) return { ok: false, reason: e.reason }
    throw e
  }
}
