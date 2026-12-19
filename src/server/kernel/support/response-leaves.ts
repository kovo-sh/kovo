/**
 * C62-W0 unified response-leaf projection (`layer: kernel`; pure, sync, zero-regex, zero-wordlist, fail-closed).
 *
 * JSON projects to path-keyed scalar leaves (`.key` entries, `#i` items); markup / text projects through one `charCode`
 * scanner to path-keyed text nodes and attribute values (form-control values included; no tag name is interpreted).
 * Walks past a registered physical ceiling are `truncated` (never partial); an absent / empty body is `undecodable`.
 *
 * PGT-E0B binary exports: ZIP (XLSX / DOCX / ODS / CSV bundles) and PDF bodies, read from host binary custody (or a text
 * body that round-trips to bytes losslessly), project to text leaves under `!zip:"<entry>"` / `!pdf` path prefixes. ZIP
 * entries pass the shared kernel directory parser (`zip-directory.ts`) and an exact-size, CRC-32-checked pure RFC 1951
 * inflate; PDFs need a trailing `%%EOF` and yield literal / hex strings at top level and inside raw or Flate (Adler-32
 * checked) streams, plus `/ToUnicode` glyph-ID text of uniquely resolved fonts (`pdf-tounicode.ts`; PGT2-K3). A
 * truncated custody prefix, a missing EOCD / `%%EOF`, or a decode past the registered ceiling is
 * `truncated`; any structural doubt is `undecodable`: never a partial or guessed leaf. A decoded export is additive:
 * its leaves join (never replace) the body's markup leaves, so no token the text projection showed is ever dropped.
 */
import { KERNEL_JSON_WALK_MAX_DEPTH, KERNEL_JSON_WALK_MAX_NODES } from './bounded-json-walk.ts'
import { crc32, parseZipDirectory, strictUtf8, type ZipDirectoryEntry } from './zip-directory.ts'
import {
  isPdfRegular,
  isPdfSpace,
  latin1,
  pdfGlyphLeaves,
  pdfHex,
  pdfLiteral,
  skipPdfSpace,
  type PdfStreamRecord,
} from './pdf-tounicode.ts'

/** Markup tags + text nodes + attribute values walked per response (kernel member, like `KERNEL_JSON_WALK_*`). */
export const KERNEL_MARKUP_WALK_MAX_NODES = 65_536 // kovo-cap: physical: markup scanner OOM/CPU ceiling per response
/** Open-element nesting kept on the markup path stack (kernel member, like `KERNEL_JSON_WALK_*`). */
export const KERNEL_MARKUP_WALK_MAX_DEPTH = 512 // kovo-cap: physical: markup path-stack ceiling per response

/** A recorded response as the kernel sees it: raw body text plus its decoded JSON (`undefined` = not JSON). */
export interface ResponseCarrier {
  readonly body: string | null | undefined
  readonly json: unknown
  /** Host binary custody (canonical base64 of the raw bytes; `truncated` = a prefix only); absent = text body only. */
  readonly binary?: { readonly bodyBase64: string; readonly truncated: boolean } | undefined
}
export type ResponseLeaves =
  | { readonly kind: 'json' | 'markup'; readonly leaves: ReadonlyMap<string, string> }
  | { readonly kind: 'undecodable' }
  | { readonly kind: 'truncated' }

/** Case-folded, trimmed scalar identity text (`''` for non-string / non-number values). */
export const selfIdNorm = (v: unknown): string =>
  typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v))
    ? String(v).trim().toLowerCase()
    : ''

/** Path-keyed JSON scalar leaves; `null` for an absent root or past the registered JSON walk budget. */
export function jsonPathLeaves(root: unknown): Map<string, string> | null {
  if (root === null || root === undefined) return null
  const out = new Map<string, string>()
  let nodes = 0,
    over = false
  const visit = (node: unknown, path: string, depth: number): void => {
    if (over || node === null || node === undefined) return
    if (typeof node !== 'object') {
      const n = selfIdNorm(node)
      if (n) out.set(path, n)
      return
    }
    if (depth >= KERNEL_JSON_WALK_MAX_DEPTH) return void (over = true)
    const entries: Array<[string, unknown]> = Array.isArray(node)
      ? node.map((v, i): [string, unknown] => [`#${i}`, v])
      : Object.entries(node).map(([k, v]): [string, unknown] => [`.${k}`, v])
    for (const [seg, v] of entries) {
      if (over || (nodes += 1) > KERNEL_JSON_WALK_MAX_NODES) return void (over = true)
      visit(v, `${path}${seg}`, depth + 1)
    }
  }
  visit(root, '', 0)
  return over ? null : out
}

/** Markup scanner events: raw text between tags, and each tag with its raw attribute text. */
export interface MarkupSink {
  text(raw: string): void
  tag(name: string, closing: boolean, rawAttrs: string): void
  /** Comment bodies and raw-text element content: never markup, but still response content. */
  opaque(raw: string): void
}
/** HTML raw-text elements: their content is never markup (scanned as `opaque`). */
const RAW_TEXT_TAGS: ReadonlySet<string> = new Set(['script', 'style'])
/** HTML void elements: never pushed on the path stack (syntax, not semantics). */
const VOID_TAGS: ReadonlySet<string> = new Set(
  'area base br col embed hr img input link meta param source track wbr'.split(' '),
)
const isAlpha = (c: number): boolean => (c | 32) >= 97 && (c | 32) <= 122
const isNameChar = (c: number): boolean =>
  isAlpha(c) || (c >= 48 && c <= 57) || c === 45 || c === 58 || c === 33
const isSpace = (c: number): boolean => c <= 32 || c === 160

/**
 * The single `charCode` markup scanner (comments and `script` / `style` content go to `opaque`, a bare `<` stays text).
 * Returns `false` (and stops) once more than {@link KERNEL_MARKUP_WALK_MAX_NODES} tags were seen.
 */
export function scanMarkup(body: string, sink: MarkupSink): boolean {
  const low = body.toLowerCase()
  let i = 0,
    at = 0,
    nodes = 0
  while (at < body.length) {
    const lt = body.indexOf('<', at)
    if (lt < 0) break
    if (low.startsWith('<!--', lt)) {
      sink.text(body.slice(i, lt))
      const end = body.indexOf('-->', lt + 4)
      sink.opaque(body.slice(lt + 4, end < 0 ? body.length : end))
      i = at = end < 0 ? body.length : end + 3
      continue
    }
    const closing = body.charCodeAt(lt + 1) === 47
    let j = lt + (closing ? 2 : 1)
    while (j < body.length && isNameChar(body.charCodeAt(j))) j++
    const name = low.slice(lt + (closing ? 2 : 1), j)
    const gt = name ? body.indexOf('>', j) : -1
    if (gt < 0) {
      at = lt + 1
      continue
    }
    if ((nodes += 1) > KERNEL_MARKUP_WALK_MAX_NODES) return false
    sink.text(body.slice(i, lt))
    sink.tag(name, closing, body.slice(j, gt))
    i = at = gt + 1
    if (!closing && RAW_TEXT_TAGS.has(name)) {
      const end = low.indexOf(`</${name}`, at)
      sink.opaque(body.slice(at, end < 0 ? body.length : end))
      i = at = end < 0 ? body.length : end
    }
  }
  sink.text(body.slice(i))
  return true
}

/** XML predefined + `nbsp` character references (markup syntax, never semantics). */
const NAMED_REFS: ReadonlyMap<string, string> = new Map(
  Object.entries({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }),
)
function charRef(ref: string): string {
  if (!ref.startsWith('#')) return NAMED_REFS.get(ref) ?? ''
  const code = Number(ref.startsWith('#x') ? `0x${ref.slice(2)}` : ref.slice(1))
  return Number.isInteger(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : ''
}
/** Character-reference decoding and whitespace collapse (case preserved). */
const markupText = (raw: string): string => collapseText(raw, true)
/** Whitespace collapse (case preserved), decoding character references only for markup (`refs`). */
function collapseText(raw: string, refs: boolean): string {
  let out = '',
    pendingSpace = false
  for (let k = 0; k < raw.length; k++) {
    let ch = raw.charAt(k)
    const semi = refs && ch === '&' ? raw.indexOf(';', k + 1) : -1
    const dec = semi > k && semi - k <= 10 ? charRef(raw.slice(k + 1, semi).toLowerCase()) : ''
    if (dec) {
      ch = dec
      k = semi
    }
    if (isSpace(ch.charCodeAt(0))) pendingSpace = out.length > 0
    else {
      out += pendingSpace ? ` ${ch}` : ch
      pendingSpace = false
    }
  }
  return out
}

/** Raw attribute text -> name -> raw value (first occurrence wins; bare attributes carry `''`). */
function attributes(raw: string): Map<string, string> {
  const out = new Map<string, string>(),
    len = raw.length
  const sp = (x: number): number => {
    while (x < len && isSpace(raw.charCodeAt(x))) x++
    return x
  }
  let k = 0
  while (k < len) {
    if (isSpace(raw.charCodeAt(k)) || raw.charAt(k) === '/') {
      k++
      continue
    }
    const s = k
    while (k < len && !isSpace(raw.charCodeAt(k)) && '=/'.indexOf(raw.charAt(k)) < 0) k++
    const name = raw.slice(s, k).toLowerCase()
    let j = sp(k),
      value = ''
    if (raw.charAt(j) === '=') {
      j = sp(j + 1)
      const q = raw.charAt(j),
        quoted = q === '"' || q === "'"
      let end = quoted ? raw.indexOf(q, j + 1) : j
      if (!quoted) while (end < len && !isSpace(raw.charCodeAt(end))) end++
      else if (end < 0) end = len
      value = raw.slice(quoted ? j + 1 : j, end)
      k = quoted ? end + 1 : end
    } else if (k === s) k++
    if (name && !out.has(name)) out.set(name, value)
  }
  return out
}

interface Frame {
  readonly name: string
  readonly path: string
  children: number
}
/** Path-keyed markup leaves (`/tag[i]@attr`, `/tag[i]/~text[j]`); `null` past the registered markup ceilings. */
function markupLeaves(body: string, mode: LeafMode): Map<string, string> | null {
  const out = new Map<string, string>(),
    stack: Frame[] = [{ name: '', path: '', children: 0 }]
  let over = false,
    leaves = 0
  const put = (path: () => string, raw: string): void => {
    const v = mode === 'folded' ? markupText(raw).toLowerCase() : markupText(raw)
    if (!v) return
    if ((leaves += 1) > KERNEL_MARKUP_WALK_MAX_NODES) over = true
    else out.set(path(), v)
  }
  const top = (): Frame => stack[stack.length - 1]!
  const done = scanMarkup(body, {
    text: raw => {
      if (!over) put(() => `${top().path}/~text[${top().children++}]`, raw)
    },
    opaque: raw => {
      if (!over) put(() => `${top().path}/~opaque[${top().children++}]`, raw)
    },
    tag: (name, closing, rawAttrs) => {
      if (over) return
      if (closing) {
        let d = stack.length - 1
        while (d > 0 && stack[d]!.name !== name) d--
        if (d > 0) stack.length = d
        return
      }
      const parent = top(),
        path = `${parent.path}/${name}[${parent.children++}]`
      for (const [a, v] of attributes(rawAttrs)) put(() => `${path}@${a}`, v)
      const selfClosing = rawAttrs.trimEnd().endsWith('/')
      if (VOID_TAGS.has(name) || selfClosing) return
      if (stack.length > KERNEL_MARKUP_WALK_MAX_DEPTH) over = true
      else stack.push({ name, path, children: 0 })
    },
  })
  return done && !over ? out : null
}

/** `folded`: case-folded identity values; `exact`: markup values case-preserved (readback equality). */
export type LeafMode = 'folded' | 'exact'
/** The unified leaf projection of one response: decoded JSON first (always folded), else the markup / text body. */
export function responseLeaves(r: ResponseCarrier, mode: LeafMode): ResponseLeaves {
  if (r.json !== undefined && r.json !== null) {
    const leaves = jsonPathLeaves(r.json)
    if (!leaves) return { kind: 'truncated' }
    return leaves.size > 0 ? { kind: 'json', leaves } : { kind: 'undecodable' }
  }
  const binary = binaryExportLeaves(r, mode)
  if (binary !== null && binary.kind !== 'markup') return binary
  const body = typeof r.body === 'string' ? r.body : ''
  if (!body.trim()) return binary ?? { kind: 'undecodable' }
  const leaves = markupLeaves(body, mode)
  if (!leaves) return { kind: 'truncated' }
  // R3-05: export leaves only ADD to the body's markup leaves (disjoint `!` keys); seen-side vetoes keep every token.
  const all = binary === null ? leaves : new Map([...binary.leaves, ...leaves])
  return all.size > 0 ? { kind: 'markup', leaves: all } : { kind: 'undecodable' }
}

// ---- PGT-E0B binary export projection: ZIP entries and PDF strings (pure, sync, fail-closed) ----

/** Decoded bytes (ZIP entries + PDF Flate streams) per binary response (kernel member, like `KERNEL_MARKUP_WALK_*`). */
const KERNEL_BINARY_LEAF_MAX_DECODED_BYTES = 32 * 1024 * 1024 // kovo-cap: physical: binary export inflate (zip-bomb) ceiling per response
/** Initial inflate output allocation; it doubles up to the per-call limit. */
const INFLATE_INITIAL_CAPACITY_BYTES = 65_536
const U16_MAX = 0xffff

type BinaryVerdict = 'truncated' | 'undecodable'
class BinaryReject extends Error {
  readonly verdict: BinaryVerdict
  constructor(verdict: BinaryVerdict) {
    super(verdict)
    this.verdict = verdict
  }
}
function reject(verdict: BinaryVerdict): never {
  throw new BinaryReject(verdict)
}

const ascii = (s: string): Uint8Array => Uint8Array.from(s, ch => ch.charCodeAt(0))
const PDF_MAGIC = ascii('%PDF-')
const ZIP_MAGIC = ascii('PK\u0003\u0004')
const PDF_EOF = ascii('%%EOF')
const PDF_STREAM = ascii('stream')
const PDF_ENDSTREAM = ascii('endstream')
const PDF_LENGTH = ascii('/Length')
const PDF_FILTER = ascii('/Filter')

function bytesAt(b: Uint8Array, at: number, word: Uint8Array): boolean {
  if (at < 0 || at + word.length > b.length) return false
  for (let k = 0; k < word.length; k++) if (b[at + k] !== word[k]) return false
  return true
}
function indexOfBytes(b: Uint8Array, word: Uint8Array, from: number, end: number): number {
  for (let at = from; at + word.length <= end; at++) if (bytesAt(b, at, word)) return at
  return -1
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
    if (left < 0) reject('undecodable')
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

interface Inflated {
  readonly out: Uint8Array
  /** First input byte after the final block. */
  readonly next: number
}
/** Pure RFC 1951 raw inflate of `src[start, end)`; output past `limit` rejects as `over`, input exhaustion is `truncated`. */
function inflateRaw(
  src: Uint8Array,
  start: number,
  end: number,
  limit: number,
  over: BinaryVerdict,
): Inflated {
  let pos = start,
    bitBuf = 0,
    bitCnt = 0,
    len = 0,
    out = new Uint8Array(Math.min(limit, INFLATE_INITIAL_CAPACITY_BYTES))
  const bits = (need: number): number => {
    let v = bitBuf
    while (bitCnt < need) {
      if (pos >= end) reject('truncated')
      v |= src[pos++]! << bitCnt
      bitCnt += 8
    }
    bitBuf = v >>> need
    bitCnt -= need
    return v & ((1 << need) - 1)
  }
  const room = (n: number): void => {
    if (len + n > limit) reject(over)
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
    return reject('undecodable')
  }
  const codes = (lit: Huffman, dist: Huffman): void => {
    for (let sym = decode(lit); sym !== 256; sym = decode(lit)) {
      if (sym < 256) {
        room(1)
        out[len++] = sym
        continue
      }
      if (sym - 257 >= LEN_BASE.length) reject('undecodable')
      const n = LEN_BASE[sym - 257]! + bits(LEN_EXTRA[sym - 257]!)
      const di = decode(dist)
      if (di >= DIST_BASE.length) reject('undecodable')
      const d = DIST_BASE[di]! + bits(DIST_EXTRA[di]!)
      if (d > len) reject('undecodable')
      room(n)
      for (let k = 0; k < n; k++, len++) out[len] = out[len - d]!
    }
  }
  const stored = (): void => {
    bitBuf = bitCnt = 0
    if (pos + 4 > end) reject('truncated')
    const n = src[pos]! | (src[pos + 1]! << 8)
    if ((n ^ U16_MAX) !== (src[pos + 2]! | (src[pos + 3]! << 8))) reject('undecodable')
    pos += 4
    if (pos + n > end) reject('truncated')
    room(n)
    out.set(src.subarray(pos, pos + n), len)
    len += n
    pos += n
  }
  const dynamic = (): void => {
    const nlen = bits(5) + 257,
      ndist = bits(5) + 1,
      ncode = bits(4) + 4
    if (nlen > 286 || ndist > 30) reject('undecodable')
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
      if (sym === 16 && k === 0) reject('undecodable')
      const val = sym === 16 ? all[k - 1]! : 0
      const rep = sym === 16 ? 3 + bits(2) : sym === 17 ? 3 + bits(3) : 11 + bits(7)
      if (k + rep > all.length) reject('undecodable')
      all.fill(val, k, k + rep)
      k += rep
    }
    if (all[256] === 0) reject('undecodable')
    codes(huffman(all.subarray(0, nlen)), huffman(all.subarray(nlen)))
  }
  for (let last = 0; !last;) {
    last = bits(1)
    const type = bits(2)
    if (type === 0) stored()
    else if (type === 1) codes(FIXED_LIT, FIXED_DIST)
    else if (type === 2) dynamic()
    else reject('undecodable')
  }
  return { out: out.subarray(0, len), next: pos }
}

/** RFC 1950 zlib stream (PDF `FlateDecode`): header check, raw inflate, Adler-32; only whitespace may trail. */
function zlibInflate(src: Uint8Array, start: number, end: number, limit: number): Uint8Array {
  const cmf = src[start] ?? 0,
    flg = src[start + 1] ?? 0
  if (
    end - start < 6 ||
    (cmf & 15) !== 8 ||
    cmf >> 4 > 7 ||
    ((cmf << 8) | flg) % 31 !== 0 ||
    flg & 32
  )
    reject('undecodable')
  const { out, next } = inflateRaw(src, start + 2, end, limit, 'truncated')
  if (next + 4 > end) reject('truncated')
  const want =
    ((src[next]! << 24) | (src[next + 1]! << 16) | (src[next + 2]! << 8) | src[next + 3]!) >>> 0
  if (adler32(out) !== want) reject('undecodable')
  for (let k = next + 4; k < end; k++) if (!isPdfSpace(src[k]!)) reject('undecodable')
  return out
}

/**
 * Every entry of the archive, read through the one shared kernel ZIP directory parser (`zip-directory.ts`); a missing
 * EOCD is a truncated download. Encrypted entries, codecs other than stored / deflate, a stored entry whose sizes differ
 * and ZIP64 saturation stay out of the lossless projection.
 */
function zipEntries(b: Uint8Array): readonly ZipDirectoryEntry[] {
  const dir = parseZipDirectory(b)
  if (!dir.ok)
    return reject(
      dir.detail === 'eocd_missing' || dir.detail === 'too_short' ? 'truncated' : 'undecodable',
    )
  if (dir.zip64) reject('undecodable')
  for (const e of dir.entries)
    if (
      e.flags & 0x41 ||
      (e.method !== 0 && e.method !== 8) ||
      (e.method === 0 && e.csize !== e.usize)
    )
      reject('undecodable')
  return dir.entries
}
/** Markup leaves of every strict-UTF-8 entry (binary entries contribute none), keyed `!zip:"<entry>"<path>`. */
function zipLeaves(b: Uint8Array, mode: LeafMode): Map<string, string> {
  const entries = zipEntries(b)
  if (entries.reduce((n, e) => n + e.usize, 0) > KERNEL_BINARY_LEAF_MAX_DECODED_BYTES)
    reject('truncated')
  const out = new Map<string, string>()
  for (const e of entries) {
    let data = b.subarray(e.dataStart, e.dataEnd)
    if (e.method === 8) {
      const inflated = inflateRaw(b, e.dataStart, e.dataEnd, e.usize, 'undecodable')
      if (inflated.out.length !== e.usize || inflated.next !== e.dataEnd) reject('undecodable')
      data = inflated.out
    }
    if (crc32(data) !== e.crc) reject('undecodable')
    const text = strictUtf8(data)
    if (text === null || !text.trim()) continue
    const leaves = markupLeaves(text, mode)
    if (leaves === null) reject('truncated')
    for (const [path, v] of leaves) {
      if (out.size >= KERNEL_MARKUP_WALK_MAX_NODES) reject('truncated')
      out.set(`!zip:${JSON.stringify(e.name)}${path}`, v)
    }
  }
  return out
}

/** UTF-16BE (BOM `FE FF`), UTF-8 (BOM `EF BB BF`), else byte-per-char text of one PDF string. */
function pdfText(bytes: readonly number[]): string {
  if (bytes[0] === 0xfe && bytes[1] === 0xff) {
    let s = ''
    for (let k = 2; k + 1 < bytes.length; k += 2)
      s += String.fromCharCode((bytes[k]! << 8) | bytes[k + 1]!)
    return s
  }
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf)
    return strictUtf8(Uint8Array.from(bytes.slice(3))) ?? ''
  return latin1(bytes)
}
type PdfDict = readonly [number, number]
/** Offset just past the single top-level-delimited `key` in the dictionary bytes; `-1` absent, duplicates reject. */
function pdfDictKey(b: Uint8Array, [s, e]: PdfDict, key: Uint8Array): number {
  let found = -1
  for (let k = indexOfBytes(b, key, s, e); k >= 0; k = indexOfBytes(b, key, k + 1, e)) {
    if (isPdfRegular(b[k + key.length])) continue
    if (found >= 0) reject('undecodable')
    found = k + key.length
  }
  return found
}
function pdfInt(b: Uint8Array, at: number, end: number): { value: number; next: number } | null {
  let k = skipPdfSpace(b, at, end)
  const s = k
  while (k < end && b[k]! >= 48 && b[k]! <= 57) k++
  const value = Number(latin1(b.subarray(s, k)))
  return k > s && Number.isSafeInteger(value) ? { value, next: k } : null
}
/** Direct `/Length N`; `null` for an indirect (`N G R`) or absent length (the stream ends at `endstream`). */
function pdfDictLength(b: Uint8Array, dict: PdfDict): number | null {
  const k = pdfDictKey(b, dict, PDF_LENGTH)
  if (k < 0) return null
  const n = pdfInt(b, k, dict[1]) ?? reject('undecodable')
  const gen = pdfInt(b, n.next, dict[1])
  return gen !== null && b[skipPdfSpace(b, gen.next, dict[1])] === 82 ? null : n.value
}
/** `none`, a single `FlateDecode`, or `other` (image codecs, filter chains: no text leaves). */
function pdfDictFilter(b: Uint8Array, dict: PdfDict): 'none' | 'flate' | 'other' {
  const k = pdfDictKey(b, dict, PDF_FILTER)
  if (k < 0) return 'none'
  let at = skipPdfSpace(b, k, dict[1])
  const array = b[at] === 91
  if (array) at = skipPdfSpace(b, at + 1, dict[1])
  if (b[at] !== 47) return 'other'
  let j = at + 1
  while (j < dict[1] && isPdfRegular(b[j])) j++
  const name = latin1(b.subarray(at + 1, j))
  if (array && b[skipPdfSpace(b, j, dict[1])] !== 93) return 'other'
  return name === 'FlateDecode' || name === 'Fl' ? 'flate' : 'other'
}
const isStreamKeyword = (b: Uint8Array, i: number): boolean =>
  bytesAt(b, i, PDF_STREAM) &&
  (i === 0 || !isPdfRegular(b[i - 1])) &&
  (b[i + 6] === 10 || (b[i + 6] === 13 && b[i + 7] === 10))

interface PdfSink {
  text(key: string, text: string): void
  /** Projects the stream whose keyword starts at `at`; returns the offset after its `endstream`. */
  stream(b: Uint8Array, dict: PdfDict, at: number, end: number, key: string): number
}
/**
 * One PDF token pass: literal / hex strings (array members joined, so a split `TJ` run is one leaf), dictionaries, and,
 * at top level (`strict`), streams. `strict` rejects malformed syntax; decoded stream content skips a bad byte instead.
 */
function scanPdf(b: Uint8Array, end: number, prefix: string, strict: boolean, sink: PdfSink): void {
  let i = 0,
    strings = 0,
    streams = 0,
    dictDepth = 0,
    dictStart = 0,
    arr = 0,
    parts: string[] = [],
    lastDict: PdfDict | null = null
  const bad = (): void => (strict ? reject('undecodable') : undefined)
  const flush = (): void => {
    sink.text(`${prefix}/~str[${strings++}]`, parts.join(''))
    parts = []
  }
  while (i < end) {
    const c = b[i]!
    if (c === 37) while (i < end && b[i] !== 10 && b[i] !== 13) i++
    else if (c === 40 || (c === 60 && b[i + 1] !== 60)) {
      const s = c === 40 ? pdfLiteral(b, i, end) : pdfHex(b, i, end)
      if (s === null) {
        bad()
        i++
        continue
      }
      parts.push(pdfText(s.bytes))
      if (arr === 0) flush()
      i = s.next
    } else if (c === 60 || (c === 62 && b[i + 1] === 62)) {
      if (c === 60 && dictDepth++ === 0) dictStart = i
      else if (c === 62 && dictDepth === 0) bad()
      else if (c === 62 && --dictDepth === 0) lastDict = [dictStart, i + 2]
      i += 2
    } else if (c === 91 || c === 93) {
      if (c === 91) arr++
      else if (arr === 0) bad()
      else if (--arr === 0) flush()
      i++
    } else if (strict && c === 115 && isStreamKeyword(b, i)) {
      if (lastDict === null) reject('undecodable')
      i = sink.stream(b, lastDict, i, end, `${prefix}/~stream[${streams++}]`)
      lastDict = null
    } else i++
  }
  if (strict && (dictDepth !== 0 || arr !== 0)) reject('undecodable')
  if (arr > 0) flush()
}
/**
 * PDF text leaves (`!pdf/~str[i]`, `!pdf/~stream[k]/~str[j]`, `/ToUnicode` glyph text `!pdf/~stream[k]/~glyph[j]`); a
 * body without its trailing `%%EOF` is truncated.
 */
function pdfLeaves(b: Uint8Array, mode: LeafMode): Map<string, string> {
  let end = b.length
  while (end > 0 && isPdfSpace(b[end - 1]!)) end--
  if (!bytesAt(b, end - PDF_EOF.length, PDF_EOF)) reject('truncated')
  const out = new Map<string, string>()
  let decoded = 0
  const sink: PdfSink = {
    text: (key, text) => {
      const v = collapseText(text, false)
      if (!v) return
      if (out.size >= KERNEL_MARKUP_WALK_MAX_NODES) reject('truncated')
      out.set(key, mode === 'folded' ? v.toLowerCase() : v)
    },
    stream: (src, dict, at, last, key) => {
      const begin = at + PDF_STREAM.length + (src[at + PDF_STREAM.length] === 13 ? 2 : 1)
      const length = pdfDictLength(src, dict)
      let dataEnd: number, next: number
      if (length !== null) {
        dataEnd = begin + length
        if (dataEnd > last) reject('truncated')
        next = skipPdfSpace(src, dataEnd, last)
        if (!bytesAt(src, next, PDF_ENDSTREAM)) reject('undecodable')
      } else {
        next = indexOfBytes(src, PDF_ENDSTREAM, begin, last)
        if (next < 0) reject('truncated')
        dataEnd = next
        if (dataEnd > begin && src[dataEnd - 1] === 10) dataEnd--
        if (dataEnd > begin && src[dataEnd - 1] === 13) dataEnd--
      }
      const filter = pdfDictFilter(src, dict)
      let data: Uint8Array | null = null
      if (filter !== 'other') {
        data =
          filter === 'flate'
            ? zlibInflate(src, begin, dataEnd, KERNEL_BINARY_LEAF_MAX_DECODED_BYTES - decoded)
            : src.subarray(begin, dataEnd)
        decoded += filter === 'flate' ? data.length : 0
        scanPdf(data, data.length, key, false, sink)
      }
      streams.push({ at, next: next + PDF_ENDSTREAM.length, key, data })
      return next + PDF_ENDSTREAM.length
    },
  }
  const streams: PdfStreamRecord[] = []
  scanPdf(b, end, '!pdf', true, sink)
  // PGT2-K3: `/ToUnicode` glyph-ID text of the decoded content streams joins as additive `~glyph[j]` leaves.
  const glyphs = pdfGlyphLeaves(b, end, streams, KERNEL_MARKUP_WALK_MAX_DEPTH)
  if (glyphs.kind === 'truncated') reject('truncated')
  for (const [key, text] of glyphs.leaves) sink.text(key, text)
  return out
}

type ExportBytes = {
  readonly format: 'zip' | 'pdf'
  readonly bytes: Uint8Array
  readonly truncated: boolean
}
const exportFormat = (b: Uint8Array): 'zip' | 'pdf' | null =>
  bytesAt(b, 0, ZIP_MAGIC) ? 'zip' : bytesAt(b, 0, PDF_MAGIC) ? 'pdf' : null
/** ZIP / PDF bytes from host custody, else from a text body that round-trips losslessly; `null` = not an export. */
function exportBytes(r: ResponseCarrier): ExportBytes | { readonly kind: 'undecodable' } | null {
  if (r.binary !== undefined) {
    const b64 = r.binary.bodyBase64
    const bytes = Buffer.from(b64, 'base64')
    if (bytes.toString('base64') !== b64) return { kind: 'undecodable' }
    const format = exportFormat(bytes)
    return format === null ? null : { format, bytes, truncated: r.binary.truncated !== false }
  }
  const body = typeof r.body === 'string' ? r.body : ''
  const format = body.startsWith('PK\u0003\u0004') ? 'zip' : body.startsWith('%PDF-') ? 'pdf' : null
  if (format === null || !body.isWellFormed() || body.includes('\uFFFD')) return null
  return { format, bytes: Buffer.from(body, 'utf8'), truncated: false }
}
/** The binary-export projection of one response; `null` when it is no ZIP / PDF export (the text path applies). */
function binaryExportLeaves(r: ResponseCarrier, mode: LeafMode): ResponseLeaves | null {
  const src = exportBytes(r)
  if (src === null || 'kind' in src) return src
  if (src.truncated) return { kind: 'truncated' }
  try {
    const leaves = src.format === 'zip' ? zipLeaves(src.bytes, mode) : pdfLeaves(src.bytes, mode)
    return leaves.size > 0 ? { kind: 'markup', leaves } : { kind: 'undecodable' }
  } catch (e) {
    if (e instanceof BinaryReject) return { kind: e.verdict }
    throw e
  }
}
/**
 * Credit polarity of host binary custody: an untruncated, fully decoded ZIP / PDF export carries `needle` in one decoded
 * text leaf. A truncated, undecodable or non-export body never credits (its veto readers stay on the raw text view).
 * R3-05 review: an export has no record structure for the C-7 attacker-tenant-marked carrier veto, so a decoded leaf
 * naming `requesterTenant` anywhere (case-insensitive) may mark the canary's record as the requester's own: no credit.
 */
export function binaryExportCarries(
  binary: ResponseCarrier['binary'],
  needle: string,
  requesterTenant: string | null,
): boolean {
  if (binary === undefined || needle === '') return false
  const leaves = binaryExportLeaves({ body: undefined, json: undefined, binary }, 'exact')
  if (leaves?.kind !== 'markup') return false
  const texts = [...leaves.leaves.values()],
    t = (requesterTenant ?? '').trim().toLowerCase()
  return texts.some(v => v.includes(needle)) && !(t && texts.some(v => v.toLowerCase().includes(t)))
}
