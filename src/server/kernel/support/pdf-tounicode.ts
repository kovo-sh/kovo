/**
 * PGT2-K3 PDF lexical primitives and `/ToUnicode` glyph-ID text (`layer: kernel`; pure, sync, zero-regex, fail-closed).
 *
 * Subsetted / TrueType (`Type0`, `Identity-H`) fonts show text as glyph-ID codes only the font's `/ToUnicode` CMap maps
 * back to Unicode. `pdfGlyphLeaves` reads them over the stream bodies `response-leaves.ts` already decoded (raw or
 * Adler-32-checked Flate): indirect objects are parsed from the top-level bytes, each font's CMap (`bfchar` / `bfrange`,
 * one uniform code width) comes from its `/ToUnicode` stream, and a content stream's `Tf` font name resolves only when
 * every `/Font` resource dict in the file binds that name to the same font object. A `Tj` / `TJ` / `'` / `"` show under
 * such a font with every code mapped becomes one additive leaf (`<stream key>/~glyph[j]`).
 * `/Type /ObjStm` object streams (PDF 1.5+ writers keep fonts and pages there) are expanded first, over the same decoded
 * bodies. Fail closed: a malformed object stream, duplicate object numbers (across object streams too) or dict keys,
 * stream framing the leaf pass did not see, a name bound to two fonts, an ExtGState `/Font` (a `gs` font switch), uneven
 * / overlapping CMap codes, `usecmap`, an unmapped code, an inline image or a malformed token all yield no glyph leaf
 * for their scope (never a guessed one); nesting past
 * `maxDepth` is `truncated`.
 */

export const isPdfSpace = (c: number): boolean =>
  c === 0 || c === 9 || c === 10 || c === 12 || c === 13 || c === 32
const isPdfDelim = (c: number): boolean =>
  c === 40 ||
  c === 41 ||
  c === 60 ||
  c === 62 ||
  c === 91 ||
  c === 93 ||
  c === 123 ||
  c === 125 ||
  c === 47 ||
  c === 37
export const isPdfRegular = (c: number | undefined): boolean =>
  c !== undefined && !isPdfSpace(c) && !isPdfDelim(c)
export const skipPdfSpace = (b: Uint8Array, at: number, end: number): number => {
  while (at < end && isPdfSpace(b[at]!)) at++
  return at
}
export function latin1(bytes: ArrayLike<number>): string {
  let s = ''
  for (let k = 0; k < bytes.length; k++) s += String.fromCharCode(bytes[k]!)
  return s
}
/** Literal-string escapes (`\n \r \t \b \f`); every other escaped byte stands for itself. */
const PDF_ESCAPES: ReadonlyMap<number, number> = new Map([
  [110, 10],
  [114, 13],
  [116, 9],
  [98, 8],
  [102, 12],
])
export interface PdfString {
  readonly bytes: number[]
  readonly next: number
}
/** `( ... )` with balanced nesting and escapes; `null` when unterminated. */
export function pdfLiteral(b: Uint8Array, i: number, end: number): PdfString | null {
  const bytes: number[] = []
  let depth = 1,
    k = i + 1
  while (k < end) {
    const c = b[k++]!
    if (c === 92) {
      if (k >= end) return null
      const e = b[k++]!
      if (PDF_ESCAPES.has(e)) bytes.push(PDF_ESCAPES.get(e)!)
      else if (e >= 48 && e <= 55) {
        let v = e - 48
        for (let d = 0; d < 2 && k < end && b[k]! >= 48 && b[k]! <= 55; d++)
          v = v * 8 + b[k++]! - 48
        bytes.push(v & 255)
      } else if (e === 13) k += b[k] === 10 ? 1 : 0
      else if (e !== 10) bytes.push(e)
      continue
    }
    if (c === 40) depth++
    else if (c === 41 && --depth === 0) return { bytes, next: k }
    bytes.push(c)
  }
  return null
}
const hexVal = (c: number): number =>
  c >= 48 && c <= 57 ? c - 48 : (c | 32) >= 97 && (c | 32) <= 102 ? (c | 32) - 87 : -1
/** `< hex >` (whitespace ignored, odd trailing digit padded with 0); `null` when unterminated or non-hex. */
export function pdfHex(b: Uint8Array, i: number, end: number): PdfString | null {
  const bytes: number[] = []
  let hi = -1
  for (let k = i + 1; k < end; k++) {
    const c = b[k]!
    if (c === 62) {
      if (hi >= 0) bytes.push(hi << 4)
      return { bytes, next: k + 1 }
    }
    if (isPdfSpace(c)) continue
    const v = hexVal(c)
    if (v < 0) return null
    if (hi < 0) hi = v
    else {
      bytes.push((hi << 4) | v)
      hi = -1
    }
  }
  return null
}

// ---- token lexer (comments skipped; `#xx` name escapes decoded) ----

type PdfTok =
  | { readonly t: 'str'; readonly bytes: readonly number[] }
  | { readonly t: 'name' | 'kw'; readonly v: string }
  | { readonly t: 'num'; readonly v: number }
  | { readonly t: 'open' | 'close'; readonly v: 'dict' | 'arr' }
  | { readonly t: 'bad' }
interface Lexed {
  readonly tok: PdfTok
  readonly at: number
  readonly next: number
}
function pdfNumber(word: string): number | null {
  for (let k = 0; k < word.length; k++) {
    const c = word.charCodeAt(k)
    if ((c < 48 || c > 57) && c !== 43 && c !== 45 && c !== 46) return null
  }
  const v = Number(word)
  return Number.isFinite(v) ? v : null
}
function lex(b: Uint8Array, from: number, end: number): Lexed | null {
  let i = skipPdfSpace(b, from, end)
  while (i < end && b[i] === 37) {
    while (i < end && b[i] !== 10 && b[i] !== 13) i++
    i = skipPdfSpace(b, i, end)
  }
  if (i >= end) return null
  const at = i,
    c = b[i]!
  if (c === 40 || (c === 60 && b[i + 1] !== 60)) {
    const s = c === 40 ? pdfLiteral(b, i, end) : pdfHex(b, i, end)
    return {
      tok: s === null ? { t: 'bad' } : { t: 'str', bytes: s.bytes },
      at,
      next: s?.next ?? end,
    }
  }
  if (c === 60 || (c === 62 && b[i + 1] === 62))
    return { tok: { t: c === 60 ? 'open' : 'close', v: 'dict' }, at, next: i + 2 }
  if (c === 91 || c === 93)
    return { tok: { t: c === 91 ? 'open' : 'close', v: 'arr' }, at, next: i + 1 }
  const s = c === 47 ? i + 1 : i
  let j = s
  while (j < end && isPdfRegular(b[j])) j++
  if (c !== 47 && j === s) return { tok: { t: 'bad' }, at, next: end }
  let word = ''
  for (let k = s; k < j; k++) {
    const x = b[k]!
    const h1 = c === 47 && x === 35 && k + 2 < j ? hexVal(b[k + 1]!) : -1,
      h2 = h1 >= 0 ? hexVal(b[k + 2]!) : -1
    word += String.fromCharCode(h2 >= 0 ? h1 * 16 + h2 : x)
    if (h2 >= 0) k += 2
  }
  const num = c === 47 ? null : pdfNumber(word)
  const tok: PdfTok =
    c === 47 ? { t: 'name', v: word } : num === null ? { t: 'kw', v: word } : { t: 'num', v: num }
  return { tok, at, next: j }
}

// ---- indirect objects of the top-level bytes ----

/** One stream the leaf pass framed: `stream` keyword offset, offset past `endstream`, leaf key, decoded body. */
export interface PdfStreamRecord {
  readonly at: number
  readonly next: number
  readonly key: string
  /** Decoded body; `null` for a codec the kernel does not decode (images, filter chains). */
  readonly data: Uint8Array | null
}
type PdfVal =
  | { readonly k: 'ref' | 'num'; readonly n: number }
  | { readonly k: 'name'; readonly v: string }
  | { readonly k: 'dict'; readonly m: ReadonlyMap<string, PdfVal> }
  | { readonly k: 'arr'; readonly a: readonly PdfVal[] }
  | { readonly k: 'atom' }
interface PdfObj {
  readonly value: PdfVal | undefined
  readonly stream: PdfStreamRecord | null
}
class GlyphAbort extends Error {
  readonly verdict: 'none' | 'truncated'
  constructor(verdict: 'none' | 'truncated') {
    super(verdict)
    this.verdict = verdict
  }
}
function abort(verdict: 'none' | 'truncated' = 'none'): never {
  throw new GlyphAbort(verdict)
}
const ATOM: PdfVal = Object.freeze({ k: 'atom' })
const isObjNum = (v: PdfVal | undefined): v is { k: 'num'; n: number } =>
  v?.k === 'num' && Number.isSafeInteger(v.n) && v.n >= 0
function dictOf(items: readonly PdfVal[]): PdfVal {
  if (items.length % 2 !== 0) abort()
  const m = new Map<string, PdfVal>()
  for (let k = 0; k < items.length; k += 2) {
    const key = items[k]!
    if (key.k !== 'name' || m.has(key.v)) abort()
    m.set(key.v, items[k + 1]!)
  }
  return { k: 'dict', m }
}
interface PdfFrame {
  readonly kind: 'dict' | 'arr' | 'body'
  items: PdfVal[]
}
/** Adds one token of a PDF value to the open containers; `false` for a keyword that is no part of a value. */
function pushValueToken(stack: PdfFrame[], tok: PdfTok, maxDepth: number): boolean {
  const top = stack[stack.length - 1]!
  if (tok.t === 'bad') abort()
  else if (tok.t === 'str') top.items.push(ATOM)
  else if (tok.t === 'num') top.items.push({ k: 'num', n: tok.v })
  else if (tok.t === 'name') top.items.push({ k: 'name', v: tok.v })
  else if (tok.t === 'open') {
    if (stack.length > maxDepth) abort('truncated')
    stack.push({ kind: tok.v, items: [] })
  } else if (tok.t === 'close') {
    if (top.kind !== tok.v) abort()
    stack.pop()
    stack[stack.length - 1]!.items.push(
      tok.v === 'arr' ? { k: 'arr', a: top.items } : dictOf(top.items),
    )
  } else if (tok.v === 'R') top.items.push({ k: 'ref', n: popObjectId(top) })
  else if (tok.v === 'obj' || tok.v === 'endobj' || tok.v === 'stream') return false
  else top.items.push(ATOM)
  return true
}
/** The object number of the `N G` pair that ends `top`. */
function popObjectId(top: PdfFrame): number {
  const g = top.items.pop(),
    n = top.items.pop()
  if (!isObjNum(n) || !isObjNum(g)) abort()
  return n.n
}
/** `N G obj <value> [stream] endobj` objects; every framed stream must land in exactly one object. */
function pdfObjects(
  b: Uint8Array,
  end: number,
  streams: readonly PdfStreamRecord[],
  maxDepth: number,
): ReadonlyMap<number, PdfObj> {
  const byAt = new Map(streams.map(s => [s.at, s]))
  const objects = new Map<number, PdfObj>()
  const stack: PdfFrame[] = [{ kind: 'body', items: [] }]
  let num: number | null = null,
    stream: PdfStreamRecord | null = null,
    used = 0
  for (let l = lex(b, 0, end); l !== null; l = lex(b, l.next, end)) {
    const tok = l.tok
    if (pushValueToken(stack, tok, maxDepth)) continue
    const top = stack[stack.length - 1]!
    if (tok.t !== 'kw' || stack.length !== 1) abort()
    if (tok.v === 'obj') {
      const n = popObjectId(top)
      if (num !== null) abort()
      ;[num, stream, top.items] = [n, null, []]
    } else if (tok.v === 'stream') {
      const rec = byAt.get(l.at)
      if (rec === undefined || num === null || stream !== null) abort()
      stream = rec
      used++
      l = { tok, at: l.at, next: rec.next }
    } else {
      if (num === null || objects.has(num) || top.items.length > 1) abort()
      objects.set(num, { value: top.items[0], stream })
      ;[num, top.items] = [null, []]
    }
  }
  if (stack.length !== 1 || num !== null || used !== streams.length) abort()
  return objects
}

// ---- object streams (ISO 32000-1 7.5.7) ----

/** `data[from, end)` as the one value it must hold (no stream, no `obj` framing). */
function soleValue(data: Uint8Array, from: number, end: number, maxDepth: number): PdfVal {
  const stack: PdfFrame[] = [{ kind: 'body', items: [] }]
  for (let l = lex(data, from, end); l !== null; l = lex(data, l.next, end))
    if (!pushValueToken(stack, l.tok, maxDepth)) abort()
  const { items } = stack[0]!
  if (stack.length !== 1 || items.length !== 1) abort()
  return items[0]!
}
/**
 * The indirect objects one `/Type /ObjStm` stream holds: `/N` pairs of object number and offset, then the values from
 * `/First` on. Object numbers are positive, the first offset is 0, and offsets must rise, so the values are disjoint and
 * the work stays linear in the decoded stream. Every doubt aborts the whole glyph pass: an undecoded or predictor-coded
 * stream, an indirect or empty `/N`, a header that is not exactly such `/N` pairs, an offset past the data, or a slot
 * that is not one plain value.
 */
function objectStreamEntries(
  dict: ReadonlyMap<string, PdfVal>,
  data: Uint8Array | null,
  maxDepth: number,
): (readonly [number, PdfVal])[] {
  const count = dict.get('N'),
    first = dict.get('First')
  if (data === null || dict.has('DecodeParms') || dict.has('DP')) abort()
  if (!isObjNum(count) || !isObjNum(first) || count.n === 0 || first.n > data.length) abort()
  const header: number[] = []
  for (let l = lex(data, 0, first.n); l !== null; l = lex(data, l.next, first.n)) {
    if (l.tok.t !== 'num' || !Number.isSafeInteger(l.tok.v) || l.tok.v < 0) abort()
    header.push(l.tok.v)
  }
  if (header.length !== 2 * count.n || header[1] !== 0) abort()
  const out: (readonly [number, PdfVal])[] = []
  for (let k = 0; k < header.length; k += 2) {
    const at = first.n + header[k + 1]!,
      end = k + 3 < header.length ? first.n + header[k + 3]! : data.length
    if (header[k] === 0 || at >= end || end > data.length) abort()
    out.push([header[k]!, soleValue(data, at, end, maxDepth)])
  }
  return out
}
/** `objects` plus every object its object streams hold; a number defined twice anywhere is ambiguous and aborts. */
function withObjectStreams(
  objects: ReadonlyMap<number, PdfObj>,
  maxDepth: number,
): ReadonlyMap<number, PdfObj> {
  const all = new Map(objects)
  for (const { value, stream } of objects.values()) {
    if (stream === null || value?.k !== 'dict') continue
    const type = value.m.get('Type')
    // A `/Type` that is no direct name may spell `ObjStm` behind a reference.
    if (type !== undefined && type.k !== 'name') abort()
    if (type?.v !== 'ObjStm') continue
    for (const [n, v] of objectStreamEntries(value.m, stream.data, maxDepth)) {
      if (all.has(n)) abort()
      all.set(n, { value: v, stream: null })
    }
  }
  return all
}

// ---- `/ToUnicode` CMaps ----

type CMapRange =
  | {
      readonly kind: 'offset'
      readonly lo: number
      readonly hi: number
      readonly dst: readonly number[]
    }
  | {
      readonly kind: 'list'
      readonly lo: number
      readonly hi: number
      readonly dst: readonly string[]
    }
interface CMap {
  readonly width: number
  readonly chars: ReadonlyMap<number, string>
  /** Sorted by `lo`, pairwise disjoint, disjoint from `chars`. */
  readonly ranges: readonly CMapRange[]
}
/** UTF-16BE destination text; `null` unless a non-empty even byte run of well-formed UTF-16. */
function utf16(bytes: readonly number[]): string | null {
  if (bytes.length === 0 || bytes.length % 2 !== 0) return null
  let s = ''
  for (let k = 0; k < bytes.length; k += 2)
    s += String.fromCharCode((bytes[k]! << 8) | bytes[k + 1]!)
  return s.isWellFormed() ? s : null
}
const codeOf = (bytes: readonly number[]): number => bytes.reduce((v, x) => v * 256 + x, 0)
type CMapItem = readonly number[] | (readonly number[])[]
/** `bfchar` / `bfrange` / `codespacerange` blocks; any doubt is `null` (the font shows no glyph leaf). */
function parseCMap(data: Uint8Array): CMap | null {
  const chars = new Map<number, string>(),
    ranges: CMapRange[] = []
  let width = 0,
    block: 'codespacerange' | 'bfchar' | 'bfrange' | null = null,
    items: CMapItem[] = [],
    arr: (readonly number[])[] | null = null
  const code = (it: CMapItem | undefined): number | null => {
    if (it === undefined || !it.every(x => typeof x === 'number')) return null
    const bytes = it as readonly number[]
    if (bytes.length < 1 || bytes.length > 4 || (width !== 0 && width !== bytes.length)) return null
    width = bytes.length
    return codeOf(bytes)
  }
  const close = (): boolean => {
    const stride = block === 'bfrange' ? 3 : 2
    if (items.length % stride !== 0) return false
    for (let k = 0; k < items.length; k += stride) {
      const lo = code(items[k])
      const hi = block === 'bfchar' ? lo : code(items[k + 1])
      if (lo === null || hi === null || hi < lo) return false
      if (block === 'bfchar') {
        const dst = items[k + 1]!
        const text = dst.every(x => typeof x === 'number') ? utf16(dst as readonly number[]) : null
        if (text === null || chars.has(lo)) return false
        chars.set(lo, text)
      } else if (block === 'bfrange') {
        const dst = items[k + 2]!
        if (dst.every(x => typeof x === 'number')) {
          const d = dst as readonly number[]
          if (utf16(d) === null || d[d.length - 1]! + (hi - lo) > 255) return false
          ranges.push({ kind: 'offset', lo, hi, dst: d })
        } else {
          const texts = (dst as (readonly number[])[]).map(utf16)
          if (texts.length !== hi - lo + 1 || texts.some(t => t === null)) return false
          ranges.push({ kind: 'list', lo, hi, dst: texts as string[] })
        }
      }
    }
    ;[block, items] = [null, []]
    return true
  }
  for (let l = lex(data, 0, data.length); l !== null; l = lex(data, l.next, data.length)) {
    const tok = l.tok
    if (tok.t === 'bad' || (tok.t === 'kw' && tok.v === 'usecmap')) return null
    if (block === null) {
      if (tok.t !== 'kw' || !tok.v.startsWith('begin')) continue
      const kind = tok.v.slice(5)
      if (kind === 'codespacerange' || kind === 'bfchar' || kind === 'bfrange') block = kind
    } else if (tok.t === 'str') (arr ?? items).push(tok.bytes)
    else if (tok.t === 'open' && tok.v === 'arr' && arr === null && block === 'bfrange') arr = []
    else if (tok.t === 'close' && tok.v === 'arr' && arr !== null) {
      items.push(arr)
      arr = null
    } else if (tok.t !== 'kw' || tok.v !== `end${block}` || arr !== null || !close()) return null
  }
  if (block !== null || width === 0 || chars.size + ranges.length === 0) return null
  ranges.sort((x, y) => x.lo - y.lo)
  for (let k = 1; k < ranges.length; k++) if (ranges[k]!.lo <= ranges[k - 1]!.hi) return null
  const cmap: CMap = { width, chars, ranges }
  for (const c of chars.keys()) if (rangeOf(cmap, c) !== null) return null
  return cmap
}
function rangeOf(m: CMap, code: number): CMapRange | null {
  let lo = 0,
    hi = m.ranges.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1,
      r = m.ranges[mid]!
    if (code < r.lo) hi = mid - 1
    else if (code > r.hi) lo = mid + 1
    else return r
  }
  return null
}
/** Glyph codes of one shown string through the CMap; `null` on an uneven run or any unmapped code. */
function decodeCodes(m: CMap, bytes: readonly number[]): string | null {
  if (bytes.length % m.width !== 0) return null
  let s = ''
  for (let k = 0; k < bytes.length; k += m.width) {
    const code = codeOf(bytes.slice(k, k + m.width))
    const r = m.chars.has(code) ? null : rangeOf(m, code)
    const text =
      r === null
        ? (m.chars.get(code) ?? null)
        : r.kind === 'list'
          ? r.dst[code - r.lo]!
          : utf16([...r.dst.slice(0, -1), r.dst[r.dst.length - 1]! + code - r.lo])
    if (text === null) return null
    s += text
  }
  return s
}

// ---- content streams ----

/** Text shown under a resolvable font, per show operator; `null` (the stream yields nothing) on doubt. */
function glyphTexts(data: Uint8Array, font: (name: string) => CMap | null): string[] | null {
  const out: string[] = [],
    saved: (CMap | null)[] = []
  let cur: CMap | null = null,
    name: string | null = null,
    shown: string | null = null,
    arr: (string | null)[] | null = null
  for (let l = lex(data, 0, data.length); l !== null; l = lex(data, l.next, data.length)) {
    const tok = l.tok
    if (tok.t === 'bad') return null
    if (tok.t === 'str') {
      const s = cur === null ? null : decodeCodes(cur, tok.bytes)
      if (arr !== null) arr.push(s)
      else shown = s
    } else if (tok.t === 'open' && tok.v === 'arr') {
      if (arr !== null) return null
      arr = []
    } else if (tok.t === 'close' && tok.v === 'arr') {
      if (arr === null) return null
      shown = arr.every(s => s !== null) ? arr.join('') : null
      arr = null
    } else if (tok.t === 'name') name = tok.v
    else if (tok.t === 'kw') {
      const op = tok.v
      if (op === 'BI') return null
      if (op === 'Tf') cur = name === null ? null : font(name)
      else if (op === 'q') saved.push(cur)
      else if (op === 'Q') cur = saved.pop() ?? null
      else if ((op === 'Tj' || op === 'TJ' || op === "'" || op === '"') && shown !== null)
        out.push(shown)
      ;[shown, name] = [null, null]
    }
  }
  return arr === null ? out : null
}

export type PdfGlyphLeaves =
  | { readonly kind: 'leaves'; readonly leaves: readonly (readonly [string, string])[] }
  | { readonly kind: 'truncated' }
const NO_GLYPHS: PdfGlyphLeaves = Object.freeze({ kind: 'leaves', leaves: [] })

/** Additive `/ToUnicode` glyph-text leaves of a PDF whose top-level token pass framed `streams` (`b[0, end)`). */
export function pdfGlyphLeaves(
  b: Uint8Array,
  end: number,
  streams: readonly PdfStreamRecord[],
  maxDepth: number,
): PdfGlyphLeaves {
  let objects: ReadonlyMap<number, PdfObj>
  try {
    objects = withObjectStreams(pdfObjects(b, end, streams, maxDepth), maxDepth)
  } catch (e) {
    if (e instanceof GlyphAbort)
      return e.verdict === 'truncated' ? { kind: 'truncated' } : NO_GLYPHS
    throw e
  }
  const names = new Map<string, Set<number>>(),
    contents = new Set<number>(),
    cmaps = new Map<number, CMap | null>()
  const deref = (v: PdfVal | undefined): PdfVal | undefined =>
    v?.k === 'ref' ? objects.get(v.n)?.value : v
  const walk: PdfVal[] = []
  for (const [n, o] of objects) {
    if (o.value === undefined) continue
    walk.push(o.value)
    if (o.value.k !== 'dict') continue
    const sub = o.value.m.get('Subtype'),
      tu = o.value.m.get('ToUnicode')
    if (o.stream !== null && sub?.k === 'name' && sub.v === 'Form') contents.add(n)
    if (tu?.k === 'ref') {
      const data = objects.get(tu.n)?.stream?.data
      cmaps.set(n, data ? parseCMap(data) : null)
    }
  }
  // R3-05: element-wise pushes (a spread of a huge array / dict overflows the call stack and throws out of the kernel).
  for (let v = walk.pop(); v !== undefined; v = walk.pop()) {
    if (v.k === 'arr') for (const x of v.a) walk.push(x)
    if (v.k !== 'dict') continue
    for (const x of v.m.values()) walk.push(x)
    const res = deref(v.m.get('Font')),
      c = v.m.get('Contents')
    // R3-05: a `/Font` that is no resource dict (an ExtGState `[font size]` set by `gs`) switches fonts without `Tf`.
    if (v.m.has('Font') && res !== undefined && res.k !== 'dict') return NO_GLYPHS
    if (res?.k === 'dict')
      for (const [name, f] of res.m) {
        const set = names.get(name) ?? new Set<number>()
        names.set(name, set.add(f.k === 'ref' ? f.n : -1))
      }
    for (const r of c?.k === 'arr' ? c.a : c === undefined ? [] : [c])
      if (r.k === 'ref') contents.add(r.n)
  }
  const font = (name: string): CMap | null => {
    const set = names.get(name)
    return set?.size === 1 ? (cmaps.get([...set][0]!) ?? null) : null
  }
  const leaves: (readonly [string, string])[] = []
  for (const n of contents) {
    const rec = objects.get(n)?.stream
    if (!rec?.data) continue
    const texts = glyphTexts(rec.data, font) ?? []
    texts.forEach((t, j) => leaves.push([`${rec.key}/~glyph[${j}]`, t]))
  }
  return { kind: 'leaves', leaves }
}
