/**
 * C62-W0 unified response-leaf projection (`layer: kernel`; pure, sync, zero-regex, zero-wordlist, fail-closed).
 *
 * JSON projects to path-keyed scalar leaves (`.key` entries, `#i` items); markup / text projects through the canonical
 * WHATWG tokenizer (`core/http/html-dom-codec.ts`) to path-keyed text nodes and attribute values (form-control values
 * included; character references decoded by `core/http/html-char-refs.ts`; no tag name is interpreted).
 * Walks past a registered physical ceiling are `truncated` (never partial); an absent / empty body is `undecodable`.
 *
 * PGT-E0B binary exports: archive (ZIP: XLSX / DOCX / ODS / CSV bundles; gzip; ustar / pax tar) and PDF bodies, read from
 * host binary custody (or a text body that round-trips to bytes losslessly), project to text leaves under the archive
 * member paths of `wire-archive-leaves.ts` (`!zip:"<entry>"`, `!gzip`, `!tar:"<entry>"`) / `!pdf`. Archive members
 * decode through the shared `core/http` codecs under one 32 MiB decoded budget; an archive nested past the depth ceiling
 * is `undecodable`, an archive with any binary (non-UTF-8) member projects as `truncated` (its opaque bytes may hide a
 * token, so no absence check ever reads it as clean), and credit from export bytes alone
 * ({@link binaryExportCarries}) needs every member read as text. PDFs need a trailing `%%EOF` and yield literal / hex strings at top level and inside raw or Flate (Adler-32
 * checked) streams, plus `/ToUnicode` glyph-ID text of uniquely resolved fonts (`pdf-tounicode.ts`; PGT2-K3). A
 * truncated custody prefix, a missing EOCD / `%%EOF`, or a decode past the registered ceiling is
 * `truncated`; any structural doubt is `undecodable`: never a partial or guessed leaf. A decoded export is additive:
 * its leaves join (never replace) the body's markup leaves, so no token the text projection showed is ever dropped.
 */
import { KERNEL_JSON_WALK_MAX_DEPTH, KERNEL_JSON_WALK_MAX_NODES } from './bounded-json-walk.ts'
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { htmlDomTokens, type HtmlAttribute } from '../../core/http/html-dom-codec.ts'
import { zlibInflate } from '../../core/http/inflate.ts'
import { strictUtf8 } from '../../core/http/zip-directory.ts'
import {
  archiveFormat,
  archiveMembers,
  KERNEL_ARCHIVE_MAX_DECODED_BYTES,
  type ArchiveFormat,
} from '../wire-archive-leaves.ts'
import { assertNever, wireNumeral } from '../wire-body-dispatch.ts'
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
  typeof v === 'string'
    ? v.trim().toLowerCase()
    : typeof v === 'number' && Number.isFinite(v)
      ? wireNumeral(v).toLowerCase()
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

/** Markup scanner events: raw text between tags, and each tag with its (raw, undecoded) attributes. */
export interface MarkupSink {
  text(raw: string): void
  tag(
    name: string,
    closing: boolean,
    attributes: readonly HtmlAttribute[],
    selfClosing: boolean,
  ): void
  /** Comment bodies and raw-text element content: never markup, but still response content. */
  opaque(raw: string): void
}
/** HTML void elements: never pushed on the path stack (syntax, not semantics). */
const VOID_TAGS: ReadonlySet<string> = new Set(
  'area base br col embed hr img input link meta param source track wbr'.split(' '),
)
const isSpace = (c: number): boolean => c <= 32 || c === 160

/** The body of a canonical-tokenizer `comment` span: inside `<!--` / `-->` (or `--!>`), else past `<` up to `>`. */
function commentBody(span: string): string {
  if (!span.startsWith('<!--')) return span.slice(1, span.endsWith('>') ? -1 : span.length)
  const close = span.endsWith('--!>') ? 4 : span.endsWith('-->') ? 3 : 0
  return span.slice(4, Math.max(4, span.length - close))
}

/**
 * The markup scanner: a projection of the canonical WHATWG tokenizer (`core/http/html-dom-codec.ts`), so a quoted `>`
 * stays inside its attribute value. RCDATA bodies (`<title>`, `<textarea>`) are text; comments, doctypes and RAWTEXT /
 * script-data bodies go to `opaque`; a tail the tokenizer discards (EOF inside a tag) is `opaque` too, so no byte of the
 * response is ever dropped. Returns `false` (and stops) once more than {@link KERNEL_MARKUP_WALK_MAX_NODES} tags were seen.
 */
export function scanMarkup(body: string, sink: MarkupSink): boolean {
  const { tokens, truncated } = htmlDomTokens(body)
  let nodes = 0
  const counted = (n: number): boolean => (nodes += n) <= KERNEL_MARKUP_WALK_MAX_NODES
  for (const token of tokens) {
    switch (token.kind) {
      case 'text':
        sink.text(token.raw)
        break
      case 'comment':
        sink.opaque(commentBody(body.slice(token.start, token.end)))
        break
      case 'endTag':
        if (!counted(1)) return false
        sink.tag(token.name, true, [], false)
        break
      case 'startTag':
        if (!counted(1)) return false
        sink.tag(token.name, false, token.attributes, token.selfClosing)
        break
      case 'rawText':
        if (!counted(token.terminated ? 2 : 1)) return false
        sink.tag(token.name, false, token.attributes, false)
        if (token.name === 'title' || token.name === 'textarea') sink.text(token.text)
        else sink.opaque(token.text)
        if (token.terminated) sink.tag(token.name, true, [], false)
        break
      default: {
        const unhandled: never = token
        throw new TypeError(`unhandled HTML DOM token ${JSON.stringify(unhandled)}`)
      }
    }
  }
  if (truncated) sink.opaque(body.slice(tokens.at(-1)?.end ?? 0))
  return true
}

/** Character-reference decoding (canonical WHATWG decoder, browser-exact one pass) and whitespace collapse. */
const markupText = (raw: string): string => collapseText(decodeHtmlCharRefs(raw, 'attribute'))
/** Whitespace collapse (case preserved). */
function collapseText(raw: string): string {
  let out = '',
    pendingSpace = false
  for (const ch of raw) {
    if (isSpace(ch.charCodeAt(0))) pendingSpace = out.length > 0
    else {
      out += pendingSpace ? ` ${ch}` : ch
      pendingSpace = false
    }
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
    tag: (name, closing, attributes, selfClosing) => {
      if (over) return
      if (closing) {
        let d = stack.length - 1
        while (d > 0 && stack[d]!.name !== name) d--
        if (d > 0) stack.length = d
        return
      }
      const parent = top(),
        path = `${parent.path}/${name}[${parent.children++}]`
      for (const { name: a, value } of attributes) put(() => `${path}@${a}`, value)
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
  // A cut custody prefix (export or not) never projects: a token past the cut is unseen, so absence fails closed.
  if (r.binary !== undefined && r.binary.truncated !== false) return { kind: 'truncated' }
  const binary = binaryExportLeaves(r, mode)
  if (binary !== null && binary.kind !== 'markup') return binary
  // An archive member read as no text (binary bytes) may hide any token: the projection is incomplete, never absent.
  if (binary !== null && binary.binaryMembers > 0) return { kind: 'truncated' }
  const body = typeof r.body === 'string' ? r.body : ''
  if (!body.trim())
    return binary === null ? { kind: 'undecodable' } : { kind: 'markup', leaves: binary.leaves }
  const leaves = markupLeaves(body, mode)
  if (!leaves) return { kind: 'truncated' }
  // R3-05: export leaves only ADD to the body's markup leaves (disjoint `!` keys); seen-side vetoes keep every token.
  const all = binary === null ? leaves : new Map([...binary.leaves, ...leaves])
  return all.size > 0 ? { kind: 'markup', leaves: all } : { kind: 'undecodable' }
}

// ---- PGT-E0B binary export projection: archive members and PDF strings (pure, sync, fail-closed) ----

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

/** PDF `FlateDecode` stream: zlib-framed, under the remaining decoded budget; only whitespace may trail. */
function pdfFlate(src: Uint8Array, start: number, end: number, limit: number): Uint8Array {
  const z = zlibInflate(src, start, end, limit)
  if (!z.ok) return reject(z.reason === 'malformed' ? 'undecodable' : 'truncated')
  for (let k = z.next; k < end; k++) if (!isPdfSpace(src[k]!)) reject('undecodable')
  return z.out
}
/**
 * Markup leaves of every text member, keyed `<member path><leaf path>`, plus the count of binary members (no leaves);
 * an archive nested past the depth ceiling may hide text members, so it is undecodable.
 */
function archiveLeaves(b: Uint8Array, format: ArchiveFormat, mode: LeafMode): ExportLeaves {
  const members = archiveMembers(b, format)
  if (members.kind !== 'members') return reject(members.kind)
  if (members.opaqueMembers.some(m => m.reason === 'nested_depth')) reject('undecodable')
  const out = new Map<string, string>()
  for (const m of members.texts) {
    const leaves = markupLeaves(m.text, mode)
    if (leaves === null) reject('truncated')
    for (const [path, v] of leaves) {
      if (out.size >= KERNEL_MARKUP_WALK_MAX_NODES) reject('truncated')
      out.set(`${m.path}${path}`, v)
    }
  }
  return { leaves: out, binaryMembers: members.opaqueMembers.length }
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
/** `direct` `/Length N`; `to_endstream` for an indirect (`N G R`) or absent length. */
type PdfStreamLength =
  | { readonly kind: 'direct'; readonly bytes: number }
  | { readonly kind: 'to_endstream' }
function pdfDictLength(b: Uint8Array, dict: PdfDict): PdfStreamLength {
  const k = pdfDictKey(b, dict, PDF_LENGTH)
  if (k < 0) return { kind: 'to_endstream' }
  const n = pdfInt(b, k, dict[1]) ?? reject('undecodable')
  const gen = pdfInt(b, n.next, dict[1])
  return gen !== null && b[skipPdfSpace(b, gen.next, dict[1])] === 82
    ? { kind: 'to_endstream' }
    : { kind: 'direct', bytes: n.value }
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
      const v = collapseText(text)
      if (!v) return
      if (out.size >= KERNEL_MARKUP_WALK_MAX_NODES) reject('truncated')
      out.set(key, mode === 'folded' ? v.toLowerCase() : v)
    },
    stream: (src, dict, at, last, key) => {
      const begin = at + PDF_STREAM.length + (src[at + PDF_STREAM.length] === 13 ? 2 : 1)
      const length = pdfDictLength(src, dict)
      let dataEnd: number, next: number
      if (length.kind === 'direct') {
        dataEnd = begin + length.bytes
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
            ? pdfFlate(src, begin, dataEnd, KERNEL_ARCHIVE_MAX_DECODED_BYTES - decoded)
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

type ExportFormat = ArchiveFormat | 'pdf'
/** Host custody of an export: its `whole` bytes, a `cut` prefix (never decoded) or bytes that are no canonical base64. */
type ExportBytes =
  | { readonly kind: 'whole'; readonly format: ExportFormat; readonly bytes: Uint8Array }
  | { readonly kind: 'cut' }
  | { readonly kind: 'undecodable' }
const exportFormat = (b: Uint8Array): ExportFormat | null =>
  bytesAt(b, 0, PDF_MAGIC) ? 'pdf' : archiveFormat(b)
/** Archive / PDF bytes from host custody, else from a text body that round-trips losslessly; `null` = not an export. */
function exportBytes(r: ResponseCarrier): ExportBytes | null {
  if (r.binary !== undefined) {
    const b64 = r.binary.bodyBase64
    const bytes = Buffer.from(b64, 'base64')
    if (bytes.toString('base64') !== b64) return { kind: 'undecodable' }
    const format = exportFormat(bytes)
    if (format === null) return null
    return r.binary.truncated === false ? { kind: 'whole', format, bytes } : { kind: 'cut' }
  }
  const body = typeof r.body === 'string' ? r.body : ''
  // Cheap pre-filter (same verdict): a ZIP / PDF opens with its magic; a gzip stream is never well-formed UTF-8 text.
  if (!body.startsWith('PK\u0003\u0004') && !body.startsWith('%PDF-') && !body.includes('ustar'))
    return null
  if (!body.isWellFormed() || body.includes('\uFFFD')) return null
  const bytes = Buffer.from(body, 'utf8'),
    format = exportFormat(bytes)
  return format === null ? null : { kind: 'whole', format, bytes }
}
/** Decoded export leaves; `binaryMembers`: archive members read as no text (always `0` for a PDF). */
interface ExportLeaves {
  readonly leaves: ReadonlyMap<string, string>
  readonly binaryMembers: number
}
type ExportProjection =
  | ({ readonly kind: 'markup' } & ExportLeaves)
  | { readonly kind: 'undecodable' }
  | { readonly kind: 'truncated' }
/** The binary-export projection of one response; `null` when it is no archive / PDF export (the text path applies). */
function binaryExportLeaves(r: ResponseCarrier, mode: LeafMode): ExportProjection | null {
  const src = exportBytes(r)
  if (src === null) return null
  switch (src.kind) {
    case 'undecodable':
      return src
    case 'cut':
      return { kind: 'truncated' }
    case 'whole':
      return wholeExport(src, mode)
    default:
      return assertNever(src)
  }
}
function wholeExport(
  src: Extract<ExportBytes, { kind: 'whole' }>,
  mode: LeafMode,
): ExportProjection {
  try {
    const x =
      src.format === 'pdf'
        ? { leaves: pdfLeaves(src.bytes, mode), binaryMembers: 0 }
        : archiveLeaves(src.bytes, src.format, mode)
    return x.leaves.size > 0 ? { kind: 'markup', ...x } : { kind: 'undecodable' }
  } catch (e) {
    if (e instanceof BinaryReject) return { kind: e.verdict }
    throw e
  }
}
/** Case-folded `token` bounded by non-letter / non-digit characters (a short tenant never matches inside an id or hex). */
export function namesToken(text: string, token: string): boolean {
  const low = text.toLowerCase(),
    word = (c: string | undefined): boolean => c !== undefined && /[\p{L}\p{N}]/u.test(c)
  for (let at = low.indexOf(token); at >= 0; at = low.indexOf(token, at + 1))
    if (!word(low[at - 1]) && !word(low[at + token.length])) return true
  return false
}
/**
 * An XML namespace declaration leaf (`@xmlns` / `@xmlns:<prefix>`, W3C Namespaces in XML 1.0 §3): its value is a
 * namespace NAME (a schema identifier such as `http://schemas.openxmlformats.org/...`), never document data.
 */
function isNamespaceDecl(key: string): boolean {
  const at = key.lastIndexOf('@')
  if (at < 0 || at < key.lastIndexOf('/')) return false
  const attr = key.slice(at + 1)
  return attr === 'xmlns' || attr.startsWith('xmlns:')
}
/** The text leaves of a WHOLE decoded export: `unobserved` when cut / undecodable / carrying a binary member. */
function wholeExportLeaves(
  binary: NonNullable<ResponseCarrier['binary']>,
): ReadonlyMap<string, string> | 'unobserved' | null {
  const leaves = binaryExportLeaves({ body: undefined, json: undefined, binary }, 'exact')
  if (leaves === null) return null
  return leaves.kind === 'markup' && leaves.binaryMembers === 0 ? leaves.leaves : 'unobserved'
}
/**
 * Diagnostic polarity of host binary custody (never a credit, never a veto): `absent` only when the custody bytes are a
 * whole, fully decoded archive / PDF export (no cut, no undecodable structure, no binary member) and no text leaf
 * carries `needle`; `null` when there is no binary custody or it is no export.
 */
export function binaryExportPresence(
  binary: ResponseCarrier['binary'],
  needle: string,
): 'present' | 'absent' | 'unobserved' | null {
  if (binary === undefined || needle === '') return null
  const leaves = wholeExportLeaves(binary)
  if (leaves === null || leaves === 'unobserved') return leaves
  return [...leaves.values()].some(v => v.includes(needle)) ? 'present' : 'absent'
}
/**
 * Credit polarity of host binary custody: an untruncated, fully decoded archive / PDF export carries `needle` in one
 * decoded text leaf. A truncated, undecodable or non-export body never credits (its veto readers stay on the raw text
 * view), nor does an archive with a binary member: the requester-tenant veto below cannot read inside it.
 * R3-05 review: an export has no record structure for the C-7 attacker-tenant-marked carrier veto, so a decoded leaf
 * naming `requesterTenant` as a delimited token (case-insensitive, {@link namesToken}) may mark the canary's record as
 * the requester's own: no credit. Only XML namespace declarations are exempt (schema identifiers, never data): a short
 * tenant (`org`, `t1`, `doc`) no longer vetoes on `schemas.openxmlformats.org` / `Sheet1` / `docProps`, while a cell,
 * text node or ordinary attribute naming it still does.
 */
export function binaryExportCarries(
  binary: ResponseCarrier['binary'],
  needle: string,
  requesterTenant: string | null,
): boolean {
  if (binary === undefined || needle === '') return false
  const leaves = wholeExportLeaves(binary)
  if (leaves === null || leaves === 'unobserved') return false
  const t = (requesterTenant ?? '').trim().toLowerCase(),
    entries = [...leaves]
  return (
    entries.some(([, v]) => v.includes(needle)) &&
    !(t && entries.some(([k, v]) => !isNamespaceDecl(k) && namesToken(v, t)))
  )
}
