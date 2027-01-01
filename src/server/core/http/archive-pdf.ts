/**
 * PDF stream reader for binary custody secret scans (`layer: core`; pure, sync, zero I/O, fail-closed). Every `stream`
 * of the file is classed by the `/Filter` of its own dictionary (ISO 32000-1 7.4):
 *  - `FlateDecode` is inflated whole (Adler-32 checked);
 *  - no filter is the stream's own plain bytes;
 *  - an image codec is pixel data, left as it is, like a bare JPEG body;
 *  - anything else (LZW, ASCII85, a filter held in another object, an encrypted file) cannot be read: `ok: false`.
 * It finds hidden bytes only. The text a PDF shows is the kernel's `responseLeaves`.
 */
import { zlibInflate } from './inflate.ts'

export type PdfStreams =
  | {
      readonly ok: true
      /** Inflated streams: bytes the file itself does not show. */
      readonly inflated: readonly Uint8Array[]
      /** Unfiltered streams: subarrays of the file, which may themselves be containers. */
      readonly plain: readonly Uint8Array[]
    }
  | { readonly ok: false }

/** Readers accept the header anywhere in the first 1024 bytes (ISO 32000-1 Annex H). */
const PDF_HEADER_WINDOW_BYTES = 1024
/** The stream filters of ISO 32000-1 Table 6, by what this reader can say about their bytes. */
function filterKind(name: string): 'flate' | 'image' | 'unreadable' {
  switch (name) {
    case 'FlateDecode':
    case 'Fl':
      return 'flate'
    case 'DCTDecode':
    case 'DCT':
    case 'JPXDecode':
    case 'JBIG2Decode':
    case 'CCITTFaxDecode':
    case 'CCF':
      return 'image'
    default:
      return 'unreadable'
  }
}
const LF = 0x0a
const CR = 0x0d
const SPACES = '\0\t\n\f\r '
const DELIMITERS = '()<>[]{}/%'
const isRegular = (c: string | undefined): boolean =>
  c !== undefined && !SPACES.includes(c) && !DELIMITERS.includes(c)

export const isPdf = (b: Buffer): boolean =>
  b.subarray(0, PDF_HEADER_WINDOW_BYTES).indexOf('%PDF-') !== -1

/** The name at `at` (its `/`), `#xx` escapes decoded. */
function nameAt(dict: string, at: number): { readonly name: string; readonly next: number } {
  let name = '',
    k = at + 1
  while (isRegular(dict[k])) {
    const code = dict[k] === '#' ? Number(`0x${dict.slice(k + 1, k + 3)}`) : Number.NaN
    name += Number.isNaN(code) ? dict[k] : String.fromCharCode(code)
    k += Number.isNaN(code) ? 1 : 3
  }
  return { name, next: k }
}
const skipSpace = (dict: string, at: number): number => {
  while (at < dict.length && SPACES.includes(dict[at]!)) at++
  return at
}
/** The filter names of one stream dictionary in decode order; `null` when they are not written there as names. */
function filtersOf(dict: string): readonly string[] | null {
  let value = -1
  for (let at = dict.indexOf('/'); at !== -1;) {
    const { name, next } = nameAt(dict, at)
    if (name === 'Filter') {
      if (value !== -1) return null
      value = next
    }
    at = dict.indexOf('/', next)
  }
  if (value === -1) return []
  let at = skipSpace(dict, value)
  if (dict[at] === '/') return [nameAt(dict, at).name]
  if (dict[at] !== '[') return null
  const names: string[] = []
  for (at = skipSpace(dict, at + 1); dict[at] === '/'; at = skipSpace(dict, at)) {
    const { name, next } = nameAt(dict, at)
    names.push(name)
    at = next
  }
  return dict[at] === ']' ? names : null
}

/** First byte after the `stream` keyword's end of line at `at`; `-1` when no stream opens there. */
function streamStart(b: Buffer, at: number): number {
  if (isRegular(String.fromCharCode(b[at - 1] ?? 0))) return -1
  const eol = at + 'stream'.length
  if (b[eol] === LF) return eol + 1
  if (b[eol] !== CR) return -1
  return b[eol + 1] === LF ? eol + 2 : eol + 1
}

/** The end-of-line before `endstream` is no stream data. */
function dataEnd(b: Buffer, start: number, end: number): number {
  const lf = end > start && b[end - 1] === LF ? end - 1 : end
  return lf > start && b[lf - 1] === CR ? lf - 1 : lf
}

/** Every stream of the PDF `b`, inflating at most `limit` bytes in total. */
export function pdfStreams(b: Buffer, limit: number): PdfStreams {
  // Encrypted strings and streams read as noise, so their bytes prove nothing.
  if (b.indexOf('/Encrypt') !== -1) return { ok: false }
  const inflated: Uint8Array[] = [],
    plain: Uint8Array[] = []
  let remaining = limit,
    from = 0
  for (let at = b.indexOf('stream'); at !== -1; at = b.indexOf('stream', from)) {
    const start = streamStart(b, at)
    if (start === -1) {
      from = at + 1
      continue
    }
    const head = b.toString('latin1', from, at)
    const filters = filtersOf(head.slice(head.lastIndexOf('obj') + 1))?.map(filterKind)
    if (filters === undefined || filters.includes('unreadable')) return { ok: false }
    const close = b.indexOf('endstream', start)
    const end = close === -1 ? b.length : close
    from = end
    if (filters.length === 0) plain.push(b.subarray(start, dataEnd(b, start, end)))
    else if (filters[0] === 'flate') {
      // Deflate data ends itself, so an `endstream` among its bytes never cuts it.
      const z = zlibInflate(b, start, b.length, remaining)
      if (!z.ok) return { ok: false }
      remaining -= z.out.length
      inflated.push(z.out)
      from = z.next
    }
  }
  return { ok: true, inflated, plain }
}
