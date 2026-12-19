/**
 * Pure delimited-text (RFC 4180) wire-body codec (zero transport, zero verify imports): the ONE fail-closed CSV / TSV
 * record parser (shared with the kernel's structured-text export parse) and a faithful projection of a `text/csv` /
 * `text/tab-separated-values` body into header-keyed row records, the same shape a JSON array-of-objects read has.
 *
 * Fail-closed: only the two registered media types decode, each with its own fixed delimiter (never sniffed); the
 * header row must name >= 2 distinct, non-empty columns, every data row must have the header's arity, and malformed
 * quoting yields `null`. Values are never invented or normalized: each record carries exactly its row's field bytes
 * (no trimming, no case-folding, no type coercion), so same-row membership is the only binding the projection states.
 */
import { headerCI, type HeaderBag } from './header-read.ts'

/**
 * RFC-4180 record parser (quoted fields may hold delimiters, `""` escapes, and CRLF/LF newlines). Field bytes are
 * preserved verbatim (no case-folding, no trimming); empty records (blank lines) carry no fields and are skipped.
 * Malformed quoting (a quote inside an unquoted field, or text after a closing quote) fails closed with `null`.
 */
export function parseRfc4180(text: string, delim: string): string[][] | null {
  const rows: string[][] = []
  let row: string[] = [],
    field = '',
    quoted = false
  const endField = (): void => {
    row.push(field)
    field = ''
    quoted = false
  }
  const endRecord = (): void => {
    const blank = row.length === 0 && field === '' && !quoted
    endField()
    if (!blank) rows.push(row)
    row = []
  }
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!
    if (ch === '"') {
      if (quoted || field !== '') return null
      quoted = true
      for (i += 1; ; i++) {
        if (i >= text.length) return null
        if (text[i] !== '"') field += text[i]!
        else if (text[i + 1] === '"') {
          field += '"'
          i += 1
        } else break
      }
      const next = text[i + 1]
      if (next !== undefined && next !== delim && next !== '\n' && next !== '\r') return null
    } else if (ch === delim) endField()
    else if (ch === '\r' || ch === '\n') {
      endRecord()
      if (ch === '\r' && text[i + 1] === '\n') i += 1
    } else if (quoted) return null
    else field += ch
  }
  if (field !== '' || quoted || row.length > 0) endRecord()
  return rows
}

/** Registered delimited-text media types and their fixed RFC-4180 delimiter. */
const DELIMITER_OF_MEDIA_TYPE: ReadonlyMap<string, string> = new Map([
  ['text/csv', ','],
  ['text/tab-separated-values', '\t'],
])

/** A strict RFC 4180 delimited table: its header row (kept even with zero data rows) and every data row, verbatim. */
export interface DelimitedTable {
  readonly header: readonly string[]
  readonly rows: readonly (readonly string[])[]
}

/**
 * Parse `text` as the delimited table its declared `contentType` names (`text/csv` / `text/tab-separated-values`, case
 * and parameters ignored; the delimiter is fixed by the media type, never sniffed). Only a leading UTF-8 BOM is
 * stripped. `null` for any other media type, malformed quoting, a header row with fewer than two columns or a duplicate /
 * empty column name (a lossy key projection), or a ragged row: the caller then reads the body as opaque text.
 */
export function parseDelimitedTable(contentType: string, text: string): DelimitedTable | null {
  const delim = DELIMITER_OF_MEDIA_TYPE.get(
    (contentType.split(';', 1)[0] ?? '').trim().toLowerCase(),
  )
  if (delim === undefined) return null
  const rows = parseRfc4180(text.startsWith('\uFEFF') ? text.slice(1) : text, delim)
  const header = rows?.[0]
  if (!rows || !header || header.length < 2 || header.some(h => h === '')) return null
  if (new Set(header).size !== header.length || rows.some(r => r.length !== header.length))
    return null
  return { header, rows: rows.slice(1) }
}

/**
 * Decode a response body as header-keyed row records when (and only when) its `content-type` is `text/csv` or
 * `text/tab-separated-values` ({@link parseDelimitedTable}); `null` for a non-string body or any table that does not
 * parse.
 */
export function decodeCsvWireBody(
  headers: HeaderBag,
  body: unknown,
): Record<string, string>[] | null {
  if (typeof body !== 'string') return null
  const table = parseDelimitedTable(headerCI(headers, 'content-type'), body)
  if (table === null) return null
  return table.rows.map(r => Object.fromEntries(table.header.map((h, i) => [h, r[i]!])))
}
