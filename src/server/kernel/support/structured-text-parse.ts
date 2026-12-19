/**
 * Pure structured-text export parsing for the R3-05 confirmation kernel (C70 M6 split of `text-export-evidence.ts`).
 *
 * A body parses as XML leaf records, RFC-4180 tabular records (quoted fields, quoted newlines; the shared core
 * `parseRfc4180`), or strict key/value lines; only a UTF-8 BOM is stripped and field names/values stay byte-exact.
 * Admission is a POSITIVE media-type allowlist (exact `content-type` match via the shared `hasMediaType` header read):
 * any other media type — HTML, script, JSON, SVG, structured `+xml` suffixes (`application/xhtml+xml`,
 * `image/svg+xml`), binary — and an absent `content-type` never parse as a structured-text export (fail closed).
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { parseRfc4180 } from '../../core/http/csv-wire-codec.ts'
import { type HeaderBag, hasMediaType } from '../../core/http/header-read.ts'

/** Exact structured-text export media types (`content-type` parameters and case ignored). */
// @syntactic-regex: RFC 6838 registered media-type tokens (wire grammar, no vocabulary)
const STRUCTURED_TEXT_MEDIA_TYPES: readonly string[] = Object.freeze([
  'text/csv',
  'text/tab-separated-values',
  'text/plain',
  'application/xml',
  'text/xml',
])

const HTML_DOC_RE =
  /<(?:!doctype|html|head|body|div|span|p|a|h[1-6]|ul|ol|li|table|thead|tbody|tfoot|tr|td|th|form|input|button|script|style|iframe|svg|nav|meta|link|br|hr|img)[\s/>]/i
const KV_LINE_RE = /^([A-Za-z_][A-Za-z0-9_.-]{0,63})\s*[:=]\s*(.+)$/
const XML_FIELD_RE = /<([A-Za-z_][\w.-]{0,63})(?:\s[^>]{0,256})?>([^<]{1,256})<\/\1>/g
const TABULAR_DELIMS = [',', '\t', ';', '|'] as const

type StructuredTextFormat = 'xml' | 'tabular' | 'kv'

export type TextRecord = readonly (readonly [key: string, value: string])[]

/** Parsed structured-text export: format, canonical schema (header tuple / sorted key multiset), and records. */
export interface StructuredTextExport {
  readonly format: StructuredTextFormat
  readonly schema: string
  readonly records: readonly TextRecord[]
}

/** Positive allowlist: the response declares exactly one structured-text export media type. */
export function isStructuredTextMediaType(responseHeaders: HeaderBag): boolean {
  return STRUCTURED_TEXT_MEDIA_TYPES.some(t => hasMediaType(responseHeaders, t))
}

const keyMultiset = (pairs: TextRecord): string => JSON.stringify(pairs.map(([k]) => k).sort())

/**
 * Parse a structured-text body into schema-bound records. Only a leading UTF-8 BOM is stripped; field names and
 * values stay byte-exact, so header tuples / key sets compare by exact equality. XML leaf elements form one record
 * keyed by tag; an RFC-4180 tabular body (header row containing the delimiter, every record of header arity) forms
 * one record per data row; otherwise EVERY non-blank line must be a `key: value` / `key=value` pair.
 */
export function parseStructuredTextExport(body: string | undefined): StructuredTextExport | null {
  if (typeof body !== 'string') return null
  const text = body.startsWith('\uFEFF') ? body.slice(1) : body
  const trimmed = text.trim()
  if (!trimmed || /^[\[{]/.test(trimmed) || HTML_DOC_RE.test(text)) return null
  const xml: [string, string][] = [...text.matchAll(XML_FIELD_RE)].map(m => [m[1]!, m[2]!])
  if (xml.length > 0) return { format: 'xml', schema: keyMultiset(xml), records: [xml] }
  for (const delim of TABULAR_DELIMS) {
    const rows = parseRfc4180(text, delim)
    const header = rows?.[0]
    if (!rows || !header || header.length < 2 || rows.some(r => r.length !== header.length))
      continue
    const records = rows.slice(1).map(r => r.map((v, i): [string, string] => [header[i]!, v]))
    return { format: 'tabular', schema: JSON.stringify(header), records }
  }
  const kv: [string, string][] = []
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue
    const m = KV_LINE_RE.exec(line)
    if (!m) return null
    kv.push([m[1]!, m[2]!])
  }
  return kv.length > 0 ? { format: 'kv', schema: keyMultiset(kv), records: [kv] } : null
}
