/**
 * Pure HTML table record codec (`layer: core`, zero transport, zero verify imports): the header-keyed records a server-
 * rendered page states in its `<table>` cells, the same shape a JSON object / array-of-objects read has. Kernel-reachable.
 *
 * Two record shapes, nothing else:
 *   - key/value table: every row is exactly one `<th>` then one `<td>` -> ONE record `{ <th text>: <td text> }`;
 *   - header-row table: the first row is all `<th>` (>= 2), every later row all `<td>` of the same arity -> one record
 *     per data row keyed by the header texts.
 * Cell text is the cell's character data with character references decoded ({@link decodeHtmlWireCharRefs}) and only
 * the surrounding ASCII layout whitespace trimmed; values are never invented or normalized beyond that.
 *
 * Fail-closed (`null` for the whole document): any table that is not one of the two shapes (a layout table, a caption,
 * a nested table, an element or a raw-text element inside a table, foster-parented text, a duplicate / empty key), any
 * truncated markup (an unterminated tag, comment, raw-text element or table), or a document without a record table.
 * Comments, doctypes and processing instructions emit nothing; raw-text elements (`script`, `style`, `textarea`, `title`,
 * `template`, ...) outside tables are skipped whole, so markup inside them is never a table.
 */
import { htmlDomTokens } from './html-dom-codec.ts'
import { decodeHtmlWireCharRefs } from './html-wire-codec.ts'

export type HtmlTableRecord = Readonly<Record<string, string>>

interface Cell {
  readonly header: boolean
  text: string
}
interface TableScan {
  readonly rows: Cell[][]
  row: Cell[] | null
  cell: Cell | null
  valid: boolean
}

const isHtmlSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f'
const trimLayout = (s: string): string => {
  let a = 0,
    b = s.length
  while (a < b && isHtmlSpace(s[a])) a++
  while (b > a && isHtmlSpace(s[b - 1])) b--
  return s.slice(a, b)
}

/** A canonical-tokenizer `comment` span that EOF cut before its closing delimiter (`-->` / `--!>`, or `>`). */
function commentRanToEof(span: string): boolean {
  if (!span.startsWith('<!--')) return !span.endsWith('>')
  return !(span.endsWith('-->') || span.endsWith('--!>') || span === '<!-->' || span === '<!--->')
}

/** The records of one fully scanned table, or null when it is not a key/value or header-row record table. */
function tableRecords(t: TableScan): HtmlTableRecord[] | null {
  const rows = t.rows.filter(r => r.length > 0)
  if (!t.valid || rows.length === 0) return null
  const text = (c: Cell): string => trimLayout(decodeHtmlWireCharRefs(c.text))
  const keyed = (keys: readonly string[], vals: readonly Cell[]): HtmlTableRecord | null =>
    keys.some(k => k === '') || new Set(keys).size !== keys.length
      ? null
      : Object.fromEntries(keys.map((k, i) => [k, text(vals[i]!)]))
  if (rows.every(r => r.length === 2 && r[0]!.header && !r[1]!.header)) {
    const rec = keyed(
      rows.map(r => text(r[0]!)),
      rows.map(r => r[1]!),
    )
    return rec && [rec]
  }
  const [head, ...data] = rows
  if (
    head!.length < 2 ||
    !head!.every(c => c.header) ||
    data.length === 0 ||
    data.some(r => r.length !== head!.length || r.some(c => c.header))
  )
    return null
  const keys = head!.map(text),
    out = data.map(r => keyed(keys, r))
  return out.every(r => r !== null) ? (out as HtmlTableRecord[]) : null
}

/** Every record the document's tables state (see the module doc), or null on any doubt. */
export function htmlTableRecords(html: string): HtmlTableRecord[] | null {
  const { tokens, truncated } = htmlDomTokens(html)
  if (truncated) return null
  const out: HtmlTableRecord[] = []
  let depth = 0,
    t: TableScan | null = null
  const closeCell = (s: TableScan): void => {
    if (s.cell) s.row?.push(s.cell)
    s.cell = null
  }
  const closeRow = (s: TableScan): void => {
    closeCell(s)
    if (s.row) s.rows.push(s.row)
    s.row = null
  }
  for (const token of tokens) {
    if (token.kind === 'comment') {
      if (commentRanToEof(html.slice(token.start, token.end))) return null
      // A doctype / bogus comment / processing instruction inside a table is not a record shape.
      if (t && !html.startsWith('<!--', token.start)) t.valid = false
      continue
    }
    // Inert `<template>` content is never a table (and never a record cell).
    if (token.inTemplate) {
      if (t) t.valid = false
      continue
    }
    if (token.kind === 'text') {
      if (t && depth === 1) {
        if (t.cell) t.cell.text += token.raw
        else if (trimLayout(token.raw) !== '') t.valid = false
      }
      continue
    }
    // RCDATA / RAWTEXT / script-data bodies and `<template>` are never markup; `<plaintext>` never ends.
    if (token.kind === 'rawText') {
      if (!token.terminated) return null
      if (t) t.valid = false
      continue
    }
    const { name } = token,
      closing = token.kind === 'endTag'
    if (!closing && name === 'plaintext') return null
    if (name === 'template') {
      if (t) t.valid = false
      continue
    }
    if (name === 'table') {
      if (!closing) {
        depth += 1
        if (depth === 1) t = { rows: [], row: null, cell: null, valid: true }
        else if (t) t.valid = false
      } else if (depth > 0) {
        depth -= 1
        if (depth === 0 && t) {
          closeRow(t)
          const recs = tableRecords(t)
          if (!recs) return null
          out.push(...recs)
          t = null
        }
      }
      continue
    }
    if (!t || depth !== 1) continue
    if (name === 'tr' || name === 'tbody' || name === 'thead' || name === 'tfoot') {
      closeRow(t)
      if (name === 'tr' && !closing) t.row = []
    } else if (name === 'th' || name === 'td') {
      closeCell(t)
      if (!closing) {
        if (t.row) t.cell = { header: name === 'th', text: '' }
        else t.valid = false
      }
    } else t.valid = false
  }
  return depth === 0 && out.length > 0 ? out : null
}
