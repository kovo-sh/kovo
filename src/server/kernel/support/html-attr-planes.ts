/**
 * C106 W0: the HTML start-tag attribute plane of one response body (pure k2 support leaf under `object-address-planes.ts`).
 *
 * A projection of the canonical WHATWG tokenizer (`core/http/html-dom-codec.ts`), never a DOM: it reads each live start
 * tag's `name=value` attributes (double-quoted, single-quoted or unquoted) in document order, skipping comments, end
 * tags, declarations, raw-text bodies and inert `<template>` content. Nothing
 * reads a tag or attribute spelling to decide what a value means. Every shape two HTML readers could disagree on is
 * `undecidable` for the whole body, never a partial plane: an unterminated tag, quote, comment or raw-text element, a name
 * opening with `=`, a missing value after `=`, a quoted value not followed by whitespace / `/` / `>`, or an unquoted value
 * carrying a quote, `<`, `=` or backtick. Character references are NOT decoded: a value is returned exactly as the wire
 * spelled it, so a reader comparing decoded values must treat a value carrying `&` as non-exact.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

export interface HtmlAttr {
  /** Lower-cased tag name of the start tag carrying the attribute. */
  readonly tag: string
  /** Lower-cased attribute name. */
  readonly name: string
  /** The raw attribute value as the wire spelled it (quotes stripped, character references kept). */
  readonly value: string
}

export type HtmlAttrPlane =
  | { readonly kind: 'decoded'; readonly attrs: readonly HtmlAttr[] }
  | { readonly kind: 'undecidable' }

import { htmlDomTokens, type HtmlAttribute } from '../../core/http/html-dom-codec.ts'

const UNDECIDABLE: HtmlAttrPlane = Object.freeze({ kind: 'undecidable' })

const isWs = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f'
/** An unquoted value may not carry these (HTML tokenizer parse errors two readers resolve differently). */
const badUnquoted = (v: string): boolean =>
  v.includes('"') || v.includes("'") || v.includes('<') || v.includes('=') || v.includes('`')

/** A canonical-tokenizer `comment` span that EOF cut before its closing delimiter. */
function commentRanToEof(span: string): boolean {
  if (!span.startsWith('<!--')) return !span.endsWith('>')
  return !(span.endsWith('-->') || span.endsWith('--!>') || span === '<!-->' || span === '<!--->')
}

type AttrReading =
  | { readonly kind: 'value'; readonly value: string }
  | { readonly kind: 'valueless' }
  | { readonly kind: 'undecidable' }

/**
 * One canonical-tokenizer attribute read as the wire spelled it: `valueless` without `=` (never on the plane), else
 * `undecidable` when two HTML readers could disagree: a name opening with `=`, an `=` with no value, a quoted value not
 * followed by whitespace / `/` / `>`, or an unquoted value carrying a quote, `<`, `=` or backtick.
 */
function readAttribute(text: string, { name, value, at }: HtmlAttribute): AttrReading {
  if (name.startsWith('=')) return { kind: 'undecidable' }
  const opener = text[at - 1]
  if ((opener === '"' || opener === "'") && text[at + value.length] === opener) {
    const after = text[at + value.length + 1]
    return isWs(after) || after === '/' || after === '>'
      ? { kind: 'value', value }
      : { kind: 'undecidable' }
  }
  let k = at - 1
  while (k >= 0 && isWs(text[k])) k--
  if (text[k] !== '=') return { kind: 'valueless' }
  return value === '' || badUnquoted(value) ? { kind: 'undecidable' } : { kind: 'value', value }
}

/**
 * Every live start-tag attribute of `text` in document order, or `undecidable` (see the module header). Tags come from
 * the canonical WHATWG tokenizer (`html-dom-codec.ts`): a quoted `>` stays in its value, RCDATA / RAWTEXT / script bodies
 * never yield tags, inert `<template>` content never answers, and a repeated attribute keeps its first value.
 */
export function decodeHtmlAttrPlane(text: string): HtmlAttrPlane {
  const { tokens, truncated } = htmlDomTokens(text)
  if (truncated) return UNDECIDABLE
  const attrs: HtmlAttr[] = []
  for (const token of tokens) {
    if (token.kind === 'comment' && commentRanToEof(text.slice(token.start, token.end)))
      return UNDECIDABLE
    if (token.kind === 'rawText' && !token.terminated) return UNDECIDABLE
    if ((token.kind !== 'startTag' && token.kind !== 'rawText') || token.inTemplate) continue
    for (const attribute of token.attributes) {
      const reading = readAttribute(text, attribute)
      if (reading.kind === 'undecidable') return UNDECIDABLE
      if (reading.kind === 'value')
        attrs.push({ tag: token.name, name: attribute.name, value: reading.value })
    }
  }
  return { kind: 'decoded', attrs }
}
