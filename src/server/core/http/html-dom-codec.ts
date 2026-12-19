/**
 * Canonical WHATWG HTML tokenizer (`layer: core`): the one pure tokenizer every HTML reader projects from. It emits every
 * data-state text run, start tag, raw-text element, end tag and comment of a document in order, each with its exact
 * source span `[start, end)`. Framework-agnostic and decoder-free: text and attribute values stay RAW (callers decode
 * character references in the direction they need).
 *
 * - Comments (`<!-- ... -->`), doctype / bogus comments and processing instructions emit one `comment` token.
 * - RCDATA / RAWTEXT / script-data elements ({@link TEXT_ELEMENTS}) emit ONE `rawText` token carrying the element's raw
 *   text body: markup inside it (a fake `<input>` in a `<textarea>`) is never a tag.
 * - Tokens inside a `<template>` are flagged `inTemplate` (inert content); `<plaintext>` turns the rest into text.
 * - Attribute values are quoted (a `>` inside quotes stays in the value) or unquoted; a repeated attribute keeps its first
 *   value (WHATWG drops the rest).
 * - EOF inside a tag (an unterminated quoted value) discards the incomplete token and ends tokenization: `truncated`.
 */

export interface HtmlAttribute {
  /** Lowercase attribute name. */
  readonly name: string
  /** Raw (character-reference-encoded) value; `''` for a valueless attribute. */
  readonly value: string
  /** Source offset of the raw value's first character (past the name and its trailing spaces when valueless). */
  readonly at: number
}

interface HtmlDomSpan {
  /** Source offset of the token's first character. */
  readonly start: number
  /** Source offset just past the token. */
  readonly end: number
  /** The token sits inside an (inert) `<template>` element's content. */
  readonly inTemplate: boolean
}

/** A run of data-state characters (raw, undecoded). */
export interface HtmlDomText extends HtmlDomSpan {
  readonly kind: 'text'
  readonly raw: string
}

/** An ordinary start tag (any element whose content is tokenized as markup). */
export interface HtmlDomStartTag extends HtmlDomSpan {
  readonly kind: 'startTag'
  /** Lowercase tag name. */
  readonly name: string
  readonly attributes: readonly HtmlAttribute[]
  /** The tag ends in `/>` (the WHATWG self-closing flag; a `/` inside an unquoted value never sets it). */
  readonly selfClosing: boolean
}

/** A raw-text / RCDATA / script-data element: start tag, raw (undecoded) text body and its end tag, as one token. */
export interface HtmlDomRawTextElement extends HtmlDomSpan {
  readonly kind: 'rawText'
  readonly name: string
  readonly attributes: readonly HtmlAttribute[]
  readonly text: string
}

export interface HtmlDomEndTag extends HtmlDomSpan {
  readonly kind: 'endTag'
  readonly name: string
}

/** A comment, doctype, bogus comment or processing instruction: never content. */
export interface HtmlDomComment extends HtmlDomSpan {
  readonly kind: 'comment'
}

export type HtmlDomToken =
  | HtmlDomText
  | HtmlDomStartTag
  | HtmlDomRawTextElement
  | HtmlDomEndTag
  | HtmlDomComment

export interface HtmlDomTokenization {
  readonly tokens: readonly HtmlDomToken[]
  /** EOF inside a tag discarded an incomplete token (the source past its `<` emitted nothing). */
  readonly truncated: boolean
}

/** RCDATA, RAWTEXT and script-data elements (`noscript` as RAWTEXT: the scripting flag is on). */
// @syntactic-regex: whatwg — HTML tokenizer RCDATA / RAWTEXT / script-data element names (HTML Standard 13.2.6).
export const TEXT_ELEMENTS: ReadonlySet<string> = new Set([
  'script',
  'style',
  'title',
  'textarea',
  'xmp',
  'iframe',
  'noembed',
  'noframes',
  'noscript',
])

interface ReadTag {
  readonly end: number
  readonly name: string
  readonly attributes: readonly HtmlAttribute[]
  readonly selfClosing: boolean
}

const isSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f'

const isTagDelimiter = (c: string | undefined): boolean => c === '>' || c === '/' || isSpace(c)

const isAsciiLetter = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))

/** WHATWG tag-name and attribute states. EOF in a tag discards the incomplete token (`null`). */
function readTag(html: string, at: number): ReadTag | null {
  let cursor = at
  while (cursor < html.length && !isTagDelimiter(html[cursor])) cursor += 1
  const name = html.slice(at, cursor).toLowerCase()
  const attributes: HtmlAttribute[] = []
  const seen = new Set<string>()

  while (cursor < html.length) {
    // A solidus before an attribute enters the self-closing state, which reconsumes a non-`>` character.
    const next = html[cursor]
    if (next === '>') return { end: cursor + 1, name, attributes, selfClosing: false }
    if (next === '/' && html[cursor + 1] === '>')
      return { end: cursor + 2, name, attributes, selfClosing: true }
    if (next === '/' || isSpace(next)) {
      cursor += 1
      continue
    }

    const start = cursor
    cursor += 1
    while (cursor < html.length && !isTagDelimiter(html[cursor]) && html[cursor] !== '=')
      cursor += 1
    const attribute = html.slice(start, cursor).toLowerCase()
    while (isSpace(html[cursor])) cursor += 1

    let value = ''
    let valueAt = cursor
    if (html[cursor] === '=') {
      cursor += 1
      while (isSpace(html[cursor])) cursor += 1
      const quote = html[cursor]
      if (quote === '"' || quote === "'") {
        const end = html.indexOf(quote, cursor + 1)
        if (end === -1) return null
        valueAt = cursor + 1
        value = html.slice(valueAt, end)
        cursor = end + 1
      } else {
        valueAt = cursor
        while (cursor < html.length && html[cursor] !== '>' && !isSpace(html[cursor])) cursor += 1
        value = html.slice(valueAt, cursor)
      }
    }

    if (!seen.has(attribute)) {
      seen.add(attribute)
      attributes.push({ name: attribute, value, at: valueAt })
    }
  }
  return null
}

function afterComment(html: string, at: number): number {
  if (html[at] === '>') return at + 1
  if (html.startsWith('->', at)) return at + 2
  for (let dash = html.indexOf('--', at); dash !== -1; dash = html.indexOf('--', dash + 1)) {
    if (html[dash + 2] === '>') return dash + 3
    if (html.startsWith('!>', dash + 2)) return dash + 4
  }
  return html.length
}

function textTagNameAt(html: string, at: number, name: string): boolean {
  const end = at + name.length
  return isTagDelimiter(html[end]) && html.slice(at, end).toLowerCase() === name
}

/** The text body end (`</name` start) and the position after the appropriate end tag. */
function textElementExtent(
  html: string,
  at: number,
  name: string,
): { textEnd: number; end: number } {
  let state: 'data' | 'escaped' | 'doubleEscaped' = 'data'
  for (let cursor = at; cursor < html.length; cursor += 1) {
    if (name === 'script') {
      if (state === 'data' && html.startsWith('<!--', cursor)) {
        state = 'escaped'
        cursor += 1
        continue
      }
      if (state !== 'data' && html.startsWith('-->', cursor)) {
        state = 'data'
        cursor += 2
        continue
      }
      if (state === 'escaped' && html[cursor] === '<' && textTagNameAt(html, cursor + 1, name)) {
        state = 'doubleEscaped'
        cursor += name.length
        continue
      }
    }
    if (html[cursor] !== '<' || html[cursor + 1] !== '/' || !textTagNameAt(html, cursor + 2, name))
      continue
    if (state === 'doubleEscaped') {
      state = 'escaped'
      cursor += name.length + 1
    } else {
      return { textEnd: cursor, end: readTag(html, cursor + 2)?.end ?? html.length }
    }
  }
  return { textEnd: html.length, end: html.length }
}

/** Every token of `html` in document order with exact source spans; text runs are maximal (adjacent data merges). */
export function htmlDomTokens(html: string): HtmlDomTokenization {
  const tokens: HtmlDomToken[] = []
  let cursor = 0
  let textStart = 0
  let templateDepth = 0
  const flushText = (end: number): void => {
    if (end > textStart)
      tokens.push({
        kind: 'text',
        start: textStart,
        end,
        inTemplate: templateDepth > 0,
        raw: html.slice(textStart, end),
      })
  }
  const markup = (start: number, end: number): void => {
    flushText(start)
    tokens.push({ kind: 'comment', start, end, inTemplate: templateDepth > 0 })
    textStart = end
  }
  while (cursor < html.length) {
    const open = html.indexOf('<', cursor)
    if (open === -1) break
    cursor = open + 1
    if (html.startsWith('!--', cursor)) {
      cursor = afterComment(html, cursor + 3)
      markup(open, cursor)
      continue
    }

    const marker = html[cursor]
    const closing = marker === '/'
    const nameStart = closing ? cursor + 1 : cursor
    if (!isAsciiLetter(html[nameStart])) {
      if (closing || marker === '!' || marker === '?') {
        const end = html.indexOf('>', nameStart)
        cursor = end === -1 ? html.length : end + 1
        markup(open, cursor)
      }
      continue
    }

    const tag = readTag(html, nameStart)
    if (tag === null) {
      flushText(open)
      return { tokens, truncated: true }
    }
    flushText(open)
    cursor = tag.end
    textStart = cursor
    if (closing) {
      if (tag.name === 'template') templateDepth = Math.max(0, templateDepth - 1)
      tokens.push({
        kind: 'endTag',
        start: open,
        end: cursor,
        name: tag.name,
        inTemplate: templateDepth > 0,
      })
      continue
    }
    const inTemplate = templateDepth > 0
    if (tag.name === 'template') templateDepth += 1
    if (TEXT_ELEMENTS.has(tag.name)) {
      const extent = textElementExtent(html, cursor, tag.name)
      tokens.push({
        kind: 'rawText',
        start: open,
        end: extent.end,
        name: tag.name,
        attributes: tag.attributes,
        inTemplate,
        text: html.slice(cursor, extent.textEnd),
      })
      cursor = extent.end
      textStart = cursor
    } else if (tag.name === 'plaintext') {
      tokens.push({
        kind: 'startTag',
        start: open,
        end: cursor,
        name: tag.name,
        attributes: tag.attributes,
        selfClosing: tag.selfClosing,
        inTemplate,
      })
      break
    } else {
      tokens.push({
        kind: 'startTag',
        start: open,
        end: cursor,
        name: tag.name,
        attributes: tag.attributes,
        selfClosing: tag.selfClosing,
        inTemplate,
      })
    }
  }
  flushText(html.length)
  return { tokens, truncated: false }
}
