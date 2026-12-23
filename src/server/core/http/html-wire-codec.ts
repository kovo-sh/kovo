/**
 * Universal HTML wire codec (`layer: core`): the start-tag projection of the canonical tokenizer (`html-dom-codec.ts`)
 * every verify / transport HTML reader needs, `<form>` element scoping, the attribute character-reference decoder, and the shared `Set-Cookie` header splitter.
 * Framework-agnostic and regex-free: character references decode through the canonical `html-char-refs.ts` decoder.
 *
 * - Comments (`<!-- ... -->`), doctype / bogus comments and processing instructions emit nothing.
 * - RCDATA / RAWTEXT / script-data elements (`script`, `style`, `title`, `textarea`, `xmp`, `iframe`, `noembed`,
 *   `noframes`, `noscript` with scripting enabled) emit ONE {@link HtmlRawTextElement} carrying the element's raw text
 *   body: markup inside it (a fake `<input>` in a `<textarea>`) is never a tag. A real `<script>` keeps its body.
 * - Start tags inside a `<template>` are flagged `inTemplate` (inert content); `<plaintext>` ends tokenization.
 * - Attribute values are quoted (a `>` inside quotes stays in the value) or unquoted (`value=tok`), kept RAW: callers
 *   decode character references ({@link decodeHtmlWireCharRefs}). A repeated attribute keeps its first value (WHATWG
 *   drops the rest).
 * - {@link htmlFormScopes}: each `<form>` and the tokens up to its `</form>`; a nested `<form>` start tag is ignored.
 * - {@link htmlWireValues}: the lossless value projection (every attribute, text node, raw-text body and comment).
 * - EOF inside a tag (an unterminated quoted value) discards the incomplete token and ends tokenization.
 */

import { decodeHtmlCharRefs } from './html-char-refs.ts'
import { htmlDomTokens, type HtmlAttribute } from './html-dom-codec.ts'

export { TEXT_ELEMENTS, type HtmlAttribute } from './html-dom-codec.ts'

interface HtmlStartTagBase {
  /** Lowercase tag name. */
  readonly name: string
  readonly attributes: readonly HtmlAttribute[]
  /** The tag sits inside an (inert) `<template>` element's content. */
  readonly inTemplate: boolean
}

/** An ordinary start tag (any element whose content is tokenized as markup). */
export interface HtmlStartTag extends HtmlStartTagBase {
  readonly kind: 'tag'
}

/** A raw-text / RCDATA / script-data element: its start tag plus its raw (undecoded) text body. */
export interface HtmlRawTextElement extends HtmlStartTagBase {
  readonly kind: 'rawText'
  readonly text: string
}

export type HtmlToken = HtmlStartTag | HtmlRawTextElement

/** An end tag (internal: only `<template>` nesting and `<form>` scoping read end tags). */
interface HtmlEndTag {
  readonly kind: 'end'
  readonly name: string
  readonly inTemplate: boolean
}

/** Every start tag / raw-text element / end tag of `html`, in document order: a projection of {@link htmlDomTokens}. */
function htmlTokenStream(html: string): (HtmlToken | HtmlEndTag)[] {
  const out: (HtmlToken | HtmlEndTag)[] = []
  for (const token of htmlDomTokens(html).tokens) {
    switch (token.kind) {
      case 'text':
      case 'comment':
        break
      case 'endTag':
        out.push({ kind: 'end', name: token.name, inTemplate: token.inTemplate })
        break
      case 'rawText': {
        const { name, attributes, inTemplate, text } = token
        out.push({ kind: 'rawText', name, attributes, inTemplate, text })
        break
      }
      case 'startTag':
        // `<plaintext>` switches the rest of the document to text: it is never itself a readable tag.
        if (token.name !== 'plaintext')
          out.push({
            kind: 'tag',
            name: token.name,
            attributes: token.attributes,
            inTemplate: token.inTemplate,
          })
        break
      default: {
        const unhandled: never = token
        throw new TypeError(`unhandled HTML DOM token ${JSON.stringify(unhandled)}`)
      }
    }
  }
  return out
}

const isStartToken = (token: HtmlToken | HtmlEndTag): token is HtmlToken => token.kind !== 'end'

/** Every start tag / raw-text element of `html`, in document order (end tags only track `<template>` nesting). */
export function htmlTokens(html: string): HtmlToken[] {
  return htmlTokenStream(html).filter(isStartToken)
}

/** One `<form>` element: its start tag and every start tag / raw-text element it contains, in document order. */
export interface HtmlFormScope {
  readonly form: HtmlStartTag
  readonly contents: readonly HtmlToken[]
}

/**
 * Every `<form>` of `html` with its contents, per the WHATWG tree builder's form element pointer: a `<form>` start tag
 * while a form is open is ignored (its fields stay in the open form), `</form>` closes the open form, EOF closes it.
 * Inert `<template>` content neither opens, closes nor joins a form; markup inside comments and RCDATA / RAWTEXT bodies
 * (a `<form>` in a `<textarea>`) is never a tag.
 */
export function htmlFormScopes(html: string): HtmlFormScope[] {
  const scopes: { form: HtmlStartTag; contents: HtmlToken[] }[] = []
  let open: { form: HtmlStartTag; contents: HtmlToken[] } | null = null
  for (const token of htmlTokenStream(html)) {
    if (token.inTemplate) continue
    if (token.kind === 'end') {
      if (token.name === 'form') open = null
    } else if (token.kind === 'tag' && token.name === 'form') {
      if (open === null) {
        open = { form: token, contents: [] }
        scopes.push(open)
      }
    } else {
      open?.contents.push(token)
    }
  }
  return scopes
}

/**
 * One value an HTML document carries (PGI M4), raw (undecoded) with its source element:
 * - `attribute`: every attribute of every start tag / raw-text element (zero attribute-name allowlist); `tag` is the
 *   0-based ordinal of its start tag / raw-text element in document order, so attributes sharing a `tag` share an element;
 * - `text`: every data-state text run (a text node, character references undecoded);
 * - `rawText`: the raw body of a raw-text / RCDATA / script-data element (`<script>` JSON, `<textarea>` text);
 * - `markup`: source text the tokenizer projects to no value: a comment / doctype / processing instruction, or the
 *   whole source of a tag whose repeated attribute WHATWG dropped (the dropped value still rode the wire).
 */
export type HtmlWireValue =
  | {
      readonly kind: 'attribute'
      readonly element: string
      readonly name: string
      readonly raw: string
      readonly inTemplate: boolean
      readonly tag: number
    }
  | { readonly kind: 'text'; readonly raw: string; readonly inTemplate: boolean }
  | {
      readonly kind: 'rawText'
      readonly element: string
      readonly raw: string
      readonly inTemplate: boolean
    }
  | { readonly kind: 'markup'; readonly raw: string; readonly inTemplate: boolean }

/** {@link htmlWireValues}: every value in document order; `truncated` when EOF inside a tag discarded its source. */
export interface HtmlWireValues {
  readonly values: readonly HtmlWireValue[]
  readonly truncated: boolean
}

/**
 * Every value `html` carries, losslessly: no attribute, text node, raw-text body or comment is dropped, inert
 * `<template>` content included (flagged). `truncated` (EOF inside a tag) means a tail emitted nothing, so a reader
 * that must see every value fails closed on it.
 */
export function htmlWireValues(html: string): HtmlWireValues {
  const { tokens, truncated } = htmlDomTokens(html)
  const values: HtmlWireValue[] = []
  let tags = 0
  for (const token of tokens) {
    const { inTemplate } = token
    switch (token.kind) {
      case 'text':
        values.push({ kind: 'text', raw: token.raw, inTemplate })
        break
      case 'comment':
        values.push({ kind: 'markup', raw: html.slice(token.start, token.end), inTemplate })
        break
      case 'endTag':
        break
      case 'rawText':
      case 'startTag': {
        const element = token.name
        const tag = tags++
        for (const a of token.attributes)
          values.push({ kind: 'attribute', element, name: a.name, raw: a.value, inTemplate, tag })
        if (token.kind === 'rawText')
          values.push({ kind: 'rawText', element, raw: token.text, inTemplate })
        else if (token.repeatedAttribute)
          values.push({ kind: 'markup', raw: html.slice(token.start, token.end), inTemplate })
        break
      }
      default: {
        const unhandled: never = token
        throw new TypeError(`unhandled HTML DOM token ${JSON.stringify(unhandled)}`)
      }
    }
  }
  return { values, truncated }
}

/** The first value of attribute `name` (lowercase) on a token, raw; `undefined` when absent. */
export const htmlAttributeOf = (token: HtmlToken, name: string): string | undefined =>
  token.attributes.find(a => a.name === name)?.value

/**
 * Decodes the character references of a raw attribute value exactly as a browser's attribute-value states do: the full
 * WHATWG named table (`&copy;`, `&amp;`, legacy `&amp` without `;` unless an `=` or alphanumeric follows) and numeric
 * references, one pass ({@link decodeHtmlCharRefs} `attribute` mode). A reference with no valid scalar stays verbatim.
 */
export function decodeHtmlWireCharRefs(raw: string): string {
  return decodeHtmlCharRefs(raw, 'attribute')
}

/**
 * Character data the one-pass browser decode reads exactly: the browser's text-content decode differs from the attribute
 * decode only for a legacy reference without `;` before an alphanumeric / `=`, and the veto-direction `text` decode
 * departs from both (case-folded names, a second pass); any disagreement between the two decoders is undecidable, and so
 * is a numeric reference left verbatim (a browser renders an invalid scalar such as `&#0;` as U+FFFD).
 */
function charDataDecodesExactly(raw: string): boolean {
  const decoded = decodeHtmlCharRefs(raw, 'attribute')
  return decoded === decodeHtmlCharRefs(raw, 'text') && !decoded.includes('&#')
}

/**
 * The text of the one element whose decoded `id` is `id` (`getElementById`), read only on explicit opt-in: `absent` (no
 * such live element), `ambiguous` (two or more, a self-closing, raw-text or non-leaf element, an unterminated one, a
 * truncated document, or a character reference the decoder cannot read exactly), else its decoded text, ASCII
 * whitespace trimmed at both ends. Inert `<template>` content never answers. Page text elsewhere has no position.
 */
export type HtmlDomTextReading =
  | { readonly kind: 'text'; readonly value: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'ambiguous' }

const AMBIGUOUS_TEXT: HtmlDomTextReading = Object.freeze({ kind: 'ambiguous' })
// @syntactic-regex: wire-grammar HTML Standard 13.1.2 — void elements: no content, so never a text leaf.
const VOID_ELEMENTS: ReadonlySet<string> = new Set([
  ...['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source'],
  ...['track', 'wbr'],
])

export function htmlDomTextById(html: string, id: string): HtmlDomTextReading {
  const { tokens, truncated } = htmlDomTokens(html)
  if (truncated || id.length === 0) return AMBIGUOUS_TEXT
  const live = tokens.filter(t => !t.inTemplate)
  const named = live.flatMap((t, i) =>
    (t.kind === 'startTag' || t.kind === 'rawText') &&
    t.attributes.some(a => a.name === 'id' && decodeHtmlWireCharRefs(a.value) === id)
      ? [i]
      : [],
  )
  const [at] = named
  if (at === undefined) return Object.freeze({ kind: 'absent' })
  const open = live[at]
  if (
    named.length > 1 ||
    open?.kind !== 'startTag' ||
    open.selfClosing ||
    VOID_ELEMENTS.has(open.name)
  )
    return AMBIGUOUS_TEXT
  let raw = ''
  for (const token of live.slice(at + 1)) {
    if (token.kind === 'text') raw += token.raw
    else if (token.kind !== 'endTag' || token.name !== open.name) return AMBIGUOUS_TEXT
    // A character reference the decoder cannot read exactly stays undecidable.
    else if (!charDataDecodesExactly(raw)) return AMBIGUOUS_TEXT
    else return Object.freeze({ kind: 'text', value: trimAsciiSpace(decodeHtmlWireCharRefs(raw)) })
  }
  return AMBIGUOUS_TEXT
}

const isAsciiSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f'

function trimAsciiSpace(s: string): string {
  let [start, end] = [0, s.length]
  while (start < end && isAsciiSpace(s[start])) start++
  while (end > start && isAsciiSpace(s[end - 1])) end--
  return s.slice(start, end)
}

const isFoldSpace = (c: string | undefined): boolean => c === ' ' || c === '\t'

/** RFC 2616 §2.2 `token` (the RFC 6265 §4.1.1 `cookie-name`): a visible US-ASCII char outside the separators. */
const isCookieTokenChar = (c: string | undefined): boolean =>
  c !== undefined && c > ' ' && c < '\x7f' && !'()<>@,;:\\"/[]?={}'.includes(c)

/** At `at` (just past a `,`): >= 1 SP / HT, then a cookie-name token directly followed by `=`: the shape folding writes. */
function startsFoldedCookie(text: string, at: number): boolean {
  let cursor = at
  if (!isFoldSpace(text[cursor])) return false
  while (isFoldSpace(text[cursor])) cursor += 1
  const nameStart = cursor
  while (isCookieTokenChar(text[cursor])) cursor += 1
  return cursor > nameStart && text[cursor] === '='
}

/** End of the DQUOTE-wrapped cookie-value opening at `open`: a closing `"` before any `;`, then OWS + delimiter; else -1. */
function closingQuoteOf(line: string, open: number): number {
  const close = line.indexOf('"', open + 1)
  const semi = line.indexOf(';', open + 1)
  if (close < 0 || (semi >= 0 && semi < close)) return -1
  let next = close + 1
  while (isFoldSpace(line[next])) next += 1
  const after = line[next]
  return after === undefined || ';,\r'.includes(after) ? close : -1
}

const isHttpDateWeekday = (word: string): boolean => {
  switch (word) {
    case 'mon':
    case 'tue':
    case 'wed':
    case 'thu':
    case 'fri':
    case 'sat':
    case 'sun':
    case 'monday':
    case 'tuesday':
    case 'wednesday':
    case 'thursday':
    case 'friday':
    case 'saturday':
    case 'sunday':
      return true
    default:
      return false
  }
}

/** The comma at `at` sits inside an `Expires=Wdy, DD Mon YYYY HH:MM:SS GMT` date (RFC 6265 §5.1.1): weekday + valid date/time. */
function isExpiresDateComma(line: string, attrStart: number, at: number): boolean {
  const attr = line.slice(attrStart, at)
  const eq = attr.indexOf('=')
  if (eq < 0 || attr.slice(0, eq).trim().toLowerCase() !== 'expires') return false
  const weekday = attr
    .slice(eq + 1)
    .trim()
    .toLowerCase()
  if (!isHttpDateWeekday(weekday)) return false
  const rest = line
    .slice(at + 1)
    .split(';')[0]!
    .split(',')[0]!
  return (
    !rest.includes('=') &&
    rest.split(':').length >= 3 &&
    Number.isFinite(Date.parse(`${weekday}, ${rest}`))
  )
}

/**
 * The entries of a folded `Set-Cookie` header: the ONE comma grammar every Set-Cookie reader shares. Each entry holds
 * the raw comma-separated segments the wire cannot place with certainty (`segments.join(',')` is the entry's text).
 * - A newline, or `, ` + `token=` outside a quoted cookie-value (the shape RFC 9110 §5.3 field folding writes), always
 *   ends an entry.
 * - A comma inside an `Expires=Wdy, DD Mon YYYY HH:MM:SS GMT` date never splits.
 * - Every other comma is ambiguous (a tight comma, one inside a quoted value or a `Path` / extension value, or one
 *   before a non-token name): joining the segments reads it as text, cutting there reads it as a fold. Fail-closed
 *   readers fold over both readings; {@link setCookieLines} is the joined reading.
 */
export function setCookieEntries(header: string): string[][] {
  const entries: string[][] = []
  for (const line of header.split('\n')) {
    let segments: string[] = []
    let [segmentStart, attrStart, quoteEnd] = [0, 0, -1]
    let state: 'name' | 'value' | 'attr' = 'name'
    for (let i = 0; i < line.length; i += 1) {
      const c = line[i]
      if (i <= quoteEnd && c !== ',') continue
      if (c === ';') [state, attrStart] = ['attr', i + 1]
      else if (state === 'name' && c === '=') {
        let open = i + 1
        while (isFoldSpace(line[open])) open += 1
        quoteEnd = line[open] === '"' ? closingQuoteOf(line, open) : -1
        state = 'value'
      } else if (
        c === ',' &&
        !(i > quoteEnd && state === 'attr' && isExpiresDateComma(line, attrStart, i))
      ) {
        segments.push(line.slice(segmentStart, i))
        segmentStart = i + 1
        if (i <= quoteEnd) continue
        if (startsFoldedCookie(line, i + 1)) {
          entries.push(segments)
          segments = []
        }
        ;[state, attrStart] = ['name', i + 1]
      }
    }
    entries.push([...segments, line.slice(segmentStart)])
  }
  return entries.filter(segments => segments.join(',').trim().length > 0)
}

/**
 * The raw lines of a folded `Set-Cookie` header (each trimmed, blank lines dropped): the joined reading of
 * {@link setCookieEntries}, so a comma splits only at a newline or a folded `, token=` (never inside `Expires=` dates).
 */
export function setCookieLines(header: string): string[] {
  return setCookieEntries(header).map(segments => segments.join(',').trim())
}

/** What one `Set-Cookie` line does to its cookie, for {@link foldSetCookieEntry}: stores `value`, drops it, or names none. */
export type SetCookieIssue<T> =
  | { readonly kind: 'nameless' }
  | { readonly kind: 'dropped'; readonly name: string }
  | { readonly kind: 'stored'; readonly name: string; readonly value: T }

/**
 * Fail-closed fold over EVERY reading of one ambiguous {@link setCookieEntries} entry, for readers that must not guess
 * where it folds. The first cookie reads as each prefix of the segments: when every prefix stores the same name, its
 * value is `pick` over all of them. A name some reading drops, renames, or folds into the cookie before it (any name a
 * later segment may start) is `unbound`.
 */
export function foldSetCookieEntry<T>(
  segments: readonly string[],
  issue: (line: string) => SetCookieIssue<T>,
  pick: (a: T, b: T) => T,
  unbound: T,
): Map<string, T> {
  const heads = segments.map((_, end) => issue(segments.slice(0, end + 1).join(',')))
  const out = new Map<string, T>()
  for (const head of heads) if (head.kind !== 'nameless') out.set(head.name, unbound)
  const first = heads[0]
  const bound = first?.kind === 'stored' ? first.name : null
  const values = heads.flatMap(h => (h.kind === 'stored' && h.name === bound ? [h.value] : []))
  if (bound !== null && values.length === heads.length) out.set(bound, values.reduce(pick))
  for (let start = 1; start < segments.length; start += 1) {
    const later = issue(segments.slice(start).join(','))
    if (later.kind !== 'nameless') out.set(later.name, unbound)
  }
  return out
}

/** One parsed `Set-Cookie` line (RFC 6265 §5.2): the cookie pair plus its attributes. */
export interface SetCookieLine {
  /** Trimmed cookie name (never empty). */
  readonly name: string
  /** Trimmed raw cookie value. */
  readonly value: string
  /**
   * Case-folded attribute name -> trimmed value (OWS around `=` dropped; `''` when the attribute has no `=`). The last
   * occurrence wins (§5.3). Flags (`secure`, `httponly`) are judged by presence alone, so `Secure=1` is `Secure`
   * (§5.2.5 / §5.2.6 ignore the value).
   */
  readonly attributes: ReadonlyMap<string, string>
  /** Every `[case-folded name, trimmed value]` attribute in wire order (§5.2 cookie-attribute-list, repeats kept). */
  readonly attributeList: readonly (readonly [string, string])[]
}

/** Parse one `Set-Cookie` line ({@link setCookieLines}); `null` when it carries no `name=` pair. */
export function setCookieAttributes(line: string): SetCookieLine | null {
  const [pair = '', ...rest] = line.split(';')
  const eq = pair.indexOf('=')
  const name = eq === -1 ? '' : pair.slice(0, eq).trim()
  if (name.length === 0) return null
  const attributeList: (readonly [string, string])[] = []
  for (const raw of rest) {
    const at = raw.indexOf('=')
    const key = (at === -1 ? raw : raw.slice(0, at)).trim().toLowerCase()
    if (key.length > 0) attributeList.push([key, at === -1 ? '' : raw.slice(at + 1).trim()])
  }
  return {
    name,
    value: pair.slice(eq + 1).trim(),
    attributes: new Map(attributeList),
    attributeList,
  }
}

const isMaxAgeDelta = (v: string): boolean => {
  const digits = v.startsWith('-') ? v.slice(1) : v
  return digits.length > 0 && [...digits].every(c => c >= '0' && c <= '9')
}

/**
 * RFC 6265 §5.2.1 / §5.2.2 / §5.3 step 3: the epoch-ms expiry of a parsed line relative to `nowMs` (`undefined` = a
 * session cookie). The last valid `Max-Age` (`-?DIGIT+`; `<= 0` is epoch 0) wins over `Expires` in either order; an
 * invalid `Max-Age` or unparseable `Expires` is ignored, never clobbering an earlier valid one.
 */
export function setCookieExpiresAt(cookie: SetCookieLine, nowMs: number): number | undefined {
  let [maxAge, expires]: (number | undefined)[] = [undefined, undefined]
  for (const [key, value] of cookie.attributeList) {
    if (key === 'max-age' && isMaxAgeDelta(value))
      maxAge = Number(value) <= 0 ? 0 : nowMs + Number(value) * 1000
    else if (key === 'expires' && Number.isFinite(Date.parse(value))) expires = Date.parse(value)
  }
  return maxAge ?? expires
}

/** The `Domain` scope of a parsed line, independent of the request host (which the cookie jar domain-matches). */
export type SetCookieDomain =
  | { readonly kind: 'host_only' }
  | { readonly kind: 'domain'; readonly domain: string }
  | { readonly kind: 'invalid' }

/**
 * RFC 6265 §5.2.3: the last non-empty `Domain` value minus ONE leading dot, lowercased. A value that is empty or still
 * dot-led after the strip (`Domain=.` / `Domain=..app.example`) matches no host, so a user agent ignores the cookie.
 */
export function setCookieDomain(cookie: SetCookieLine): SetCookieDomain {
  const raw = cookie.attributeList
    .filter(([key, value]) => key === 'domain' && value.length > 0)
    .at(-1)?.[1]
  if (raw === undefined) return { kind: 'host_only' }
  const domain = (raw.startsWith('.') ? raw.slice(1) : raw).toLowerCase()
  return domain.length === 0 || domain.startsWith('.')
    ? { kind: 'invalid' }
    : { kind: 'domain', domain }
}

/**
 * RFC 6265bis §5.7 cookie-name prefixes (case-insensitive): a user agent drops a `__Secure-` cookie without `Secure`,
 * and a `__Host-` cookie without `Secure`, with a `Domain`, or with a `Path` other than `/`.
 */
export function setCookiePrefixAdmits(cookie: SetCookieLine): boolean {
  const name = cookie.name.toLowerCase()
  const secure = cookie.attributes.has('secure')
  if (name.startsWith('__secure-')) return secure
  if (!name.startsWith('__host-')) return true
  return (
    secure && setCookieDomain(cookie).kind === 'host_only' && cookie.attributes.get('path') === '/'
  )
}

/**
 * `name` / `value` (both trimmed, value raw) of every cookie a folded `Set-Cookie` header sets ({@link setCookieLines}
 * split, {@link setCookieAttributes} parse). Entries without a `name=` are skipped.
 */
export function setCookiePairs(header: string): (readonly [string, string])[] {
  const out: (readonly [string, string])[] = []
  for (const line of setCookieLines(header)) {
    const cookie = setCookieAttributes(line)
    if (cookie) out.push([cookie.name, cookie.value])
  }
  return out
}
