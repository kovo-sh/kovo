/**
 * HTML veto text (R3-05 confirmation kernel): what a browser would show of a control body, for ABSENCE checks only.
 *
 * HTML stays out of the wire-leaf sniff order and never yields credited body leaves (`wire-body-dispatch.ts`); its one
 * kernel role is to widen a "the control never shows this value" veto. A public copy the control serves entity-encoded
 * (`alice&#64;corp.test`), split by inline markup (`<b>alice</b> smith`) or re-wrapped across lines is still a public
 * copy, so it must veto a private-leaf claim exactly like the raw-byte match does.
 *
 * Soundness: the result is only ever unioned into veto haystacks, so extra text can only reject a claim, never confirm
 * one. The canonical tokenizer (`html-dom-codec.ts`) is total; a tail it discards (EOF inside a tag) is still covered by
 * the whole-body decoded view.
 */
import { htmlDomTokens } from '../core/http/html-dom-codec.ts'
import { decodeHtmlWireCharRefs } from '../core/http/html-wire-codec.ts'

const isAsciiWhitespace = (c: string): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\f' || c === '\r'

/** Every WHATWG ASCII-whitespace run as one space (inter-element whitespace a browser renders as one space). */
function collapseAsciiWhitespace(text: string): string {
  let out = ''
  let inRun = false
  for (const c of text) {
    if (!isAsciiWhitespace(c)) out += c
    else if (!inRun) out += ' '
    inRun = isAsciiWhitespace(c)
  }
  return out
}

/**
 * Veto haystack of a body read as HTML: the character-reference-decoded body, the document's decoded text content
 * (text runs and RCDATA / RAWTEXT bodies concatenated, comments dropped) and that text content whitespace-collapsed.
 * `''` for a body with no markup (the raw body already covers it).
 */
export function htmlVetoText(body: string): string {
  if (!body.includes('<') && !body.includes('&')) return ''
  let textContent = ''
  for (const token of htmlDomTokens(body).tokens) {
    if (token.kind === 'text') textContent += decodeHtmlWireCharRefs(token.raw)
    else if (token.kind === 'rawText') textContent += decodeHtmlWireCharRefs(token.text)
  }
  return [decodeHtmlWireCharRefs(body), textContent, collapseAsciiWhitespace(textContent)].join(
    '\n',
  )
}

/**
 * One level of script string escapes read left to right: `\\` is one backslash, `\uXXXX` / `\u{X...}` its character (a
 * surrogate pair joins). An escape that names no code point stays as sent.
 */
const unicodeUnescaped = (text: string): string =>
  text.replace(
    // @syntactic-regex: wire-grammar RFC 8259 §7 and ECMA-262 UnicodeEscapeSequence, EscapeSequence `\\`
    /\\(?:\\|u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]+)\})/g,
    (sent: string, unit?: string, point?: string) => {
      const hex = unit ?? point
      if (hex === undefined) return '\\'
      const code = Number.parseInt(hex, 16)
      return code <= 0x10ffff ? String.fromCodePoint(code) : sent
    },
  )

/** WHATWG percent-decode, total: an invalid UTF-8 byte reads as U+FFFD and a `%` that opens no `%XX` stays literal. */
const percentDecoded = (text: string): string =>
  // @syntactic-regex: wire-grammar RFC 3986 §2.1 percent-encoded octets
  text.replace(/(?:%[0-9A-Fa-f]{2})+/g, run =>
    Buffer.from(run.replaceAll('%', ''), 'hex').toString('utf8'),
  )

/**
 * Veto haystack for SUBSTRING absence of a private leaf (`privateWireLeaves`) only: {@link htmlVetoText}, plus the
 * character-reference-decoded body with its script string escapes undone once and twice (a script may hold JSON inside a
 * string literal; a deeper escape stays as sent), each also percent-decoded (`?e=alice%40corp.test`).
 *
 * Never feed it to a reader that splits text into tokens or numbers: a decoded `%2F` or `%22` is a new token boundary, so
 * `?next=%2Frecords%2F7731` would read as a page that lists record `7731` and would drop a real cross-tenant read.
 */
export function htmlPrivateLeafVetoText(body: string): string {
  const decoded = decodeHtmlWireCharRefs(body)
  const once = unicodeUnescaped(decoded)
  const escapeViews = [decoded, once, unicodeUnescaped(once)]
  const views = new Set([htmlVetoText(body), ...escapeViews, ...escapeViews.map(percentDecoded)])
  return [...views].join('\n')
}
