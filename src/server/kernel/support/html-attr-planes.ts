/**
 * C106 W0: the HTML start-tag attribute plane of one response body (pure k2 support leaf under `object-address-planes.ts`).
 *
 * A syntactic tokenizer, never a DOM: it walks start tags (`<` + ASCII letter) and reads each `name=value` attribute
 * (double-quoted, single-quoted or unquoted) in document order, skipping comments, end tags and declarations. Nothing
 * reads a tag or attribute spelling to decide what a value means. Every shape two HTML readers could disagree on is
 * `undecidable` for the whole body, never a partial plane: an unterminated tag, quote or comment, an attribute name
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

const UNDECIDABLE: HtmlAttrPlane = Object.freeze({ kind: 'undecidable' })

const isWs = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f'
const isAsciiLetter = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
/** An unquoted value may not carry these (HTML tokenizer parse errors two readers resolve differently). */
const badUnquoted = (v: string): boolean =>
  v.includes('"') || v.includes("'") || v.includes('<') || v.includes('=') || v.includes('`')

/** The attributes of the start tag whose name ends at `at`; the index after its `>`, or -1 when malformed. */
function startTagAttrs(text: string, at: number, tag: string, out: HtmlAttr[]): number {
  const n = text.length
  let i = at
  for (;;) {
    while (i < n && (isWs(text[i]) || text[i] === '/')) i++
    if (i >= n) return -1
    if (text[i] === '>') return i + 1
    const start = i
    while (i < n && !isWs(text[i]) && text[i] !== '/' && text[i] !== '>' && text[i] !== '=') i++
    if (i === start) return -1
    const name = text.slice(start, i).toLowerCase()
    let k = i
    while (isWs(text[k])) k++
    if (text[k] !== '=') {
      i = k // a valueless attribute
      continue
    }
    k++
    while (isWs(text[k])) k++
    const q = text[k]
    if (q === undefined || q === '>') return -1
    if (q === '"' || q === "'") {
      const close = text.indexOf(q, k + 1)
      if (close < 0) return -1
      out.push({ tag, name, value: text.slice(k + 1, close) })
      i = close + 1
      if (i < n && !isWs(text[i]) && text[i] !== '/' && text[i] !== '>') return -1
      continue
    }
    const s = k
    while (k < n && !isWs(text[k]) && text[k] !== '>') k++
    const value = text.slice(s, k)
    if (badUnquoted(value)) return -1
    out.push({ tag, name, value })
    i = k
  }
}

/** Every start-tag attribute of `text` in document order, or `undecidable` (see the module header). */
export function decodeHtmlAttrPlane(text: string): HtmlAttrPlane {
  const attrs: HtmlAttr[] = []
  let i = 0
  for (;;) {
    const lt = text.indexOf('<', i)
    if (lt < 0) return { kind: 'decoded', attrs }
    if (text.startsWith('<!--', lt)) {
      const end = text.indexOf('-->', lt + 4)
      if (end < 0) return UNDECIDABLE
      i = end + 3
      continue
    }
    if (!isAsciiLetter(text.charCodeAt(lt + 1))) {
      i = lt + 1 // an end tag, a declaration or a bare `<`: no attribute plane
      continue
    }
    let j = lt + 1
    while (j < text.length && !isWs(text[j]) && text[j] !== '/' && text[j] !== '>') j++
    const next = startTagAttrs(text, j, text.slice(lt + 1, j).toLowerCase(), attrs)
    if (next < 0) return UNDECIDABLE
    i = next
  }
}
