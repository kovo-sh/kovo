/**
 * OB-W1B: the fail-closed element span tree of one HTML document (pure k2 support for the creation bracket).
 *
 * A projection of the canonical tokenizer ({@link htmlDomTokens}): no second tokenizer, so comments (incl. the
 * abrupt `<!-->` / `<!--->` forms), bogus comments, raw-text bodies and attribute values read exactly as the codec and
 * the browser read them. Every element is one textual span `[start, end)` from its start tag's `<` to just past its end
 * tag's `>`, with its raw attributes (value offsets kept). The tree is built only from balanced markup:
 *   - an end tag must close the innermost open element (no implied end tags, no adoption agency): a mismatched,
 *     stray or missing end tag, EOF inside a tag (`truncated`), or `<plaintext>` is `null`;
 *   - void elements (HTML Standard 13.1.2) and `/>`-terminated start tags have no content;
 *   - RCDATA / RAWTEXT / script-data elements span their raw text whole (one codec `rawText` token): markup inside
 *     them is never an element. Comments, doctypes and processing instructions are skipped. Inside an open `<svg>` /
 *     `<math>` (foreign content) the browser parses that body as markup, so a raw-text body holding `<` there is `null`.
 * Spans are therefore well nested textual ranges, so the smallest span enclosing a set of offsets
 * ({@link enclosingSpan}) is exact: every byte between its bounds belongs to that one element.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { htmlDomTokens, type HtmlAttribute } from '../../core/http/html-dom-codec.ts'

export interface HtmlElementSpan {
  /** Lowercase tag name. */
  readonly name: string
  readonly start: number
  readonly end: number
  readonly attributes: readonly HtmlAttribute[]
}

/** Void elements (HTML Standard 13.1.2): a start tag with no content and no end tag. */
// @syntactic-regex: whatwg — HTML void element names (HTML Standard 13.1.2).
const VOID_ELEMENTS: ReadonlySet<string> = new Set([
  'area',
  'base',
  'br',
  'col',
  'embed',
  'hr',
  'img',
  'input',
  'link',
  'meta',
  'source',
  'track',
  'wbr',
])

/** Every element span of `html` in document order, or `null` on any unbalanced or truncated markup. */
export function htmlElementSpans(html: string): readonly HtmlElementSpan[] | null {
  const { tokens, truncated } = htmlDomTokens(html)
  if (truncated) return null
  const drafts: {
    readonly name: string
    readonly start: number
    readonly attributes: readonly HtmlAttribute[]
  }[] = []
  const ends: number[] = []
  const open: { readonly index: number; readonly name: string }[] = []
  for (const token of tokens) {
    switch (token.kind) {
      case 'text':
      case 'comment':
        break
      case 'rawText':
        // The codec enters raw text by tag name alone; the browser does only in HTML content. Under an open `<svg>` /
        // `<math>` (foreign content, where `<style/>` self-closes) a body holding markup may be live elements: fail closed.
        if (token.text.includes('<') && open.some(o => o.name === 'svg' || o.name === 'math'))
          return null
        ends[drafts.length] = token.end
        drafts.push({ name: token.name, start: token.start, attributes: token.attributes })
        break
      case 'startTag': {
        if (token.name === 'plaintext') return null
        const index = drafts.length
        drafts.push({ name: token.name, start: token.start, attributes: token.attributes })
        if (VOID_ELEMENTS.has(token.name) || token.selfClosing) ends[index] = token.end
        else open.push({ index, name: token.name })
        break
      }
      case 'endTag': {
        const top = open.pop()
        if (top === undefined || top.name !== token.name) return null
        ends[top.index] = token.end
        break
      }
      default: {
        const unhandled: never = token
        throw new TypeError(`unhandled HTML DOM token ${JSON.stringify(unhandled)}`)
      }
    }
  }
  if (open.length > 0) return null
  return drafts.map((d, k) => ({ ...d, end: ends[k]! }))
}

/** The span range `[start, end)` of the smallest element enclosing every offset range; the whole document when none. */
export function enclosingSpan(
  spans: readonly HtmlElementSpan[],
  documentLength: number,
  ranges: readonly (readonly [number, number])[],
): readonly [number, number] {
  let best: readonly [number, number] = [0, documentLength]
  for (const s of spans) {
    if (s.end - s.start >= best[1] - best[0]) continue
    if (ranges.every(([a, b]) => s.start <= a && b <= s.end)) best = [s.start, s.end]
  }
  return best
}
