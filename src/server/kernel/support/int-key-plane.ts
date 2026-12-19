/**
 * The response plane of a small decimal-integer object key (`layer: kernel`; pure k2 support leaf).
 *
 * A per-role integer key (`3`) is a whole token of unrelated response text far more often than a run-unique id:
 * `carriesToken` already refuses `h3` / `#333` / `2023`, but it keeps `-` and `.` as boundaries (so `id="row-3"`,
 * `/items/3` and `/items/3.json` still carry `3`), which lets styling and number syntax read as an id sighting. Three
 * syntax-derived rules (no vocabulary, no framework names) narrow the RESPONSE plane only; request planes stay on the
 * raw token scan, so a value a requester typed is never laundered into a mint:
 *   1. Decimal point: a token occurrence that is the fractional part of a number (`2.3`, `0.3`) or an integer part with
 *      a non-zero fraction (`3.5`, `3.05`) is a decimal, not the integer. `3.0` / `3.00` (numerically the integer),
 *      `3.json` and a sentence-final `3.` still carry `3`.
 *   2. HTML styling and encoding: on a response whose ONE recorded `Content-Type` is `text/html` or
 *      `application/xhtml+xml`, the values of the `class`, `style` and `charset` attributes (CSS class tokens, CSS
 *      declarations, an encoding label: HTML Standard) and the raw text of a `<style>` element are blanked to spaces
 *      through the canonical WHATWG tokenizer (`core/http/html-dom-codec.ts`). `href`, `action`, `id`, `value`,
 *      `data-*`, element text, comments and `<script>` bodies stay intact. A truncated document (EOF inside a tag) or an
 *      unclosed `<style>` element is read raw (fail closed: the conservative collision stands); a `<style>` body holding
 *      `<` (live markup under foreign content) is kept raw.
 *   3. JSON numerals: a unique JSON body also shows the key when a numeric leaf's verbatim wire numeral equals it exactly
 *      (`3e0`, `30e-1`), on top of the rule-1 token scan of its wire text (`3`, `3.0`); JSON strings and keys take rule 1
 *      through that scan.
 * Blanking only removes occurrences: every blanked byte is inside a quoted / unquoted attribute value or a raw-text body,
 * whose delimiters (`"`, `'`, `=`, `>`, `<`, whitespace) are already token boundaries, so no new occurrence can appear.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { htmlDomTokens, type HtmlDomRawTextElement } from '../../core/http/html-dom-codec.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import type { Attested, AttestedExchangeRef, EvidenceViewSeal } from '../../../shared/brands.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'

/**
 * The sealed-view reads the plane needs, as a local structural port carrying the nominal `EvidenceViewSeal` brand (the
 * sealed `EvidenceView`, `BindingView` and first-sight's view satisfy it; no unsealed literal can).
 */
interface IntKeyView extends EvidenceViewSeal {
  read<T>(att: Attested<T>): T
  wireHeaders(
    x: AttestedExchangeRef,
    plane: 'response',
    name: string,
  ): readonly Attested<string>[] | { readonly kind: 'unobserved'; readonly suffix: string }
}

const isDigit = (code: number): boolean => code >= 48 && code <= 57
/** The `carriesToken` boundary alphabet: ASCII letters and digits. */
const isTokenChar = (code: number): boolean =>
  isDigit(code) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
/** `text[at]` is a decimal point: `.` with an ASCII digit on both sides. */
const isDecimalPoint = (text: string, at: number): boolean =>
  text.charCodeAt(at) === 46 && isDigit(text.charCodeAt(at - 1)) && isDigit(text.charCodeAt(at + 1))

/** The digit run after the decimal point at `at` holds a non-zero digit (`3.5`, `3.05`; never `3.0`). */
function nonZeroFraction(text: string, at: number): boolean {
  for (let i = at + 1; isDigit(text.charCodeAt(i)); i++) if (text.charCodeAt(i) !== 48) return true
  return false
}

/**
 * `text` carries the decimal-integer `key` as a whole token (the `carriesToken` boundary) that is not part of a
 * decimal number (rule 1) at least `times` times.
 */
export function carriesIntKey(text: string, key: string, times: 1 | 2): boolean {
  if (key.length === 0) return false
  let hits = 0
  for (let at = text.indexOf(key); at >= 0; at = text.indexOf(key, at + 1)) {
    const end = at + key.length
    if (isTokenChar(text.charCodeAt(at - 1)) || isTokenChar(text.charCodeAt(end))) continue
    if (isDecimalPoint(text, at - 1)) continue
    if (isDecimalPoint(text, end) && nonZeroFraction(text, end)) continue
    if (++hits >= times) return true
  }
  return false
}

/** The response's one recorded `Content-Type` names an HTML document (a repeated or unrecorded header does not). */
function servesHtml(view: IntKeyView, ref: AttestedExchangeRef): boolean {
  const lines = view.wireHeaders(ref, 'response', 'content-type')
  if ('kind' in lines || lines.length !== 1) return false
  const essence = view.read(lines[0]!).split(';', 1)[0]!.trim().toLowerCase()
  return essence === 'text/html' || essence === 'application/xhtml+xml'
}

/** The raw-text body span of a closed `<style>` element; `null` when its end tag is missing (unclosed to EOF). */
function closedStyleBody(
  html: string,
  el: HtmlDomRawTextElement,
): readonly [number, number] | null {
  const whole = html.slice(el.start, el.end)
  const close = whole.toLowerCase().lastIndexOf('</style')
  if (close < 0 || !whole.endsWith('>') || !whole.slice(0, close).endsWith(el.text)) return null
  return [el.start + close - el.text.length, el.start + close]
}

/** Rule 2 over one HTML document: the styling / encoding spans blanked to spaces, or `null` when it reads raw. */
function blankHtmlStyling(html: string): string | null {
  const { tokens, truncated } = htmlDomTokens(html)
  if (truncated) return null
  const spans: (readonly [number, number])[] = []
  for (const t of tokens) {
    if (t.kind !== 'startTag' && t.kind !== 'rawText') continue
    for (const a of t.attributes)
      if (a.name === 'class' || a.name === 'style' || a.name === 'charset')
        spans.push([a.at, a.at + a.value.length])
    if (t.kind !== 'rawText' || t.name !== 'style' || t.text.includes('<')) continue
    const body = closedStyleBody(html, t)
    if (body === null) return null
    spans.push(body)
  }
  const chars = html.split('')
  for (const [from, to] of spans) for (let i = from; i < to; i++) chars[i] = ' '
  return chars.join('')
}

/** The text a decimal-integer key is searched in on one response body: rule 2 applied on an HTML document, else raw. */
export function responseIntKeyText(
  view: IntKeyView,
  ref: AttestedExchangeRef,
  text: string,
): string {
  return servesHtml(view, ref) ? (blankHtmlStyling(text) ?? text) : text
}

/**
 * The verbatim JSON wire numeral `n` (RFC 8259 grammar) is exactly the decimal integer `key`, compared in decimal digits,
 * never through a double: `3`, `3.0`, `3e0`, `30e-1` and `0.3E1` are `3`; `3.5`, `-3` and `0` never are.
 */
function numeralIsKey(n: string, key: string): boolean {
  if (n.startsWith('-')) return false
  let e = 0
  while (e < n.length && n[e] !== 'e' && n[e] !== 'E') e++
  const mantissa = n.slice(0, e)
  const exponent = e < n.length ? Number(n.slice(e + 1)) : 0
  const dot = mantissa.indexOf('.')
  const fraction = dot < 0 ? '' : mantissa.slice(dot + 1)
  const all = (dot < 0 ? mantissa : mantissa.slice(0, dot)) + fraction
  let lead = 0
  while (lead < all.length && all[lead] === '0') lead++
  let end = all.length
  while (end > lead && all[end - 1] === '0') end--
  const digits = all.slice(lead, end)
  // The value is `digits` x 10^shift; an integer exactly when `shift >= 0` and its zero padding spells `key`.
  const shift = exponent - fraction.length + (all.length - end)
  if (digits === '' || shift < 0 || shift !== key.length - digits.length) return false
  return key === digits + '0'.repeat(shift)
}

/**
 * Rule 3: a numeric leaf of a unique JSON body equals `key` exactly (its verbatim wire numeral, `spelledJsonReading`). It
 * only adds sightings to the token scan: a duplicate-key or non-JSON body, or leaves past the bounded walk's budget, add
 * none.
 */
function jsonNumeralShowsKey(text: string, key: string): boolean {
  const wire = parseWireJsonText(text)
  if (wire.kind !== 'unique') return false
  let hit = false
  walkJsonBounded(
    spelledJsonReading(wire),
    leafVisitor(v => {
      const leaf = typeof v === 'string' ? readSpelledLeaf(v) : null
      if (leaf?.valueType === 'json_number' && numeralIsKey(leaf.spelling, key)) hit = true
    }),
  )
  return hit
}

/** One response body shows the decimal-integer `key`: rules 1-2 over its text, plus rule 3's exact JSON numerals. */
export function responseShowsIntKey(
  view: IntKeyView,
  ref: AttestedExchangeRef,
  text: string,
  key: string,
): boolean {
  return (
    carriesIntKey(responseIntKeyText(view, ref, text), key, 1) || jsonNumeralShowsKey(text, key)
  )
}
