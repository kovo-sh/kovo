/**
 * The response plane of a small decimal-integer object key (`layer: kernel`; pure k2 support leaf).
 *
 * A per-role integer key (`3`) is a whole token of unrelated response text far more often than a run-unique id:
 * `carriesToken` already refuses `h3` / `#333` / `2023`, but it keeps `.` as a boundary (so `/items/3` and `/items/3.json`
 * still carry `3`), which lets number syntax read as an id sighting. Two syntax-derived rules (no vocabulary, no framework
 * names) narrow the RESPONSE plane only; request planes stay on the raw token scan, so a value a requester typed is never
 * laundered into a mint:
 *   1. Decimal point: a token occurrence that is the fractional part of a number (`2.3`, `0.3`) or an integer part with
 *      a non-zero fraction (`3.5`, `3.05`) is a decimal, not the integer. `3.0` / `3.00` (numerically the integer),
 *      `3.json` and a sentence-final `3.` still carry `3`.
 *   2. JSON numerals: a unique JSON body also shows the key when a numeric leaf's verbatim wire numeral equals it exactly
 *      (`3e0`, `30e-1`), on top of the rule-1 token scan of its wire text (`3`, `3.0`); JSON strings and keys take rule 1
 *      through that scan.
 * No markup context is ever blanked: an HTML attribute name or element kind never decides whether a token is a sighting.
 * A `class` token (`team-3`), a CSS `url(/teams/3)` in a `style` attribute or `<style>` body, and generated `content`
 * text are as much a public spelling of the id as `id="row-3"` or `href="/teams/3"`, so every veto-polarity plane keeps
 * them (fail closed: the conservative collision stands).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'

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
 * Rule 2: a numeric leaf of a unique JSON body equals `key` exactly (its verbatim wire numeral, `spelledJsonReading`). It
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

/** One response body shows the decimal-integer `key`: rule 1 over its raw text, plus rule 2's exact JSON numerals. */
export function responseShowsIntKey(text: string, key: string): boolean {
  return carriesIntKey(text, key, 1) || jsonNumeralShowsKey(text, key)
}
