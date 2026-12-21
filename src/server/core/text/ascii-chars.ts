/**
 * ASCII character-class primitives for structural token parsing (pure, zero deps).
 *
 * Every test is ASCII-exact: no Unicode case folding, so `K` (U+212A KELVIN SIGN) never reads as `k` and
 * `asciiLower` only maps `A-Z`. Inputs are single characters (`undefined` past the end of a string is `false`).
 */
export type CharTest = (ch: string | undefined) => boolean

export const isAsciiDigit: CharTest = ch => ch !== undefined && ch >= '0' && ch <= '9'
export const isAsciiLower: CharTest = ch => ch !== undefined && ch >= 'a' && ch <= 'z'
export const isAsciiUpper: CharTest = ch => ch !== undefined && ch >= 'A' && ch <= 'Z'
export const isAsciiLetter: CharTest = ch => isAsciiLower(ch) || isAsciiUpper(ch)
export const isAsciiAlnum: CharTest = ch => isAsciiLetter(ch) || isAsciiDigit(ch)
export const isAsciiHex: CharTest = ch =>
  isAsciiDigit(ch) || (ch !== undefined && ((ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))
/** Regex `\w`: `[A-Za-z0-9_]`. */
export const isWordChar: CharTest = ch => isAsciiAlnum(ch) || ch === '_'
/** URL-safe token alphabet `[A-Za-z0-9_-]` (RFC 4648 base64url). */
export const isUrlSafeChar: CharTest = ch => isWordChar(ch) || ch === '-'
/** ECMAScript `WhiteSpace` / `LineTerminator` (regex `\s`; the exact set `String.prototype.trim` strips). */
export const isSpaceChar: CharTest = ch => ch !== undefined && ch.length > 0 && ch.trim() === ''

/** `text` with only `A-Z` lowered (non-ASCII characters are kept verbatim). */
export function asciiLower(text: string): string {
  let out = ''
  for (const ch of text) out += isAsciiUpper(ch) ? ch.toLowerCase() : ch
  return out
}

/** Every character of `text` passes `test` (vacuously true for `''`). */
export function everyChar(text: string, test: CharTest): boolean {
  for (const ch of text) if (!test(ch)) return false
  return true
}

/** Some character of `text` passes `test`. */
export function someChar(text: string, test: CharTest): boolean {
  for (const ch of text) if (test(ch)) return true
  return false
}

/** Length (in UTF-16 code units) of the leading run of `text` whose characters pass `test`. */
export function leadingRun(text: string, test: CharTest, from = 0): number {
  let end = from
  while (end < text.length && test(text[end])) end += 1
  return end - from
}

/** Non-empty and every character passes `test`. */
export const isNonEmptyRun = (text: string, test: CharTest): boolean =>
  text.length > 0 && everyChar(text, test)
