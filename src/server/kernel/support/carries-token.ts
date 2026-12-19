/**
 * Whole-token occurrence of a decimal-integer value in wire text (`layer: kernel`; pure k2 support leaf).
 *
 * A small decimal integer (`3`) is a substring of unrelated wire text (an `h3` tag, a `#333` color, a `2023` year),
 * so a raw substring search over-counts it. A token occurrence is bounded by a non-ASCII-alphanumeric on both sides
 * (or the text edge): `3`, `/items/3`, `id=3`, `[3,` all carry `3`; `h3`, `#333`, `2023`, `0x3` do not.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

const isTokenChar = (code: number): boolean =>
  (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122)

/** Every char an ASCII decimal digit, no leading zero: a per-role sequence value, never run-unique by itself. */
export function isDecimalIntKey(key: string): boolean {
  if (key.length === 0 || key[0] === '0') return false
  for (let i = 0; i < key.length; i++) {
    const c = key.charCodeAt(i)
    if (c < 48 || c > 57) return false
  }
  return true
}

/** `text` carries `token` bounded by non-alphanumerics on both sides at least `times` times (default once). */
export function carriesToken(text: string, token: string, times = 1): boolean {
  if (token.length === 0) return false
  let hits = 0
  for (let at = text.indexOf(token); at >= 0; at = text.indexOf(token, at + 1)) {
    const prev = at === 0 ? -1 : text.charCodeAt(at - 1)
    const next = at + token.length >= text.length ? -1 : text.charCodeAt(at + token.length)
    if ((prev < 0 || !isTokenChar(prev)) && (next < 0 || !isTokenChar(next)) && ++hits >= times)
      return true
  }
  return false
}
