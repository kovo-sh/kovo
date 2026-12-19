/**
 * C106 W0: the syntactic `key:scalar` query-filter term parser (pure protocol leaf; kernel-importable, outside codecs/).
 *
 * One decoded query value such as `owner:42` is a single filter term: a key and a scalar split at its ONE `:`. The grammar
 * is purely syntactic (RFC 3986 unreserved characters on both sides, the key opening with an ASCII letter or `_`); nothing
 * reads the key's spelling. Anything else (no `:`, a second `:`, an empty side, whitespace, quotes, separators, operators,
 * a reserved or non-ASCII character) is `not_term`, so a compound expression never yields a partial term.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */

export type QueryFilterTerm =
  | { readonly kind: 'term'; readonly key: string; readonly scalar: string }
  | { readonly kind: 'not_term' }

const NOT_TERM: QueryFilterTerm = Object.freeze({ kind: 'not_term' })

const isAsciiLetter = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
const isDigit = (c: number): boolean => c >= 48 && c <= 57

/** RFC 3986 `unreserved`: ALPHA / DIGIT / `-` / `.` / `_` / `~`. */
function allUnreserved(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (!isAsciiLetter(c) && !isDigit(c) && c !== 45 && c !== 46 && c !== 95 && c !== 126)
      return false
  }
  return true
}

/** The single `key:scalar` term `decoded` spells, else `not_term` (see the module header). */
export function parseQueryFilterTerm(decoded: string): QueryFilterTerm {
  const colon = decoded.indexOf(':')
  if (colon <= 0 || colon === decoded.length - 1 || colon !== decoded.lastIndexOf(':'))
    return NOT_TERM
  const key = decoded.slice(0, colon)
  const scalar = decoded.slice(colon + 1)
  const lead = key.charCodeAt(0)
  if (!(isAsciiLetter(lead) || lead === 95) || !allUnreserved(key) || !allUnreserved(scalar))
    return NOT_TERM
  return { kind: 'term', key, scalar }
}
