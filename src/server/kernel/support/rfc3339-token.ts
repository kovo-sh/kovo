/**
 * 4D-01 (R3-05): standalone RFC 3339 timestamps read as ONE token by the tenancy handle veto tokenizer.
 *
 * An RFC 3339 §5.6 `date-time` literal (`2026-12-24T15:42:19.832Z`, `2026-12-24T15:00:00+05:30`) carries `:` separators,
 * so a `[^\w~.+-]` tokenizer split it into `2026-12-24t15` (date + hour) and `19.832z` / `00.000z` fragments: any probe
 * carrying a timestamp in the same UTC hour as a victim `createdAt` (or a `:00.000Z` second) read as a redeemed handle.
 * A query built with `URLSearchParams` writes `:` as `%3A`, and the raw half of the percent reading turns each escape into
 * a separator, producing the same fragments.
 *
 * {@link rfc3339Parts} cuts every standalone literal out of one text as ONE exact lowercased token (`%3A` / `%2B` read
 * as `:` / `+`), before the caller splits the rest. Standalone means boundary-delimited: the neighbour on each side is the
 * text edge, a `%XX` escape, or a char outside `[\w~.+:@%-]`. A literal glued to a handle (`2026-12-24T15:00:00Z-x9k2m`,
 * `alice@2026-01-01T00:00:00Z`, `x:2026-...`) and a partial one (`2026-12-24T15`) are NOT cut and keep every legacy
 * fragment, so an identical glued / partial string on both planes still matches. A whole literal stays a token: the same
 * timestamp on both planes still matches (fail closed); only the colon / dot fragments of distinct timestamps stop matching.
 */
/** RFC 3339 §5.6 `date-time` shape (`full-date "T" full-time`); every `:` / offset `+` as written or as its `%3A` / `%2B`
 * escape. Field ranges and the standalone edges are checked by {@link isStandalone} / {@link inRanges}. */
const STAMP =
  // @syntactic-regex: rfc RFC 3339 §5.6 date-time — `%3A` / `%2B` are RFC 3986 §2.1 pct-encoded `:` / `+`
  /\d{4}-\d\d-\d\dt\d\d(?::|%3a)\d\d(?::|%3a)\d\d(?:\.\d+)?(?:z|(?:[+-]|%2b)\d\d(?::|%3a)\d\d)/gi
const isHexAt = (s: string, k: number): boolean => {
  const c = s.charAt(k)
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
/** RFC 3986 §2.1 `pct-encoded` (`%` HEXDIG HEXDIG) starting at `k`. */
const isEscAt = (s: string, k: number): boolean =>
  k >= 0 && s[k] === '%' && isHexAt(s, k + 1) && isHexAt(s, k + 2)
/** A char a token or handle glues on: `[A-Za-z0-9_]` or one of `~.+:@%-`. */
const gluesAt = (s: string, k: number): boolean => {
  const c = s[k]!,
    l = c.charCodeAt(0) | 0x20
  return (l >= 0x61 && l <= 0x7a) || (c >= '0' && c <= '9') || '_~.+:@%-'.includes(c)
}
/** Neither neighbour glues on: each is the text edge, a `%XX` escape, or a char outside `[\w~.+:@%-]`. */
const isStandalone = (s: string, i: number, j: number): boolean =>
  (i === 0 || !gluesAt(s, i - 1) || isEscAt(s, i - 3)) &&
  (j === s.length || !gluesAt(s, j) || isEscAt(s, j))
const field = (t: string, at: number, lo: number, hi: number): boolean => {
  const n = Number(t.slice(at, at + 2))
  return n >= lo && n <= hi
}
/** Canonical `yyyy-mm-ddthh:mm:ss[.f](z|±hh:mm)` within RFC 3339 §5.6 field ranges (leap second `60` allowed). */
const inRanges = (t: string): boolean =>
  field(t, 5, 1, 12) &&
  field(t, 8, 1, 31) &&
  field(t, 11, 0, 23) &&
  field(t, 14, 0, 59) &&
  field(t, 17, 0, 60) &&
  (t.endsWith('z') || (field(t, t.length - 5, 0, 23) && field(t, t.length - 2, 0, 59)))

/** One text cut at its standalone RFC 3339 literals, in order: `text` runs still need tokenizing, `rfc3339` is final. */
export type Rfc3339Part =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'rfc3339'; readonly token: string }

/** Cut every standalone RFC 3339 literal out of `s` as one canonical (`:` / `+`, lowercased) token; text runs keep order. */
export function rfc3339Parts(s: string): Rfc3339Part[] {
  const out: Rfc3339Part[] = []
  let at = 0
  for (const m of s.matchAll(STAMP)) {
    const i = m.index,
      j = i + m[0].length,
      token = m[0].toLowerCase().replaceAll('%3a', ':').replaceAll('%2b', '+')
    if (!isStandalone(s, i, j) || !inRanges(token)) continue
    if (i > at) out.push({ kind: 'text', text: s.slice(at, i) })
    out.push({ kind: 'rfc3339', token })
    at = j
  }
  if (at < s.length || out.length === 0) out.push({ kind: 'text', text: s.slice(at) })
  return out
}
