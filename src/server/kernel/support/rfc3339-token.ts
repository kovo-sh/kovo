/**
 * 4D-01 (R3-05): wire-token noise for the tenancy handle veto.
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
import { isReleaseVersion } from './wire-identity-floor.ts'

/** RFC 3339 §5.6 `time-hour ":" time-minute ":" time-second`, with the `:` as written or as its `%3A` escape. */
const COLON = String.raw`(?::|%3a)`
/** Edge of a standalone literal: the text edge, a `%XX` escape, or a char no token / handle glues on. */
const EDGE_BEFORE = String.raw`(?<=^|[^\w~.+:@%-]|%[0-9a-f]{2})`
const EDGE_AFTER = String.raw`(?=$|[^\w~.+:@%-]|%[0-9a-f]{2})`
// @syntactic-regex: rfc RFC 3339 §5.6 date-time — full-date "T" full-time (time-numoffset as written or `%2B`-escaped)
const RFC3339_LITERAL = new RegExp(
  EDGE_BEFORE +
    String.raw`\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])t(?:[01]\d|2[0-3])${COLON}[0-5]\d${COLON}(?:[0-5]\d|60)` +
    String.raw`(?:\.\d+)?(?:z|(?:[+-]|%2b)(?:[01]\d|2[0-3])${COLON}[0-5]\d)` +
    EDGE_AFTER,
  'gi',
)

/** One text cut at its standalone RFC 3339 literals, in order: `text` runs still need tokenizing, `rfc3339` is final. */
export type Rfc3339Part =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'rfc3339'; readonly token: string }

/** Cut every standalone RFC 3339 literal out of `s` as one canonical (`:` / `+`, lowercased) token; text runs keep order. */
export function rfc3339Parts(s: string): Rfc3339Part[] {
  const out: Rfc3339Part[] = []
  let at = 0
  for (const m of s.matchAll(RFC3339_LITERAL)) {
    const i = m.index
    if (i > at) out.push({ kind: 'text', text: s.slice(at, i) })
    out.push({
      kind: 'rfc3339',
      token: m[0].toLowerCase().replaceAll('%3a', ':').replaceAll('%2b', '+'),
    })
    at = i + m[0].length
  }
  if (at < s.length || out.length === 0) out.push({ kind: 'text', text: s.slice(at) })
  return out
}

/** Residual Heuristic (Debt): a pure ISO-8601 calendar date token (`2026-12-12`), public wall-clock time with a few thousand
 * values per decade, read as never an issued handle by shape, not provenance. A date glued to an opaque suffix
 * (`2026-12-12-x9k2m`) stays one whole token and is still matched; an RFC 9110 IMF-fixdate header
 * (`Sat, 12 Dec 2026 10:00:00 GMT`) has no token past the floor. */
const ISO_DATE = /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$/
/** Transport addressing, never an issued handle: an IPv4 address literal (`127.0.0.1` loopback, a lab bridge address; at
 * most 32 bits, routed, not presented as a credential) or the exchange's own recorded origin hostname. Only the WHOLE host
 * token goes: the labels of a named host (`ws7hq3k9` in `ws7hq3k9.example.test`) and anything after the authority stay
 * scanned. EP-W1 (M2b): value provenance only, never a header by name (a subdomain tenant handle in `Host`,
 * `t9k2q7.app.local`, stays a redeem token). */
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/

/** The ONE redeemer-plane noise predicate (4D-01 merged `redeemPlanes` `keep` and `redeems` `nonNoise`): a token may
 * name an issued handle unless it is the exchange's own origin `host`, an IPv4 literal, a pure ISO calendar date or a
 * whole release version (FIX-C10V16-P0-1; its `.` / `-` / `+` pieces stay scanned). A whole RFC 3339 literal is NOT
 * noise: {@link rfc3339Parts} only stops its fragments from colliding. */
export const isNonNoiseToken = (host: string, t: string): boolean =>
  t !== host && !IPV4.test(t) && !ISO_DATE.test(t) && !isReleaseVersion(t)
