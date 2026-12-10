/**
 * BH32-CONSERVED-BALANCE-QUERY-BINDING: exact object identity of a request target for kernel "same resource" binding.
 *
 * - Path: byte-exact (case kept, no slash folding); only the fragment is dropped.
 * - Query, canonical form: ONLY when every `&` pair has a plain raw key (`[A-Za-z0-9_-]`), no raw `;` or `+`
 *   (form vs RFC 3986 decoders disagree), only well-formed `%XX` escapes, and a lossless decoded value. Pairs are
 *   stably sorted by alias-folded key (lowercase, `_`/`-` dropped: case/camel/snake/kebab binders merge those), so
 *   distinct parameters may reorder while duplicate / alias keys keep their value order; `k` / `k=` differ.
 * - Query, otherwise: compared verbatim (no decoding, no reordering), because parsers disagree on aliases (`k[]`,
 *   leading `[`/space, `.`→`_`), `;` separators, and lossy escapes.
 *
 * Fails closed: any ambiguity keeps two targets distinct.
 */
const PLAIN_PAIR_RE = /^[A-Za-z0-9_-]+(?:=(?:[^;%+]|%[0-9A-Fa-f]{2})*)?$/

export function exactResourceKey(step: {
  readonly route?: string
  readonly pathAndQuery?: string
}): string {
  const raw = (step.pathAndQuery ?? step.route ?? '').split('#')[0]!
  const qi = raw.indexOf('?')
  const query = qi >= 0 ? raw.slice(qi + 1) : ''
  const path = (step.route ?? raw).split(/[?#]/)[0]!
  const segments = query.split('&')
  const pairs = segments.every(s => PLAIN_PAIR_RE.test(s)) ? segments.map(decodePair) : null
  if (!pairs || pairs.some(p => p.join('').includes('\uFFFD'))) return JSON.stringify([path, query])
  pairs.sort((a, b) => compare(fold(a[0]!), fold(b[0]!)))
  return JSON.stringify([path, pairs])
}

function decodePair(segment: string): string[] {
  const eq = segment.indexOf('=')
  if (eq < 0) return [segment]
  return [segment.slice(0, eq), new URLSearchParams(`v=${segment.slice(eq + 1)}`).get('v')!]
}

function fold(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, '')
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}
