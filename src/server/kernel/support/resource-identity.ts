/**
 * BH32-CONSERVED-BALANCE-QUERY-BINDING: exact object identity of a request target for kernel "same resource" binding.
 *
 * - Path: case-preserved; fragment and trailing slashes stripped.
 * - Query: `&`-separated pairs, form-decoded; a pair whose decoding is lossy (U+FFFD) keeps its raw segment.
 * - Order: pairs are stably sorted by a coarse base key (lowercased leading alphanumerics), so only parameters no common
 *   parser merges (`k` / `k[]` / `k.x` / `k_x` / case variants) may reorder; merged parameters keep their value order.
 *   A `;` (an alternate pair separator in some parsers) disables reordering.
 *
 * Fails closed: any ambiguity keeps two targets distinct.
 */
export function exactResourceKey(step: {
  readonly route?: string
  readonly pathAndQuery?: string
}): string {
  const raw = (step.pathAndQuery ?? step.route ?? '').split('#')[0]!
  const qi = raw.indexOf('?')
  const query = qi >= 0 ? raw.slice(qi + 1) : ''
  const path = (step.route ?? raw).split(/[?#]/)[0]!.replace(/\/+$/, '')
  const pairs = query.split('&').filter(Boolean).map(decodePair)
  if (!query.includes(';')) pairs.sort((a, b) => compare(baseKey(a[0]!), baseKey(b[0]!)))
  return JSON.stringify([path, pairs])
}

function decodePair(segment: string): string[] {
  const [k = '', v = ''] = [...new URLSearchParams(segment)][0] ?? []
  return `${k}${v}`.includes('\uFFFD') ? [segment] : [k, v]
}

function baseKey(key: string): string {
  return /^[a-z0-9]*/.exec(key.toLowerCase())![0]
}

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}
