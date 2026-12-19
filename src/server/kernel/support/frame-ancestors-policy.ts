/**
 * Lossless framing policy of one recorded document response (pure, sync, zero I/O): may a cross-site embedder origin
 * frame it? CSP Level 3 `frame-ancestors` over HTML's `X-Frame-Options` processing model, read off EVERY raw header
 * line (`browser-stack-custody.ts` `RecordedHeaders`; a truncated record is `indeterminate`).
 *
 *   1. Every enforced policy is parsed: each `Content-Security-Policy` line splits on `,` into policies and each policy
 *      on `;` into directives; the first `frame-ancestors` of a policy wins (CSP3 "parse a serialized CSP").
 *      `Content-Security-Policy-Report-Only` never enforces and `<meta>` CSP never carries `frame-ancestors`.
 *   2. If ANY enforced policy carries `frame-ancestors`, `X-Frame-Options` is ignored (HTML) and EVERY such policy must
 *      match the embedder. Only `*` and a scheme-source (`https:`; `http:` also admits https) are proven to match a
 *      cross-site embedder; `'none'` anywhere blocks, and `'self'`, host-sources, nonces and every other expression
 *      never prove a match (a host-source allowlist is a documented false negative, never a false positive).
 *   3. Otherwise `X-Frame-Options` (all lines, comma-split, lower-cased, as a set): none = `frameable`; `deny` /
 *      `sameorigin` (the embedder is cross-site), or several values naming one of `deny` / `sameorigin` / `allowall`
 *      block; a lone `allowall` is `frameable`; any other value (`allow-from`, empty, several unknown values) is
 *      `indeterminate`: legacy engines diverge, so it fails closed.
 */
import { headerValues, httpUrlOf, type RecordedHeaders } from './browser-stack-custody.ts'

export type FramingDecision =
  | {
      readonly kind: 'frameable'
      readonly basis: 'no_framing_policy' | 'csp_frame_ancestors' | 'xfo_allowall'
    }
  | { readonly kind: 'blocked'; readonly reason: string }
  | { readonly kind: 'indeterminate'; readonly reason: string }

const ASCII_WS = [' ', '\t', '\n', '\r', '\f']
const tokensOf = (s: string): string[] => {
  let t = s
  for (const ws of ASCII_WS) t = t.split(ws).join(' ')
  return t.split(' ').filter(x => x.length > 0)
}

/** The `frame-ancestors` source list of every enforced policy that carries one (first occurrence per policy). */
function frameAncestorsLists(cspLines: readonly string[]): string[][] {
  const lists: string[][] = []
  for (const line of cspLines) {
    for (const policy of line.split(',')) {
      const seen = new Set<string>()
      for (const directive of policy.split(';')) {
        const [name, ...value] = tokensOf(directive)
        if (name === undefined) continue
        const key = name.toLowerCase()
        if (seen.has(key)) continue // CSP3: a repeated directive in one policy is ignored
        seen.add(key)
        if (key === 'frame-ancestors') lists.push(value.map(v => v.toLowerCase()))
      }
    }
  }
  return lists
}

/** A source list proven to admit the (http/https, cross-site) embedder. */
function admitsEmbedder(list: readonly string[], embedderScheme: 'http:' | 'https:'): boolean {
  if (list.includes("'none'")) return false
  return list.some(
    source =>
      source === '*' ||
      source === embedderScheme ||
      (source === 'http:' && embedderScheme === 'https:'),
  )
}

/**
 * Framing decision of a document response for a cross-site `embedderOrigin` (the caller proves cross-site). Fails
 * closed: a truncated / malformed header record or an unparsable embedder is `indeterminate`.
 */
export function framingDecision(
  responseHeaders: RecordedHeaders,
  embedderOrigin: string,
): FramingDecision {
  const embedder = httpUrlOf(embedderOrigin)
  if (embedder === null)
    return { kind: 'indeterminate', reason: 'embedder origin is not an http(s) origin' }
  const csp = headerValues(responseHeaders, 'content-security-policy')
  const xfo = headerValues(responseHeaders, 'x-frame-options')
  if (csp === null || xfo === null) {
    return {
      kind: 'indeterminate',
      reason: 'framed document response headers are not a lossless line record',
    }
  }
  const lists = frameAncestorsLists(csp)
  if (lists.length > 0) {
    const scheme = embedder.protocol === 'https:' ? 'https:' : 'http:'
    const refusing = lists.findIndex(list => !admitsEmbedder(list, scheme))
    if (refusing >= 0) {
      const list = lists[refusing]!.join(' ') || '(empty source list)'
      return {
        kind: 'blocked',
        reason: `CSP frame-ancestors ${list} does not admit ${embedder.origin}`,
      }
    }
    return { kind: 'frameable', basis: 'csp_frame_ancestors' }
  }
  const values = new Set(xfo.flatMap(v => v.split(',')).map(v => v.trim().toLowerCase()))
  if (values.size === 0) return { kind: 'frameable', basis: 'no_framing_policy' }
  const known = ['deny', 'sameorigin', 'allowall'].filter(v => values.has(v))
  if (values.size > 1) {
    return known.length > 0
      ? { kind: 'blocked', reason: `conflicting X-Frame-Options values ${[...values].join(', ')}` }
      : {
          kind: 'indeterminate',
          reason: `several unrecognised X-Frame-Options values ${[...values].join(', ')}`,
        }
  }
  const [only] = values
  if (only === 'deny' || only === 'sameorigin') {
    return { kind: 'blocked', reason: `X-Frame-Options ${only} refuses the cross-site embedder` }
  }
  if (only === 'allowall') return { kind: 'frameable', basis: 'xfo_allowall' }
  return {
    kind: 'indeterminate',
    reason: `X-Frame-Options "${(only ?? '').slice(0, 40)}" is not uniformly enforced`,
  }
}
